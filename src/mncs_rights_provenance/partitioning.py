"""Working-set relational snapshot partitioning & dependency-keyed incremental invalidation.

Rights & Provenance Phase IV-B / IV-D / V-0:

- Native MNCS semantic ownership (V-0.2):
  `admit_partition`, `invalidation_verdict`, and `partition_completeness` execute
  directly against `language/rights_partition.mncs` (`mncs.rights.partition.v01`)
  via a retained in-process `libmncs_embed.so` session backed by content-addressed
  compiled `backend.json` artifacts (`authority_engine == "native-mncs-embed"`).
  Reference Python mirrors (`reference_*`) are retained solely for differential
  verification.
- Authentic delegation verification continuity (V-0.1):
  Evidence presence NEVER establishes authenticity. Whenever delegations are
  present, partition admission, distributed consumption, reconstruction, and
  evaluation require an explicit cryptographic `verify(statement, signature)`
  callback and immutable content-addressed `evidence_blobs` where
  `sha256(blob) == ref` and `verify(edge.statement(snap.digest), blob) is True`
  (or `continuity.local_statement(boot_epoch, ...)` when boot-scoped).
  Invalid signatures, substituted or fabricated evidence, mismatched principals,
  altered delegation statements, revoked ancestors, replayed receipts across
  generations, stale generations, and invalid scope expansions fail closed.
- Bounded working-set envelopes (`<= 65,536` rows/partition) with canonical
  Store `PJ v1` (`ProjectionState`, 132 B) and `MR v2` (`Relationship`, 172 B)
  wire bindings and deterministic distributed consumption.
"""

from __future__ import annotations

import atexit
import base64
import ctypes
import hashlib
import json
import os
import secrets
import shutil
import struct
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import continuity as cont
from .hierarchy import Delegation, Hierarchy
from .relations import Decision, Effect, Relation, Request, Snapshot, Verdict

MAX_PARTITION_ROWS = 65_536
PARTITION_ENVELOPE_SCHEMA = "mncs.rights.partition.output/1"
ARTIFACT_CACHE_SCHEMA = "mncs-rp-partition-artifact-cache/1"
NATIVE_MODULE = "mncs.rights.partition.v01"
EMBED_TARGET = "mncs-research-bytecode"

# Canonical Store wire constants (aligned with mncs-store & mncs-index Phase IV-A)
MR_V2_MAGIC = b"MR\x02\x00"
MR_V2_SIZE = 172
PJ_V1_MAGIC = b"PJ\x01\x00"
PJ_V1_SIZE = 132

# PJ v1 verification & status codes (store.projection.v1)
VERIFY_UNVERIFIED = 0
VERIFY_VERIFIED = 1
VERIFY_FAILED = 2

STATUS_CURRENT = 0
STATUS_STALE = 1
STATUS_INCOMPLETE = 2
STATUS_REVOKED = 3
STATUS_SUPERSEDED = 4

# Native verdict constants defined by language/rights_partition.mncs
ADMIT_OK = 0
ADMIT_DUPLICATE = 1
ADMIT_CONFLICT = 2
ADMIT_STALE = 3
ADMIT_FUTURE = 4
ADMIT_OVER_BUDGET = 5
ADMIT_REVOKED = 6

INV_REUSE = 0
INV_INPUT_CHANGED = 1
INV_DEPENDENCY_CHANGED = 2
INV_GENERATION_DISCONTINUITY = 3
INV_MISSING_EVIDENCE = 4
INV_REVOKED = 5
INV_SUPERSEDED = 6

COMP_COMPLETE = 0
COMP_INCOMPLETE = 1
COMP_CONFLICT = 2
COMP_MISSING_EVIDENCE = 3
COMP_EMPTY = 4

REL_TYPE_RIGHT = hashlib.sha256(b"mncs.rights.relation/right/v1").digest()
REL_TYPE_CONSTRAINT = hashlib.sha256(b"mncs.rights.relation/constraint/v1").digest()
REL_TYPE_DELEGATION = hashlib.sha256(b"mncs.rights.relation/delegation/v1").digest()


# ---------------------------------------------------------------------------
# Retained in-process native MNCS runtime for language/rights_partition.mncs
# ---------------------------------------------------------------------------

def _u64_wire(v: int) -> dict[str, Any]:
    if not 0 <= v < 2**64:
        raise ValueError(f"u64 out of range: {v}")
    return {"integer": {"value": int(v), "type": {"bits": 64, "signed": False}}}


def _bool_wire(v: bool) -> dict[str, Any]:
    return {"boolean": {"value": bool(v)}}


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _candidate_language_roots() -> list[Path]:
    roots: list[Path] = []
    for key in ("MNCS_LANGUAGE_ROOT", "MNCS_LANGUAGE_CHECKOUT"):
        val = os.environ.get(key)
        if val:
            roots.append(Path(val).expanduser().resolve())
    here = Path(__file__).resolve()
    for parent in list(here.parents)[:6]:
        cand = parent / "mncs-language"
        if cand.is_dir():
            roots.append(cand)
    out: list[Path] = []
    for r in roots:
        if r not in out:
            out.append(r)
    return out


def _find_mncs_binary() -> Path | None:
    env = os.environ.get("MNCS_BIN")
    if env and Path(env).is_file() and os.access(env, os.X_OK):
        return Path(env)
    for root in _candidate_language_roots():
        for profile in ("release", "debug"):
            cand = root / "target" / profile / "mncs"
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
    return None


def _find_embed_library() -> Path | None:
    env = os.environ.get("MNCS_EMBED_LIB")
    if env and Path(env).is_file():
        return Path(env)
    for root in _candidate_language_roots():
        for profile in ("release", "debug"):
            cand = root / "target" / profile / "libmncs_embed.so"
            if cand.is_file():
                return cand
    return None


def _artifact_cache_dir() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".cache"
    return base / "mncs-rights-provenance" / "partition-artifacts"


class _NativePartitionRuntime:
    """Retained in-process `libmncs_embed.so` executor for `language/rights_partition.mncs`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._lib: Any = None
        self._artifact: bytes | None = None
        self._tls = threading.local()
        self._handles: list[int] = []
        self._closed = False
        self.call_count = 0

    def _load(self) -> tuple[Any, bytes]:
        if self._lib is not None and self._artifact is not None:
            return self._lib, self._artifact
        with self._lock:
            if self._lib is not None and self._artifact is not None:
                return self._lib, self._artifact
            embed_path = _find_embed_library()
            mncs_bin = _find_mncs_binary()
            src = _repo_root() / "language" / "rights_partition.mncs"
            if embed_path is None or mncs_bin is None or not src.is_file():
                raise RuntimeError(
                    "native MNCS partition runtime unavailable "
                    f"(embed={embed_path}, mncs={mncs_bin}, src={src})"
                )
            lib = ctypes.CDLL(str(embed_path))
            lib.mncs_session_open.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            lib.mncs_session_open.restype = ctypes.c_void_p
            lib.mncs_session_call_batch.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
            lib.mncs_session_call_batch.restype = ctypes.c_void_p
            lib.mncs_session_close.argtypes = [ctypes.c_void_p]
            lib.mncs_session_close.restype = None
            lib.mncs_response_text.argtypes = [ctypes.c_void_p]
            lib.mncs_response_text.restype = ctypes.c_char_p
            lib.mncs_response_free.argtypes = [ctypes.c_void_p]
            lib.mncs_response_free.restype = None
            lib.mncs_last_error.argtypes = []
            lib.mncs_last_error.restype = ctypes.c_char_p

            src_bytes = src.read_bytes()
            st = mncs_bin.stat()
            key = hashlib.sha256(
                json.dumps(
                    {
                        "schema": ARTIFACT_CACHE_SCHEMA,
                        "src_sha256": hashlib.sha256(src_bytes).hexdigest(),
                        "bin": str(mncs_bin.resolve()),
                        "bin_size": st.st_size,
                        "bin_mtime_ns": st.st_mtime_ns,
                        "target": EMBED_TARGET,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode()
            ).hexdigest()

            entry = _artifact_cache_dir() / key
            art_file = entry / "backend.json"
            man_file = entry / "manifest.json"
            artifact: bytes | None = None
            try:
                if art_file.is_file() and man_file.is_file():
                    man = json.loads(man_file.read_text("utf-8"))
                    cand = art_file.read_bytes()
                    if (
                        man.get("schema") == ARTIFACT_CACHE_SCHEMA
                        and man.get("key") == key
                        and man.get("artifact_sha256") == hashlib.sha256(cand).hexdigest()
                    ):
                        artifact = cand
            except (OSError, ValueError, TypeError):
                artifact = None

            if artifact is None:
                with tempfile.TemporaryDirectory(prefix="mncs-rp-part-compile-") as td:
                    proc = subprocess.run(
                        [
                            str(mncs_bin),
                            "compile",
                            str(src),
                            "--emit",
                            "backend",
                            "--output-dir",
                            td,
                            "--target",
                            EMBED_TARGET,
                        ],
                        capture_output=True,
                        check=False,
                        timeout=60,
                    )
                    out_art = Path(td) / "backend.json"
                    if proc.returncode != 0 or not out_art.is_file():
                        detail = (proc.stderr or proc.stdout).decode("utf-8", errors="replace")[:400]
                        raise RuntimeError(f"failed to compile rights_partition.mncs: {detail}")
                    artifact = out_art.read_bytes()
                try:
                    entry.parent.mkdir(parents=True, exist_ok=True)
                    tmp_dir = entry.parent / f".tmp-{os.getpid()}-{secrets.token_hex(8)}"
                    tmp_dir.mkdir(mode=0o700, exist_ok=True)
                    (tmp_dir / "backend.json").write_bytes(artifact)
                    (tmp_dir / "manifest.json").write_text(
                        json.dumps(
                            {
                                "schema": ARTIFACT_CACHE_SCHEMA,
                                "key": key,
                                "artifact_sha256": hashlib.sha256(artifact).hexdigest(),
                            },
                            sort_keys=True,
                        ),
                        encoding="utf-8",
                    )
                    try:
                        os.replace(tmp_dir, entry)
                    except OSError:
                        if not entry.exists():
                            shutil.move(str(tmp_dir), str(entry))
                        else:
                            shutil.rmtree(tmp_dir, ignore_errors=True)
                except OSError:
                    pass

            self._lib = lib
            self._artifact = artifact
            return lib, artifact

    def _session(self) -> tuple[Any, int]:
        lib, artifact = self._load()
        handle = getattr(self._tls, "handle", None)
        if handle is not None:
            return lib, handle
        handle = lib.mncs_session_open(artifact, len(artifact))
        if not handle:
            raw = lib.mncs_last_error()
            detail = raw.decode("utf-8", errors="replace") if raw else "unknown session-open error"
            raise RuntimeError(f"mncs_session_open failed for rights_partition.mncs: {detail}")
        with self._lock:
            self._handles.append(handle)
        self._tls.handle = handle
        return lib, handle

    def call_u64(self, function: str, args: list[dict[str, Any]]) -> int:
        lib, handle = self._session()
        payload = json.dumps(
            [
                {
                    "module": NATIVE_MODULE,
                    "function": function,
                    "args": args,
                    "grants": [],
                    "step_budget": 100_000,
                }
            ],
            separators=(",", ":"),
        ).encode("utf-8")
        resp = lib.mncs_session_call_batch(handle, payload)
        if not resp:
            raw = lib.mncs_last_error()
            detail = raw.decode("utf-8", errors="replace") if raw else "unknown native call error"
            raise RuntimeError(f"native {NATIVE_MODULE}::{function} failed: {detail}")
        try:
            text = lib.mncs_response_text(resp).decode("utf-8")
            items = json.loads(text)
        finally:
            lib.mncs_response_free(resp)
        if not isinstance(items, list) or len(items) != 1 or items[0].get("status") != "returned":
            raise RuntimeError(f"native {NATIVE_MODULE}::{function} returned non-ok: {items}")
        with self._lock:
            self.call_count += 1
        return int(items[0]["returned"][0]["integer"]["value"])

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            handles = list(self._handles)
            self._handles.clear()
            lib = self._lib
        if lib is not None:
            for h in handles:
                try:
                    lib.mncs_session_close(h)
                except Exception:
                    pass


_NATIVE_RUNTIME = _NativePartitionRuntime()
atexit.register(_NATIVE_RUNTIME.close)


def native_runtime_stats() -> dict[str, Any]:
    """Inspect live native partition runtime execution counts."""
    return {
        "authority_engine": "native-mncs-embed",
        "module": NATIVE_MODULE,
        "native_calls": _NATIVE_RUNTIME.call_count,
        "runtime_initialized": _NATIVE_RUNTIME._lib is not None,
    }


def reference_admit_partition_policy(
    *,
    expected_generation: int,
    delivered_generation: int,
    row_count: int,
    max_rows: int,
    already_received: bool,
    digest_matches: bool,
    revoked_input: bool,
) -> int:
    """Independent differential-test oracle for `language/rights_partition.mncs::admit_partition`."""
    if revoked_input:
        return ADMIT_REVOKED
    if delivered_generation < expected_generation:
        return ADMIT_STALE
    if delivered_generation > expected_generation:
        return ADMIT_FUTURE
    if row_count > max_rows:
        return ADMIT_OVER_BUDGET
    if already_received:
        return ADMIT_DUPLICATE if digest_matches else ADMIT_CONFLICT
    return ADMIT_OK


def reference_invalidation_verdict_policy(
    *,
    input_digest_matches: bool,
    dependency_digest_matches: bool,
    generation_matches: bool,
    evidence_present: bool,
    revoked: bool,
    superseded: bool,
) -> int:
    """Independent differential-test oracle for `language/rights_partition.mncs::invalidation_verdict`."""
    if not evidence_present:
        return INV_MISSING_EVIDENCE
    if revoked:
        return INV_REVOKED
    if superseded:
        return INV_SUPERSEDED
    if not generation_matches:
        return INV_GENERATION_DISCONTINUITY
    if not input_digest_matches:
        return INV_INPUT_CHANGED
    if not dependency_digest_matches:
        return INV_DEPENDENCY_CHANGED
    return INV_REUSE


def reference_partition_completeness_policy(
    *,
    expected_partitions: int,
    valid_partitions: int,
    conflict_count: int,
    missing_evidence_count: int,
) -> int:
    """Independent differential-test oracle for `language/rights_partition.mncs::partition_completeness`."""
    if conflict_count > 0 or valid_partitions > expected_partitions:
        return COMP_CONFLICT
    if missing_evidence_count > 0:
        return COMP_MISSING_EVIDENCE
    if expected_partitions == 0:
        return COMP_EMPTY
    if valid_partitions < expected_partitions:
        return COMP_INCOMPLETE
    return COMP_COMPLETE


def admit_partition_policy(
    *,
    expected_generation: int,
    delivered_generation: int,
    row_count: int,
    max_rows: int,
    already_received: bool,
    digest_matches: bool,
    revoked_input: bool,
) -> int:
    """Authoritative production admission verdict executed natively in `rights_partition.mncs`."""
    return _NATIVE_RUNTIME.call_u64(
        "admit_partition",
        [
            _u64_wire(expected_generation),
            _u64_wire(delivered_generation),
            _u64_wire(row_count),
            _u64_wire(max_rows),
            _bool_wire(already_received),
            _bool_wire(digest_matches),
            _bool_wire(revoked_input),
        ],
    )


def invalidation_verdict_policy(
    *,
    input_digest_matches: bool,
    dependency_digest_matches: bool,
    generation_matches: bool,
    evidence_present: bool,
    revoked: bool,
    superseded: bool,
) -> int:
    """Authoritative production invalidation verdict executed natively in `rights_partition.mncs`."""
    return _NATIVE_RUNTIME.call_u64(
        "invalidation_verdict",
        [
            _bool_wire(input_digest_matches),
            _bool_wire(dependency_digest_matches),
            _bool_wire(generation_matches),
            _bool_wire(evidence_present),
            _bool_wire(revoked),
            _bool_wire(superseded),
        ],
    )


def partition_completeness_policy(
    *,
    expected_partitions: int,
    valid_partitions: int,
    conflict_count: int,
    missing_evidence_count: int,
) -> int:
    """Authoritative production completeness verdict executed natively in `rights_partition.mncs`."""
    return _NATIVE_RUNTIME.call_u64(
        "partition_completeness",
        [
            _u64_wire(expected_partitions),
            _u64_wire(valid_partitions),
            _u64_wire(conflict_count),
            _u64_wire(missing_evidence_count),
        ],
    )


# ---------------------------------------------------------------------------
# Canonical Store wire encoders & deterministic serialization helpers
# ---------------------------------------------------------------------------

def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _id12(label: str) -> bytes:
    return hashlib.sha256(label.encode("utf-8")).digest()[:12]


def encode_pj_v1(
    *,
    projection_id: bytes,
    canonical_generation: int,
    observed_generation: int,
    verification: int,
    status: int,
    evidence: bytes,
    supersedes: bytes = b"\x00" * 32,
) -> bytes:
    """Encode a canonical 132-byte Store `store.projection.v1` (`PJ\\x01\\x00`) record."""
    if len(projection_id) != 32 or not any(projection_id):
        raise ValueError("projection_id must be 32 nonzero bytes")
    if len(evidence) != 32 or len(supersedes) != 32:
        raise ValueError("evidence and supersedes must be 32 bytes")
    if verification not in (0, 1, 2) or status not in (0, 1, 2, 3, 4):
        raise ValueError("invalid PJ v1 verification or status code")
    raw = PJ_V1_MAGIC + struct.pack(
        ">32sQQQQ32s32s",
        projection_id,
        canonical_generation,
        observed_generation,
        verification,
        status,
        evidence,
        supersedes,
    )
    assert len(raw) == PJ_V1_SIZE
    return raw


def encode_mr_v2(
    *,
    relation_type: bytes,
    source: bytes,
    target: bytes,
    generation: int,
    provenance: bytes,
    ordinal: int,
    metadata_type: bytes = b"\x00" * 32,
    metadata_root: bytes = b"\x00" * 32,
) -> bytes:
    """Encode a canonical 172-byte Store `store.relationship.v2` (`MR\\x02\\x00`) record."""
    if len(relation_type) != 32 or not any(relation_type):
        raise ValueError("relation_type must be 32 nonzero bytes")
    if len(source) != 12 or len(target) != 12 or len(provenance) != 32:
        raise ValueError("source/target must be 12 bytes and provenance 32 bytes")
    if len(metadata_type) != 32 or len(metadata_root) != 32:
        raise ValueError("metadata_type and metadata_root must be 32 bytes")
    if any(metadata_type) != any(metadata_root):
        raise ValueError("metadata_type and metadata_root must both be zero or both nonzero")
    raw = (
        MR_V2_MAGIC
        + relation_type
        + source
        + target
        + struct.pack(">Q", generation)
        + provenance
        + struct.pack(">Q", ordinal)
        + metadata_type
        + metadata_root
    )
    assert len(raw) == MR_V2_SIZE
    return raw


def working_set_key(resource: str) -> str:
    """Stable working-set root scope for a resource identifier."""
    if ":" in resource:
        parts = resource.split(":")
        return ":".join(parts[:2]) if len(parts) >= 2 else parts[0]
    if "/" in resource:
        parts = resource.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else parts[0]
    return resource


def _relation_wire(r: Relation) -> dict[str, Any]:
    return {
        "participant": r.participant,
        "intent": r.intent,
        "effect": {
            "resource": r.effect.resource,
            "revision": r.effect.revision,
            "kind": r.effect.kind,
        },
        "dimension": r.dimension,
        "verdict": r.verdict.value,
        "evidence": r.evidence,
    }


def _delegation_wire(d: Delegation) -> dict[str, Any]:
    return {
        "participant": d.participant,
        "intent": d.intent,
        "parent": {
            "resource": d.parent.resource,
            "revision": d.parent.revision,
            "kind": d.parent.kind,
        },
        "child": {
            "resource": d.child.resource,
            "revision": d.child.revision,
            "kind": d.child.kind,
        },
        "verdict": d.verdict.value,
        "evidence": d.evidence,
    }


def _relation_from_wire(d: Mapping[str, Any]) -> Relation:
    return Relation(
        participant=str(d["participant"]),
        intent=str(d["intent"]),
        effect=Effect(**d["effect"]),
        dimension=str(d["dimension"]),
        verdict=Verdict(d["verdict"]),
        evidence=str(d["evidence"]),
    )


def _delegation_from_wire(d: Mapping[str, Any]) -> Delegation:
    return Delegation(
        participant=str(d["participant"]),
        intent=str(d["intent"]),
        parent=Effect(**d["parent"]),
        child=Effect(**d["child"]),
        verdict=Verdict(d["verdict"]),
        evidence=str(d["evidence"]),
    )


def _scoped_verify(verify: cont.Verify, boot_epoch: str | None) -> cont.Verify:
    if boot_epoch is None:
        return verify

    def _wrapped(statement: bytes, signature: bytes) -> bool:
        return verify(cont.local_statement(boot_epoch, statement), signature)

    return _wrapped


def _verify_partition_hierarchy(
    snap: Snapshot,
    delegations: tuple[Delegation, ...],
    *,
    evidence_blobs: Mapping[str, bytes],
    verify: cont.Verify | None,
    boot_epoch: str | None = None,
) -> Hierarchy:
    """Canonically construct and cryptographically verify `Hierarchy`.

    Never synthesizes evidence bytes or defaults to an accepting verifier.
    Every delegation edge must have an immutable content-addressed blob whose
    SHA-256 equals `edge.evidence` and whose signature verifies over
    `edge.statement(snap.digest)` (wrapped in `local_statement` if `boot_epoch`
    is set).
    """
    if verify is None:
        raise ValueError(
            "explicit cryptographic verify callback is required to authenticate delegations"
        )

    def _fetch(ref: str) -> bytes:
        if ref not in evidence_blobs:
            raise ValueError(f"missing delegation evidence blob for {ref}")
        return evidence_blobs[ref]

    return Hierarchy(
        snap,
        delegations,
        fetch=_fetch,
        verify=_scoped_verify(verify, boot_epoch),
    )


def _verify_relation_observations(
    relations: Sequence[Relation],
    *,
    policy_id: str,
    generation: int,
    start: int,
    end: int,
    evidence_blobs: Mapping[str, bytes],
    verify: cont.Verify,
    boot_epoch: str | None = None,
) -> None:
    """Verify content-addressed observation signatures for every relation."""
    scoped = _scoped_verify(verify, boot_epoch)

    def _fetch(ref: str) -> bytes:
        if ref not in evidence_blobs:
            raise ValueError(f"missing observation evidence blob for {ref}")
        return evidence_blobs[ref]

    for row in relations:
        stmt = cont.observation(row, policy_id, generation, start, end)
        cont._check(row.evidence, stmt, _fetch, scoped)


def partition_snapshot_for_signing(
    *,
    policy_id: str,
    generation: int,
    start: int,
    end: int,
    relations: Sequence[Relation],
    ancestor_relations: Sequence[Relation] = (),
) -> Snapshot:
    """Construct the exact canonical partition `Snapshot` whose `.digest` delegation
    edges must sign over (`edge.statement(snap.digest)`)."""
    combined = _dedup_sorted_relations([*relations, *ancestor_relations])
    return Snapshot(policy_id, generation, start, end, combined)


def _dedup_sorted_relations(relations: Sequence[Relation]) -> tuple[Relation, ...]:
    unique = dict.fromkeys(
        sorted(
            relations,
            key=lambda r: (
                r.participant,
                r.intent,
                r.effect.resource,
                r.effect.revision,
                r.effect.kind,
                r.dimension,
                r.verdict.value,
                r.evidence,
            ),
        )
    )
    return tuple(unique.keys())


@dataclass(frozen=True)
class PartitionView:
    """One bounded, content-, dependency-, and signature-bound relational partition."""

    partition_id: str
    policy_id: str
    generation: int
    start: int
    end: int
    input_identities: tuple[str, ...]
    input_digest: str
    dependency_identities: tuple[str, ...]
    dependency_digest: str
    row_count: int
    relations: tuple[Relation, ...]
    ancestor_relations: tuple[Relation, ...]
    delegations: tuple[Delegation, ...]
    evidence_refs: tuple[str, ...]
    evidence_blobs: tuple[tuple[str, bytes], ...]
    evidence_complete: bool
    delegations_verified: bool
    revoked: bool
    superseded: bool
    projection_id: bytes
    projection_state_bytes: bytes
    mr_v2_records: tuple[bytes, ...]
    partition_digest: str
    snapshot_digest: str
    hierarchy_digest: str | None = None
    boot_epoch: str | None = None
    supersedes: bytes = b"\x00" * 32
    authority_engine: str = "native-mncs-embed"

    @property
    def is_current(self) -> bool:
        return (
            self.evidence_complete
            and (not self.delegations or self.delegations_verified)
            and not self.revoked
            and not self.superseded
        )

    def _evidence_map(self) -> dict[str, bytes]:
        return dict(self.evidence_blobs)

    def evaluate(
        self,
        request: Request,
        now: int,
        *,
        verify: cont.Verify | None = None,
        fetch: cont.Fetch | None = None,
        current_hierarchy_digest: str | None = None,
        boot_epoch: str | None = None,
        verify_observations: bool = False,
    ) -> Decision:
        """Evaluate a request strictly within this partition's verified bindings.

        Fail-closed rules:
        - Missing evidence, revoked state, or superseded state always refuse.
        - When delegations exist, `verify` MUST be supplied explicitly and every
          delegation signature is verified canonically via `Hierarchy` against
          immutable content-addressed evidence bytes (`sha256(blob) == ref`).
        - If `current_hierarchy_digest` is provided, it must match `hier.digest`
          exactly (preventing altered/replayed delegation graphs).
        """
        if not self.evidence_complete:
            raise ValueError(f"partition {self.partition_id} has missing evidence")
        if self.revoked:
            raise ValueError(f"partition {self.partition_id} is revoked")
        if self.superseded:
            raise ValueError(f"partition {self.partition_id} is superseded")

        combined_relations = _dedup_sorted_relations([*self.relations, *self.ancestor_relations])
        snap = Snapshot(
            self.policy_id,
            self.generation,
            self.start,
            self.end,
            combined_relations,
        )
        if snap.digest != self.snapshot_digest:
            raise ValueError(
                f"partition {self.partition_id} snapshot digest mismatch (altered relations)"
            )

        effective_boot = boot_epoch if boot_epoch is not None else self.boot_epoch
        blobs = self._evidence_map()
        if verify_observations:
            if verify is None:
                raise ValueError("verify callback is required when verify_observations=True")
            _verify_relation_observations(
                combined_relations,
                policy_id=self.policy_id,
                generation=self.generation,
                start=self.start,
                end=self.end,
                evidence_blobs=blobs,
                verify=verify,
                boot_epoch=effective_boot,
            )

        if not self.delegations:
            return snap.evaluate(request, now=now, current_digest=snap.digest)

        if not self.delegations_verified:
            raise ValueError(
                f"partition {self.partition_id} contains unverified delegations"
            )
        if verify is None:
            raise ValueError(
                f"partition {self.partition_id} requires an explicit cryptographic verify callback"
            )

        if fetch is not None:
            hier = Hierarchy(
                snap,
                self.delegations,
                fetch=fetch,
                verify=_scoped_verify(verify, effective_boot),
            )
        else:
            hier = _verify_partition_hierarchy(
                snap,
                self.delegations,
                evidence_blobs=blobs,
                verify=verify,
                boot_epoch=effective_boot,
            )

        expected_hdigest = (
            current_hierarchy_digest
            if current_hierarchy_digest is not None
            else self.hierarchy_digest
        )
        if expected_hdigest is None or hier.digest != expected_hdigest:
            raise ValueError(
                f"partition {self.partition_id} hierarchy digest mismatch"
            )
        return hier.evaluate(request, now=now, current_digest=expected_hdigest).decision

    def to_envelope(self, *, worker_id: str = "local") -> dict[str, Any]:
        """Serialize as a versioned `mncs.rights.partition.output/1` wire envelope,
        including immutable evidence blobs so distributed consumers independently
        re-verify cryptographic delegation signatures."""
        payload = {
            "schema_version": PARTITION_ENVELOPE_SCHEMA,
            "partition_id": self.partition_id,
            "policy_id": self.policy_id,
            "generation": self.generation,
            "start": self.start,
            "end": self.end,
            "input_identities": list(self.input_identities),
            "input_digest": self.input_digest,
            "dependency_identities": list(self.dependency_identities),
            "dependency_digest": self.dependency_digest,
            "row_count": self.row_count,
            "relations": [_relation_wire(r) for r in self.relations],
            "ancestor_relations": [_relation_wire(r) for r in self.ancestor_relations],
            "delegations": [_delegation_wire(d) for d in self.delegations],
            "evidence_refs": list(self.evidence_refs),
            "evidence_blobs_b64": {
                ref: base64.b64encode(data).decode("ascii")
                for ref, data in self.evidence_blobs
            },
            "evidence_complete": self.evidence_complete,
            "delegations_verified": self.delegations_verified,
            "revoked": self.revoked,
            "superseded": self.superseded,
            "projection_id_hex": self.projection_id.hex(),
            "projection_state_hex": self.projection_state_bytes.hex(),
            "mr_v2_hex": [raw.hex() for raw in self.mr_v2_records],
            "snapshot_digest": self.snapshot_digest,
            "hierarchy_digest": self.hierarchy_digest,
            "boot_epoch": self.boot_epoch,
            "supersedes_hex": self.supersedes.hex(),
            "authority_engine": self.authority_engine,
            "worker_id": worker_id,
        }
        payload["partition_digest"] = self.partition_digest
        return payload


@dataclass
class UpdateStats:
    generation: int
    total_partitions: int
    reused_partitions: int
    recomputed_partitions: int
    removed_partitions: int
    missing_evidence_partitions: int
    revoked_partitions: int
    superseded_partitions: int
    invalidation_reasons: dict[str, int] = field(default_factory=dict)
    authority_engine: str = "native-mncs-embed"


def _resolve_dep_pids(dep: str, grouped_keys: Sequence[str]) -> list[str]:
    """Resolve an unsharded working-set dep key to all matching exact/sharded partition IDs."""
    prefix = f"{dep}#"
    return [k for k in grouped_keys if k == dep or k.startswith(prefix)]


def _compute_partition_digest(
    *,
    partition_id: str,
    policy_id: str,
    generation: int,
    input_digest: str,
    dependency_digest: str,
    relations: Sequence[Relation],
    ancestor_relations: Sequence[Relation],
    delegations: Sequence[Delegation],
    evidence_complete: bool,
    delegations_verified: bool,
    revoked: bool,
    superseded: bool,
    hierarchy_digest: str | None = None,
    start: int = 0,
    end: int = 0,
    boot_epoch: str | None = None,
    snapshot_digest: str | None = None,
    supersedes_hex: str | None = None,
    authority_engine: str = "native-mncs-embed",
) -> str:
    return _sha256_hex(
        _canonical_bytes(
            {
                "schema": PARTITION_ENVELOPE_SCHEMA,
                "partition_id": partition_id,
                "policy_id": policy_id,
                "generation": generation,
                "start": start,
                "end": end,
                "boot_epoch": boot_epoch,
                "snapshot_digest": snapshot_digest,
                "supersedes_hex": supersedes_hex,
                "authority_engine": authority_engine,
                "input_digest": input_digest,
                "dependency_digest": dependency_digest,
                "relations": [_relation_wire(r) for r in relations],
                "ancestor_relations": [_relation_wire(r) for r in ancestor_relations],
                "delegations": [_delegation_wire(d) for d in delegations],
                "evidence_complete": evidence_complete,
                "delegations_verified": delegations_verified,
                "revoked": revoked,
                "superseded": superseded,
                "hierarchy_digest": hierarchy_digest,
            }
        )
    )


def _build_partition_view(
    *,
    partition_id: str,
    policy_id: str,
    generation: int,
    start: int,
    end: int,
    relations: Sequence[Relation],
    ancestor_relations: Sequence[Relation],
    delegations: Sequence[Delegation],
    evidence_blobs: Mapping[str, bytes],
    revoked_refs: set[str],
    superseded_refs: set[str],
    dependency_identities: Sequence[str],
    dependency_digest: str,
    max_rows: int = MAX_PARTITION_ROWS,
    supersedes_projection: bytes = b"\x00" * 32,
    verify: cont.Verify | None = None,
    verify_observations: bool = False,
    boot_epoch: str | None = None,
) -> PartitionView:
    row_count = len(relations) + len(delegations)
    if row_count > max_rows:
        raise ValueError(
            f"partition {partition_id} exceeds bounded row ceiling ({row_count} > {max_rows})"
        )

    sorted_rels = _dedup_sorted_relations(relations)
    sorted_anc = _dedup_sorted_relations(ancestor_relations)
    sorted_dels = tuple(
        sorted(
            delegations,
            key=lambda d: (
                d.participant,
                d.intent,
                d.parent.resource,
                d.parent.revision,
                d.parent.kind,
                d.child.resource,
                d.child.revision,
                d.child.kind,
                d.verdict.value,
                d.evidence,
            ),
        )
    )

    ev_refs = sorted(
        {r.evidence for r in sorted_rels}
        | {r.evidence for r in sorted_anc}
        | {d.evidence for d in sorted_dels}
    )
    retained_blobs = tuple(
        (ref, bytes(evidence_blobs[ref]))
        for ref in ev_refs
        if ref in evidence_blobs and isinstance(evidence_blobs[ref], (bytes, bytearray))
    )
    retained_map = dict(retained_blobs)

    evidence_complete = all(
        ref in retained_map and len(retained_map[ref]) > 0 for ref in ev_refs
    )
    revoked = any(ref in revoked_refs for ref in ev_refs)
    superseded = any(ref in superseded_refs for ref in ev_refs)

    combined_rels = _dedup_sorted_relations([*sorted_rels, *sorted_anc])
    if combined_rels:
        snap = Snapshot(policy_id, generation, start, end, combined_rels)
        snapshot_digest = snap.digest
    else:
        snap = None
        snapshot_digest = _sha256_hex(
            _canonical_bytes({"empty": partition_id, "generation": generation})
        )

    # V-0.1: Cryptographic admission verification for observations (optional) and
    # delegations (MANDATORY whenever delegations are present and evidence is present).
    if verify_observations and evidence_complete and not revoked:
        if verify is None:
            raise ValueError("verify callback is required when verify_observations=True")
        _verify_relation_observations(
            combined_rels,
            policy_id=policy_id,
            generation=generation,
            start=start,
            end=end,
            evidence_blobs=retained_map,
            verify=verify,
            boot_epoch=boot_epoch,
        )

    delegations_verified = False
    hierarchy_digest: str | None = None
    if sorted_dels:
        if evidence_complete and not revoked and snap is not None:
            hier = _verify_partition_hierarchy(
                snap,
                sorted_dels,
                evidence_blobs=retained_map,
                verify=verify,
                boot_epoch=boot_epoch,
            )
            delegations_verified = True
            hierarchy_digest = hier.digest
    else:
        delegations_verified = True

    input_ids = tuple(
        sorted(
            {r.effect.resource for r in sorted_rels}
            | {d.parent.resource for d in sorted_dels}
            | {d.child.resource for d in sorted_dels}
            | set(ev_refs)
        )
    )
    input_material = {
        "relations": [_relation_wire(r) for r in sorted_rels],
        "ancestor_relations": [_relation_wire(r) for r in sorted_anc],
        "delegations": [_delegation_wire(d) for d in sorted_dels],
        "evidence": {
            ref: hashlib.sha256(retained_map[ref]).hexdigest()
            if ref in retained_map
            else None
            for ref in ev_refs
        },
        "revoked": revoked,
        "superseded": superseded,
        "hierarchy_digest": hierarchy_digest,
    }
    input_digest = _sha256_hex(_canonical_bytes(input_material))

    # Build canonical MR v2 records for Store/Index wire agreement
    mr_records: list[bytes] = []
    ordinal = 1
    for r in sorted_rels:
        rtype = REL_TYPE_RIGHT if r.dimension == "right" else REL_TYPE_CONSTRAINT
        mr_records.append(
            encode_mr_v2(
                relation_type=rtype,
                source=_id12(f"{r.participant}:{r.intent}"),
                target=_id12(f"{r.effect.resource}:{r.effect.revision}:{r.effect.kind}"),
                generation=generation,
                provenance=_sha256_bytes(r.evidence.encode("utf-8")),
                ordinal=ordinal,
            )
        )
        ordinal += 1
    for d in sorted_dels:
        mr_records.append(
            encode_mr_v2(
                relation_type=REL_TYPE_DELEGATION,
                source=_id12(f"{d.parent.resource}:{d.parent.revision}:{d.parent.kind}"),
                target=_id12(f"{d.child.resource}:{d.child.revision}:{d.child.kind}"),
                generation=generation,
                provenance=_sha256_bytes(d.evidence.encode("utf-8")),
                ordinal=ordinal,
            )
        )
        ordinal += 1

    projection_id = _sha256_bytes(
        f"mncs.rights.partition/{policy_id}/{partition_id}".encode("utf-8")
    )
    if not evidence_complete or (sorted_dels and not delegations_verified and not revoked):
        pj_ver, pj_status = VERIFY_FAILED, STATUS_INCOMPLETE
    elif revoked:
        pj_ver, pj_status = VERIFY_FAILED, STATUS_REVOKED
    elif superseded:
        pj_ver, pj_status = VERIFY_VERIFIED, STATUS_SUPERSEDED
    else:
        pj_ver, pj_status = VERIFY_VERIFIED, STATUS_CURRENT

    # Avoid self-referential PJ v1 supersedes pointers (same policy/partition id across generations).
    effective_supersedes = (
        supersedes_projection
        if supersedes_projection != projection_id
        else _sha256_bytes(f"mncs.rights.partition/{policy_id}/{partition_id}/gen/{generation - 1}".encode("utf-8"))
        if generation > 1 and superseded
        else b"\x00" * 32
    )
    part_digest = _compute_partition_digest(
        partition_id=partition_id,
        policy_id=policy_id,
        generation=generation,
        start=start,
        end=end,
        boot_epoch=boot_epoch,
        snapshot_digest=snapshot_digest,
        supersedes_hex=effective_supersedes.hex(),
        authority_engine="native-mncs-embed",
        input_digest=input_digest,
        dependency_digest=dependency_digest,
        relations=sorted_rels,
        ancestor_relations=sorted_anc,
        delegations=sorted_dels,
        evidence_complete=evidence_complete,
        delegations_verified=delegations_verified,
        revoked=revoked,
        superseded=superseded,
        hierarchy_digest=hierarchy_digest,
    )
    pj_bytes = encode_pj_v1(
        projection_id=projection_id,
        canonical_generation=generation,
        observed_generation=generation,
        verification=pj_ver,
        status=pj_status,
        evidence=_sha256_bytes(part_digest.encode("utf-8")),
        supersedes=effective_supersedes,
    )

    return PartitionView(
        partition_id=partition_id,
        policy_id=policy_id,
        generation=generation,
        start=start,
        end=end,
        input_identities=input_ids,
        input_digest=input_digest,
        dependency_identities=tuple(sorted(set(dependency_identities))),
        dependency_digest=dependency_digest,
        row_count=row_count,
        relations=sorted_rels,
        ancestor_relations=sorted_anc,
        delegations=sorted_dels,
        evidence_refs=tuple(ev_refs),
        evidence_blobs=retained_blobs,
        evidence_complete=evidence_complete,
        delegations_verified=delegations_verified,
        revoked=revoked,
        superseded=superseded,
        projection_id=projection_id,
        projection_state_bytes=pj_bytes,
        mr_v2_records=tuple(mr_records),
        partition_digest=part_digest,
        snapshot_digest=snapshot_digest,
        hierarchy_digest=hierarchy_digest,
        boot_epoch=boot_epoch,
        supersedes=effective_supersedes,
        authority_engine="native-mncs-embed",
    )


def _group_working_sets(
    relations: Sequence[Relation],
    delegations: Sequence[Delegation],
    *,
    max_rows: int = MAX_PARTITION_ROWS,
) -> tuple[
    dict[str, tuple[list[Relation], list[Relation], list[Delegation]]],
    dict[str, set[str]],
]:
    """Partition relations & delegations by working-set root with transitive ancestor bindings."""
    buckets: dict[str, tuple[list[Relation], list[Delegation]]] = {}
    upstream_deps: dict[str, set[str]] = {}

    for r in relations:
        ws = working_set_key(r.effect.resource)
        buckets.setdefault(ws, ([], []))[0].append(r)
        upstream_deps.setdefault(ws, set())

    for d in delegations:
        ws_parent = working_set_key(d.parent.resource)
        ws_child = working_set_key(d.child.resource)
        buckets.setdefault(ws_child, ([], []))[1].append(d)
        upstream_deps.setdefault(ws_child, set())
        if ws_parent != ws_child:
            upstream_deps[ws_child].add(ws_parent)
            buckets.setdefault(ws_parent, ([], []))
            upstream_deps.setdefault(ws_parent, set())

    # Compute transitive upstream closure per working set (bounded BFS, cycle-safe)
    transitive: dict[str, set[str]] = {}
    for ws in sorted(buckets):
        visited: set[str] = set()
        queue = list(sorted(upstream_deps.get(ws, ())))
        while queue:
            cur = queue.pop(0)
            if cur in visited or cur == ws:
                continue
            visited.add(cur)
            for nxt in sorted(upstream_deps.get(cur, ())):
                if nxt not in visited:
                    queue.append(nxt)
        transitive[ws] = visited

    # Collect ancestor relations needed for self-contained Hierarchy evaluation
    bounded: dict[str, tuple[list[Relation], list[Relation], list[Delegation]]] = {}
    bounded_deps: dict[str, set[str]] = {}
    for ws in sorted(buckets):
        rels, dels = buckets[ws]
        anc_rels: list[Relation] = []
        if dels:
            for dep_ws in sorted(transitive[ws]):
                anc_rels.extend(buckets.get(dep_ws, ([], []))[0])
        total = len(rels) + len(dels)
        if total <= max_rows:
            bounded[ws] = (rels, anc_rels, dels)
            bounded_deps[ws] = set(transitive[ws])
            continue
        sorted_r = sorted(
            rels, key=lambda r: (r.effect.resource, r.participant, r.intent, r.dimension)
        )
        sorted_d = sorted(
            dels, key=lambda d: (d.child.resource, d.parent.resource, d.participant)
        )
        shard_idx = 0
        r_off = 0
        d_off = 0
        while r_off < len(sorted_r) or d_off < len(sorted_d):
            take_r = sorted_r[r_off : r_off + max_rows]
            r_off += len(take_r)
            rem = max_rows - len(take_r)
            take_d = sorted_d[d_off : d_off + rem] if rem > 0 else []
            d_off += len(take_d)
            pid = f"{ws}#{shard_idx:04d}"
            bounded[pid] = (take_r, list(anc_rels) if take_d else [], take_d)
            bounded_deps[pid] = set(transitive[ws])
            shard_idx += 1

    return bounded, bounded_deps


class IncrementalPartitionIndex:
    """Dependency-keyed incremental relational partition index (<= 65,536 rows/partition).

    Uses native `language/rights_partition.mncs` for every invalidation decision and
    cryptographically verifies every delegation edge via `Hierarchy`.
    """

    def __init__(self, policy_id: str, *, max_rows: int = MAX_PARTITION_ROWS):
        if not 1 <= max_rows <= MAX_PARTITION_ROWS:
            raise ValueError(f"max_rows must be in 1..{MAX_PARTITION_ROWS}")
        self.policy_id = policy_id
        self.max_rows = max_rows
        self.generation: int = 0
        self.partitions: dict[str, PartitionView] = {}
        self.last_stats: UpdateStats | None = None
        self._last_verify_observations: bool = False

    def update(
        self,
        *,
        generation: int,
        start: int,
        end: int,
        relations: Sequence[Relation],
        delegations: Sequence[Delegation] = (),
        evidence_blobs: Mapping[str, bytes],
        revoked_refs: Sequence[str] = (),
        superseded_refs: Sequence[str] = (),
        verify: cont.Verify | None = None,
        verify_observations: bool = False,
        boot_epoch: str | None = None,
        force_full_recompute: bool = False,
    ) -> UpdateStats:
        """Incrementally update working-set partitions using native invalidation policy."""
        revoked_set = set(revoked_refs)
        superseded_set = set(superseded_refs)
        discontinuity = (
            self.generation > 0
            and (generation <= self.generation or generation > self.generation + 1)
        )

        grouped, trans_deps = _group_working_sets(
            relations, delegations, max_rows=self.max_rows
        )

        ws_input_digest: dict[str, str] = {}
        ws_meta: dict[str, tuple[bool, bool, bool]] = {}
        for pid, (rels, anc_rels, dels) in grouped.items():
            sorted_rels = _dedup_sorted_relations(rels)
            sorted_anc = _dedup_sorted_relations(anc_rels)
            sorted_dels = tuple(
                sorted(
                    dels,
                    key=lambda d: (
                        d.participant,
                        d.intent,
                        d.parent.resource,
                        d.parent.revision,
                        d.parent.kind,
                        d.child.resource,
                        d.child.revision,
                        d.child.kind,
                        d.verdict.value,
                        d.evidence,
                    ),
                )
            )
            ev_refs = sorted(
                {r.evidence for r in sorted_rels}
                | {r.evidence for r in sorted_anc}
                | {d.evidence for d in sorted_dels}
            )
            ev_ok = all(
                ref in evidence_blobs and len(evidence_blobs[ref]) > 0 for ref in ev_refs
            )
            rev = any(ref in revoked_set for ref in ev_refs)
            sup = any(ref in superseded_set for ref in ev_refs)
            ws_meta[pid] = (ev_ok, rev, sup)
            ws_input_digest[pid] = _sha256_hex(
                _canonical_bytes(
                    {
                        "relations": [_relation_wire(r) for r in sorted_rels],
                        "ancestor_relations": [_relation_wire(r) for r in sorted_anc],
                        "delegations": [_delegation_wire(d) for d in sorted_dels],
                        "evidence": {
                            ref: hashlib.sha256(evidence_blobs[ref]).hexdigest()
                            if ref in evidence_blobs
                            else None
                            for ref in ev_refs
                        },
                        "revoked": rev,
                        "superseded": sup,
                    }
                )
            )

        new_partitions: dict[str, PartitionView] = {}
        reused = 0
        recomputed = 0
        missing_ev = 0
        revoked_cnt = 0
        superseded_cnt = 0
        reasons: dict[str, int] = {}

        grouped_keys = sorted(grouped)
        for pid in grouped_keys:
            rels, anc_rels, dels = grouped[pid]
            raw_dep_ids = sorted(trans_deps.get(pid, set()))
            dep_ids: list[str] = []
            for dep in raw_dep_ids:
                matches = _resolve_dep_pids(dep, grouped_keys)
                dep_ids.extend(matches if matches else [dep])
            dep_ids = sorted(set(dep_ids))
            dep_digest = _sha256_hex(
                _canonical_bytes(
                    {dep: ws_input_digest.get(dep, "absent") for dep in dep_ids}
                )
            )
            ev_ok, rev, sup = ws_meta[pid]
            upstream_rev = any(
                ws_meta.get(dep, (True, False, False))[1] for dep in dep_ids
            )
            upstream_missing = any(
                not ws_meta.get(dep, (True, False, False))[0] for dep in dep_ids
            )
            effective_rev = rev or upstream_rev
            effective_ev_ok = ev_ok and not upstream_missing

            prev = self.partitions.get(pid)
            # Re-bind signature verification when delegations exist and generation changed
            # (because delegation statements commit to `snap.digest`, which commits to `generation`!).
            gen_matches = (
                prev is not None
                and not discontinuity
                and prev.start == start
                and prev.end == end
                and prev.boot_epoch == boot_epoch
                and (not dels or prev.generation == generation)
            )
            if prev is not None and not force_full_recompute and not (verify_observations and not self._last_verify_observations):
                prev_raw_input_digest = _sha256_hex(
                    _canonical_bytes(
                        {
                            "relations": [_relation_wire(r) for r in prev.relations],
                            "ancestor_relations": [
                                _relation_wire(r) for r in prev.ancestor_relations
                            ],
                            "delegations": [_delegation_wire(d) for d in prev.delegations],
                            "evidence": {
                                ref: hashlib.sha256(dict(prev.evidence_blobs)[ref]).hexdigest()
                                if ref in dict(prev.evidence_blobs)
                                else None
                                for ref in prev.evidence_refs
                            },
                            "revoked": prev.revoked,
                            "superseded": prev.superseded,
                        }
                    )
                )
                verdict = invalidation_verdict_policy(
                    input_digest_matches=(prev_raw_input_digest == ws_input_digest[pid]),
                    dependency_digest_matches=(prev.dependency_digest == dep_digest),
                    generation_matches=gen_matches,
                    evidence_present=effective_ev_ok,
                    revoked=effective_rev,
                    superseded=sup,
                )
            else:
                verdict = INV_INPUT_CHANGED

            if verdict == INV_REUSE and prev is not None:
                new_partitions[pid] = prev
                reused += 1
                reasons[pid] = INV_REUSE
                continue

            supersedes_ptr = prev.projection_id if prev is not None else b"\x00" * 32
            effective_rev_refs = set(revoked_set)
            effective_ev_blobs = dict(evidence_blobs)
            if upstream_rev and rels:
                effective_rev_refs.add(rels[0].evidence)
            elif upstream_rev and dels:
                effective_rev_refs.add(dels[0].evidence)
            if upstream_missing and rels:
                effective_ev_blobs.pop(rels[0].evidence, None)
            elif upstream_missing and dels:
                effective_ev_blobs.pop(dels[0].evidence, None)

            view = _build_partition_view(
                partition_id=pid,
                policy_id=self.policy_id,
                generation=generation,
                start=start,
                end=end,
                relations=rels,
                ancestor_relations=anc_rels,
                delegations=dels,
                evidence_blobs=effective_ev_blobs,
                revoked_refs=effective_rev_refs,
                superseded_refs=superseded_set,
                dependency_identities=dep_ids,
                dependency_digest=dep_digest,
                max_rows=self.max_rows,
                supersedes_projection=supersedes_ptr,
                verify=verify,
                verify_observations=verify_observations,
                boot_epoch=boot_epoch,
            )
            new_partitions[pid] = view
            recomputed += 1
            reasons[pid] = verdict
            if not view.evidence_complete:
                missing_ev += 1
            if view.revoked:
                revoked_cnt += 1
            if view.superseded:
                superseded_cnt += 1

        removed = len(set(self.partitions) - set(new_partitions))
        self.partitions = new_partitions
        self.generation = generation
        self._last_verify_observations = verify_observations
        stats = UpdateStats(
            generation=generation,
            total_partitions=len(new_partitions),
            reused_partitions=reused,
            recomputed_partitions=recomputed,
            removed_partitions=removed,
            missing_evidence_partitions=missing_ev,
            revoked_partitions=revoked_cnt,
            superseded_partitions=superseded_cnt,
            invalidation_reasons=reasons,
            authority_engine="native-mncs-embed",
        )
        self.last_stats = stats
        return stats

    def canonical_state_digest(self) -> str:
        """Deterministic digest across all partitions (independent of reuse vs full rebuild)."""
        summary = {
            pid: {
                "dependency_digest": v.dependency_digest,
                "row_count": v.row_count,
                "evidence_complete": v.evidence_complete,
                "delegations_verified": v.delegations_verified,
                "revoked": v.revoked,
                "superseded": v.superseded,
                "relations": [_relation_wire(r) for r in v.relations],
                "ancestor_relations": [_relation_wire(r) for r in v.ancestor_relations],
                "delegations": [_delegation_wire(d) for d in v.delegations],
            }
            for pid, v in sorted(self.partitions.items())
        }
        return _sha256_hex(_canonical_bytes(summary))

    def verify_against_full_reconstruction(
        self,
        *,
        generation: int,
        start: int,
        end: int,
        relations: Sequence[Relation],
        delegations: Sequence[Delegation] = (),
        evidence_blobs: Mapping[str, bytes],
        revoked_refs: Sequence[str] = (),
        superseded_refs: Sequence[str] = (),
        verify: cont.Verify | None = None,
        verify_observations: bool = False,
        boot_epoch: str | None = None,
    ) -> bool:
        """Differential check: incremental partition state matches fresh full reconstruction."""
        fresh = IncrementalPartitionIndex(self.policy_id, max_rows=self.max_rows)
        fresh.update(
            generation=generation,
            start=start,
            end=end,
            relations=relations,
            delegations=delegations,
            evidence_blobs=evidence_blobs,
            revoked_refs=revoked_refs,
            superseded_refs=superseded_refs,
            verify=verify,
            verify_observations=verify_observations,
            boot_epoch=boot_epoch,
            force_full_recompute=True,
        )
        return self.canonical_state_digest() == fresh.canonical_state_digest()


class DistributedRightsConsumer:
    """Bounded, idempotent, cryptographically verifying consumer of `mncs.rights.partition.output/1`."""

    def __init__(
        self,
        *,
        policy_id: str,
        expected_generation: int,
        expected_partitions: Sequence[str],
        max_rows: int = MAX_PARTITION_ROWS,
        verify: cont.Verify | None = None,
        verify_observations: bool = False,
        boot_epoch: str | None = None,
    ):
        self.policy_id = policy_id
        self.expected_generation = expected_generation
        self.expected_partitions = tuple(sorted(set(expected_partitions)))
        self.max_rows = max_rows
        self._verify = verify
        self._verify_observations = verify_observations
        self._boot_epoch = boot_epoch
        self._admitted: dict[str, dict[str, Any]] = {}
        self._conflicts: dict[str, list[str]] = {}
        self._missing_evidence: set[str] = set()
        self.duplicates_ignored = 0
        self.stale_rejected = 0
        self.future_rejected = 0
        self.revoked_rejected = 0
        self.over_budget_rejected = 0
        self.tampered_rejected = 0
        self.auth_rejected = 0
        self.authority_engine = "native-mncs-embed"

    def consume(
        self,
        envelope: dict[str, Any],
        *,
        verify: cont.Verify | None = None,
        expected_hierarchy_digest: str | None = None,
    ) -> tuple[str, int]:
        if envelope.get("schema_version") != PARTITION_ENVELOPE_SCHEMA:
            self.tampered_rejected += 1
            return ("invalid_schema", -1)
        pid = str(envelope.get("partition_id", ""))
        if pid not in self.expected_partitions or envelope.get("policy_id") != self.policy_id:
            self.tampered_rejected += 1
            return ("unknown_partition", -1)

        try:
            rels = _dedup_sorted_relations([_relation_from_wire(r) for r in envelope["relations"]])
            anc_rels = _dedup_sorted_relations(
                [_relation_from_wire(r) for r in envelope.get("ancestor_relations", ())]
            )
            dels = tuple(_delegation_from_wire(d) for d in envelope["delegations"])
        except (KeyError, TypeError, ValueError):
            self.tampered_rejected += 1
            return ("malformed_rows", -1)

        expected_digest = _compute_partition_digest(
            partition_id=pid,
            policy_id=self.policy_id,
            generation=int(envelope["generation"]),
            start=int(envelope["start"]),
            end=int(envelope["end"]),
            boot_epoch=envelope.get("boot_epoch"),
            snapshot_digest=envelope.get("snapshot_digest"),
            supersedes_hex=str(envelope.get("supersedes_hex", "00" * 32)),
            authority_engine=str(envelope.get("authority_engine", "native-mncs-embed")),
            input_digest=str(envelope["input_digest"]),
            dependency_digest=str(envelope["dependency_digest"]),
            relations=rels,
            ancestor_relations=anc_rels,
            delegations=dels,
            evidence_complete=bool(envelope["evidence_complete"]),
            delegations_verified=bool(envelope.get("delegations_verified", not dels)),
            revoked=bool(envelope["revoked"]),
            superseded=bool(envelope["superseded"]),
            hierarchy_digest=envelope.get("hierarchy_digest"),
        )
        if envelope.get("partition_digest") != expected_digest:
            self.tampered_rejected += 1
            return ("tampered", -1)
        if int(envelope["row_count"]) != len(rels) + len(dels):
            self.tampered_rejected += 1
            return ("row_count_mismatch", -1)

        existing = self._admitted.get(pid)
        verdict = admit_partition_policy(
            expected_generation=self.expected_generation,
            delivered_generation=int(envelope["generation"]),
            row_count=int(envelope["row_count"]),
            max_rows=self.max_rows,
            already_received=(existing is not None),
            digest_matches=(existing is not None and existing["partition_digest"] == expected_digest),
            revoked_input=bool(envelope["revoked"]),
        )
        if verdict == ADMIT_REVOKED:
            self.revoked_rejected += 1
            return ("revoked_rejected", verdict)
        if verdict == ADMIT_STALE:
            self.stale_rejected += 1
            return ("stale", verdict)
        if verdict == ADMIT_FUTURE:
            self.future_rejected += 1
            return ("future", verdict)
        if verdict == ADMIT_OVER_BUDGET:
            self.over_budget_rejected += 1
            return ("over_budget", verdict)
        if verdict == ADMIT_DUPLICATE:
            self.duplicates_ignored += 1
            return ("duplicate_idempotent", verdict)
        if verdict == ADMIT_CONFLICT:
            self._conflicts.setdefault(pid, []).append(expected_digest)
            return ("conflict", verdict)

        if not bool(envelope["evidence_complete"]):
            self._missing_evidence.add(pid)
            return ("missing_evidence", COMP_MISSING_EVIDENCE)

        # V-0.1: Independently verify snapshot digest & cryptographic delegation signatures
        # inside the distributed consumer (never trusting producer flags alone!).
        combined_rels = _dedup_sorted_relations([*rels, *anc_rels])
        raw_blobs_b64 = envelope.get("evidence_blobs_b64") or {}
        try:
            blobs = {
                str(ref): base64.b64decode(val.encode("ascii"), validate=True)
                for ref, val in raw_blobs_b64.items()
            }
        except Exception:
            self.auth_rejected += 1
            return ("invalid_evidence_encoding", -1)

        effective_verify = verify if verify is not None else self._verify
        wire_boot = envelope.get("boot_epoch")
        if self._boot_epoch is not None and wire_boot is not None and wire_boot != self._boot_epoch:
            self.auth_rejected += 1
            return ("boot_epoch_mismatch", -1)
        effective_boot = self._boot_epoch if self._boot_epoch is not None else wire_boot

        if combined_rels:
            snap = Snapshot(
                self.policy_id,
                int(envelope["generation"]),
                int(envelope["start"]),
                int(envelope["end"]),
                combined_rels,
            )
            if snap.digest != envelope.get("snapshot_digest"):
                self.tampered_rejected += 1
                return ("snapshot_digest_mismatch", -1)
            if self._verify_observations:
                if effective_verify is None:
                    self.auth_rejected += 1
                    return ("missing_verifier", -1)
                try:
                    _verify_relation_observations(
                        combined_rels,
                        policy_id=self.policy_id,
                        generation=int(envelope["generation"]),
                        start=int(envelope["start"]),
                        end=int(envelope["end"]),
                        evidence_blobs=blobs,
                        verify=effective_verify,
                        boot_epoch=effective_boot,
                    )
                except ValueError:
                    self.auth_rejected += 1
                    return ("invalid_observation_signature", -1)
            if dels:
                try:
                    hier = _verify_partition_hierarchy(
                        snap,
                        dels,
                        evidence_blobs=blobs,
                        verify=effective_verify,
                        boot_epoch=effective_boot,
                    )
                except ValueError:
                    self.auth_rejected += 1
                    return ("invalid_delegation_signature", -1)
                if envelope.get("hierarchy_digest") != hier.digest:
                    self.auth_rejected += 1
                    return ("hierarchy_digest_mismatch", -1)
                if expected_hierarchy_digest is not None and hier.digest != expected_hierarchy_digest:
                    self.auth_rejected += 1
                    return ("unexpected_hierarchy_digest", -1)
        elif dels:
            self.auth_rejected += 1
            return ("delegation_without_snapshot", -1)

        self._missing_evidence.discard(pid)
        self._admitted[pid] = envelope
        return ("admitted", ADMIT_OK)

    def reconstruct_view(
        self,
        partition_id: str,
        *,
        verify: cont.Verify | None = None,
    ) -> PartitionView:
        """Reconstruct a verified `PartitionView` from an admitted wire envelope."""
        if partition_id not in self._admitted:
            raise KeyError(f"partition {partition_id} not admitted")
        env = self._admitted[partition_id]
        rels = _dedup_sorted_relations([_relation_from_wire(r) for r in env["relations"]])
        anc_rels = _dedup_sorted_relations(
            [_relation_from_wire(r) for r in env.get("ancestor_relations", ())]
        )
        dels = tuple(_delegation_from_wire(d) for d in env["delegations"])
        raw_blobs = env.get("evidence_blobs_b64") or {}
        blobs = tuple(
            (str(ref), base64.b64decode(val.encode("ascii"), validate=True))
            for ref, val in sorted(raw_blobs.items())
        )
        eff_verify = verify if verify is not None else self._verify
        eff_boot = self._boot_epoch if self._boot_epoch is not None else env.get("boot_epoch")
        combined_rels = _dedup_sorted_relations([*rels, *anc_rels])
        if dels and eff_verify is not None and combined_rels:
            snap = Snapshot(
                self.policy_id,
                int(env["generation"]),
                int(env["start"]),
                int(env["end"]),
                combined_rels,
            )
            hier = _verify_partition_hierarchy(
                snap,
                dels,
                evidence_blobs=dict(blobs),
                verify=eff_verify,
                boot_epoch=eff_boot,
            )
            if env.get("hierarchy_digest") != hier.digest:
                raise ValueError(f"partition {partition_id} hierarchy digest mismatch on reconstruction")
        elif dels and bool(env.get("delegations_verified", False)) is not True:
            raise ValueError(f"partition {partition_id} contains unverified delegations on reconstruction")
        return PartitionView(
            partition_id=str(env["partition_id"]),
            policy_id=str(env["policy_id"]),
            generation=int(env["generation"]),
            start=int(env["start"]),
            end=int(env["end"]),
            input_identities=tuple(env["input_identities"]),
            input_digest=str(env["input_digest"]),
            dependency_identities=tuple(env["dependency_identities"]),
            dependency_digest=str(env["dependency_digest"]),
            row_count=int(env["row_count"]),
            relations=rels,
            ancestor_relations=anc_rels,
            delegations=dels,
            evidence_refs=tuple(env["evidence_refs"]),
            evidence_blobs=blobs,
            evidence_complete=bool(env["evidence_complete"]),
            delegations_verified=bool(env.get("delegations_verified", not dels)),
            revoked=bool(env["revoked"]),
            superseded=bool(env["superseded"]),
            projection_id=bytes.fromhex(str(env["projection_id_hex"])),
            projection_state_bytes=bytes.fromhex(str(env["projection_state_hex"])),
            mr_v2_records=tuple(bytes.fromhex(x) for x in env["mr_v2_hex"]),
            partition_digest=str(env["partition_digest"]),
            snapshot_digest=str(env["snapshot_digest"]),
            hierarchy_digest=env.get("hierarchy_digest"),
            boot_epoch=env.get("boot_epoch"),
            supersedes=bytes.fromhex(str(env.get("supersedes_hex", "00" * 32))),
            authority_engine=str(env.get("authority_engine", "native-mncs-embed")),
        )

    def completeness(self) -> int:
        return partition_completeness_policy(
            expected_partitions=len(self.expected_partitions),
            valid_partitions=len(self._admitted),
            conflict_count=sum(len(v) for v in self._conflicts.values()),
            missing_evidence_count=len(self._missing_evidence),
        )

    def canonical_state_digest(self) -> str:
        verdict = self.completeness()
        if verdict != COMP_COMPLETE:
            raise ValueError(f"distributed rights merge incomplete/invalid (verdict={verdict})")
        summary = {
            pid: {
                "dependency_digest": env["dependency_digest"],
                "row_count": env["row_count"],
                "evidence_complete": env["evidence_complete"],
                "delegations_verified": env.get("delegations_verified", True),
                "revoked": env["revoked"],
                "superseded": env["superseded"],
                "relations": env["relations"],
                "ancestor_relations": env.get("ancestor_relations", []),
                "delegations": env["delegations"],
            }
            for pid, env in sorted(self._admitted.items())
        }
        return _sha256_hex(_canonical_bytes(summary))
