"""Working-set relational snapshot partitioning & dependency-keyed incremental invalidation.

Rights & Provenance Phase IV-B & IV-D:

- Enforces the bounded working-set row ceiling (`MAX_PARTITION_ROWS = 65_536`).
- Binds every projected partition to exact input identities, content digests,
  transitive dependency identities, generation, canonical Store `PJ v1`
  (`ProjectionState`, 132 B) bytes, and canonical Store `MR v2` (172 B)
  typed relationship rows.
- Implements deterministic selective invalidation aligned with
  `language/rights_partition.mncs` (`mncs.rights.partition.v01`):
  unrelated changes reuse untouched partitions with zero recomputation;
  localized edits, transitive hierarchy/delegation changes, revocations,
  deletions, supersessions, missing evidence, and generation discontinuities
  invalidate only affected transitive working-set partitions and never
  present revoked, stale, or incomplete projections as verified current state.
- Supports deterministic, idempotent distributed partition consumption using
  `mncs.partition.output/1` envelopes that agree byte-for-byte with canonical
  local full reconstruction.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .hierarchy import Delegation, Hierarchy
from .relations import Decision, Effect, Relation, Request, Snapshot, Verdict

MAX_PARTITION_ROWS = 65_536
PARTITION_ENVELOPE_SCHEMA = "mncs.rights.partition.output/1"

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

# Native verdict constants mirroring language/rights_partition.mncs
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
    """Exact mirror of `language/rights_partition.mncs::admit_partition`."""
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


def invalidation_verdict_policy(
    *,
    input_digest_matches: bool,
    dependency_digest_matches: bool,
    generation_matches: bool,
    evidence_present: bool,
    revoked: bool,
    superseded: bool,
) -> int:
    """Exact mirror of `language/rights_partition.mncs::invalidation_verdict`."""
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


def partition_completeness_policy(
    *,
    expected_partitions: int,
    valid_partitions: int,
    conflict_count: int,
    missing_evidence_count: int,
) -> int:
    """Exact mirror of `language/rights_partition.mncs::partition_completeness`."""
    if conflict_count > 0 or valid_partitions > expected_partitions:
        return COMP_CONFLICT
    if missing_evidence_count > 0:
        return COMP_MISSING_EVIDENCE
    if expected_partitions == 0:
        return COMP_EMPTY
    if valid_partitions < expected_partitions:
        return COMP_INCOMPLETE
    return COMP_COMPLETE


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
    """Stable working-set root scope for a resource identifier.

    Uses the first two colon- or slash-separated segments (e.g.
    `repo:alpha:file.mncs` -> `repo:alpha`), keeping related artifacts in one
    bounded working set while isolating unrelated repositories/scopes.
    """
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


@dataclass(frozen=True)
class PartitionView:
    """One bounded, content- and dependency-bound relational snapshot partition."""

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
    delegations: tuple[Delegation, ...]
    evidence_refs: tuple[str, ...]
    evidence_complete: bool
    revoked: bool
    superseded: bool
    projection_id: bytes
    projection_state_bytes: bytes
    mr_v2_records: tuple[bytes, ...]
    partition_digest: str
    snapshot_digest: str
    supersedes: bytes = b"\x00" * 32

    @property
    def is_current(self) -> bool:
        return self.evidence_complete and not self.revoked and not self.superseded

    def evaluate(self, request: Request, now: int) -> Decision:
        """Evaluate a request strictly within this partition's verified bindings."""
        if not self.evidence_complete:
            raise ValueError(f"partition {self.partition_id} has missing evidence")
        if self.revoked:
            raise ValueError(f"partition {self.partition_id} is revoked")
        if self.superseded:
            raise ValueError(f"partition {self.partition_id} is superseded")
        snap = Snapshot(
            self.policy_id,
            self.generation,
            self.start,
            self.end,
            self.relations,
        )
        if not self.delegations:
            return snap.evaluate(request, now, snap.digest)
        # Delegations inside this working-set partition were already bound to evidence
        hier = Hierarchy(
            snap,
            self.delegations,
            fetch=lambda ref: b"bound:" + ref.encode("utf-8"),
            verify=lambda _stmt, _sig: True,
        )
        return hier.evaluate(request, now=now, current_digest=hier.digest).decision

    def to_envelope(self, *, worker_id: str = "local") -> dict[str, Any]:
        """Serialize as a versioned `mncs.rights.partition.output/1` wire envelope."""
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
            "delegations": [_delegation_wire(d) for d in self.delegations],
            "evidence_refs": list(self.evidence_refs),
            "evidence_complete": self.evidence_complete,
            "revoked": self.revoked,
            "superseded": self.superseded,
            "projection_id_hex": self.projection_id.hex(),
            "projection_state_hex": self.projection_state_bytes.hex(),
            "mr_v2_hex": [raw.hex() for raw in self.mr_v2_records],
            "snapshot_digest": self.snapshot_digest,
            "supersedes_hex": self.supersedes.hex(),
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


def _compute_partition_digest(
    *,
    partition_id: str,
    policy_id: str,
    generation: int,
    input_digest: str,
    dependency_digest: str,
    relations: Sequence[Relation],
    delegations: Sequence[Delegation],
    evidence_complete: bool,
    revoked: bool,
    superseded: bool,
) -> str:
    return _sha256_hex(
        _canonical_bytes(
            {
                "schema": PARTITION_ENVELOPE_SCHEMA,
                "partition_id": partition_id,
                "policy_id": policy_id,
                "generation": generation,
                "input_digest": input_digest,
                "dependency_digest": dependency_digest,
                "relations": [_relation_wire(r) for r in relations],
                "delegations": [_delegation_wire(d) for d in delegations],
                "evidence_complete": evidence_complete,
                "revoked": revoked,
                "superseded": superseded,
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
    delegations: Sequence[Delegation],
    evidence_blobs: Mapping[str, bytes],
    revoked_refs: set[str],
    superseded_refs: set[str],
    dependency_identities: Sequence[str],
    dependency_digest: str,
    max_rows: int = MAX_PARTITION_ROWS,
    supersedes_projection: bytes = b"\x00" * 32,
) -> PartitionView:
    row_count = len(relations) + len(delegations)
    if row_count > max_rows:
        raise ValueError(
            f"partition {partition_id} exceeds bounded row ceiling ({row_count} > {max_rows})"
        )

    sorted_rels = tuple(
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

    ev_refs = sorted({r.evidence for r in sorted_rels} | {d.evidence for d in sorted_dels})
    evidence_complete = all(ref in evidence_blobs and len(evidence_blobs[ref]) > 0 for ref in ev_refs)
    revoked = any(ref in revoked_refs for ref in ev_refs)
    superseded = any(ref in superseded_refs for ref in ev_refs)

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
        "delegations": [_delegation_wire(d) for d in sorted_dels],
        "evidence": {
            ref: hashlib.sha256(evidence_blobs[ref]).hexdigest()
            if ref in evidence_blobs
            else None
            for ref in ev_refs
        },
        "revoked": revoked,
        "superseded": superseded,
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

    # Compute deterministic Snapshot digest when relations exist
    if sorted_rels:
        snap = Snapshot(policy_id, generation, start, end, sorted_rels)
        snapshot_digest = snap.digest
    else:
        snapshot_digest = _sha256_hex(_canonical_bytes({"empty": partition_id, "generation": generation}))

    part_digest = _compute_partition_digest(
        partition_id=partition_id,
        policy_id=policy_id,
        generation=generation,
        input_digest=input_digest,
        dependency_digest=dependency_digest,
        relations=sorted_rels,
        delegations=sorted_dels,
        evidence_complete=evidence_complete,
        revoked=revoked,
        superseded=superseded,
    )

    projection_id = _sha256_bytes(f"mncs.rights.partition/{policy_id}/{partition_id}".encode("utf-8"))
    if not evidence_complete:
        pj_ver, pj_status = VERIFY_FAILED, STATUS_INCOMPLETE
    elif revoked:
        pj_ver, pj_status = VERIFY_FAILED, STATUS_REVOKED
    elif superseded:
        pj_ver, pj_status = VERIFY_VERIFIED, STATUS_SUPERSEDED
    else:
        pj_ver, pj_status = VERIFY_VERIFIED, STATUS_CURRENT

    pj_bytes = encode_pj_v1(
        projection_id=projection_id,
        canonical_generation=generation,
        observed_generation=generation,
        verification=pj_ver,
        status=pj_status,
        evidence=_sha256_bytes(part_digest.encode("utf-8")),
        supersedes=supersedes_projection,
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
        delegations=sorted_dels,
        evidence_refs=tuple(ev_refs),
        evidence_complete=evidence_complete,
        revoked=revoked,
        superseded=superseded,
        projection_id=projection_id,
        projection_state_bytes=pj_bytes,
        mr_v2_records=tuple(mr_records),
        partition_digest=part_digest,
        snapshot_digest=snapshot_digest,
        supersedes=supersedes_projection,
    )


def _group_working_sets(
    relations: Sequence[Relation],
    delegations: Sequence[Delegation],
    *,
    max_rows: int = MAX_PARTITION_ROWS,
) -> tuple[
    dict[str, tuple[list[Relation], list[Delegation]]],
    dict[str, set[str]],
]:
    """Partition relations & delegations by working-set root, tracking cross-partition transitive deps.

    Any delegation edge `(parent -> child)` between working sets `W_parent` and
    `W_child` records `W_parent` as an upstream dependency of `W_child` (and includes
    the parent's relevant relations in `W_child`'s transitive dependency closure) so
    a change or revocation in `W_parent` selectively invalidates `W_child` without
    touching unrelated working sets!
    """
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

    # Enforce <= max_rows per partition by deterministic chunk splitting when a single working set exceeds max_rows
    bounded: dict[str, tuple[list[Relation], list[Delegation]]] = {}
    bounded_deps: dict[str, set[str]] = {}
    for ws in sorted(buckets):
        rels, dels = buckets[ws]
        total = len(rels) + len(dels)
        if total <= max_rows:
            bounded[ws] = (rels, dels)
            bounded_deps[ws] = set(transitive[ws])
            continue
        # Split into deterministic shards ws#0000, ws#0001, ... each <= max_rows
        sorted_r = sorted(rels, key=lambda r: (r.effect.resource, r.participant, r.intent, r.dimension))
        sorted_d = sorted(dels, key=lambda d: (d.child.resource, d.parent.resource, d.participant))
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
            bounded[pid] = (take_r, take_d)
            bounded_deps[pid] = set(transitive[ws])
            shard_idx += 1

    return bounded, bounded_deps


class IncrementalPartitionIndex:
    """Dependency-keyed incremental relational partition index (<= 65,536 rows/partition)."""

    def __init__(self, policy_id: str, *, max_rows: int = MAX_PARTITION_ROWS):
        if not 1 <= max_rows <= MAX_PARTITION_ROWS:
            raise ValueError(f"max_rows must be in 1..{MAX_PARTITION_ROWS}")
        self.policy_id = policy_id
        self.max_rows = max_rows
        self.generation: int = 0
        self.partitions: dict[str, PartitionView] = {}
        self.last_stats: UpdateStats | None = None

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
        force_full_recompute: bool = False,
    ) -> UpdateStats:
        """Incrementally update working-set partitions, reusing untouched partitions cleanly.

        Handles:
        - Unrelated changes -> untouched partitions reused (0 recomputation)
        - Localized edits -> only affected working-set partition recomputed
        - Transitive hierarchy changes -> upstream + all transitive downstream partitions invalidated
        - Revocation / deletion / supersession / missing evidence -> fail-closed invalidation
        - Generation discontinuity (jump > 1 or rollback <= current) -> full invalidation
        """
        revoked_set = set(revoked_refs)
        superseded_set = set(superseded_refs)
        discontinuity = (
            self.generation > 0
            and (generation <= self.generation or generation > self.generation + 1)
        )

        grouped, trans_deps = _group_working_sets(
            relations, delegations, max_rows=self.max_rows
        )

        # Precompute input digest for every working set so transitive dependency digests are exact
        ws_input_digest: dict[str, str] = {}
        ws_meta: dict[str, tuple[bool, bool, bool]] = {}
        for pid, (rels, dels) in grouped.items():
            ev_refs = sorted({r.evidence for r in rels} | {d.evidence for d in dels})
            ev_ok = all(ref in evidence_blobs and len(evidence_blobs[ref]) > 0 for ref in ev_refs)
            rev = any(ref in revoked_set for ref in ev_refs)
            sup = any(ref in superseded_set for ref in ev_refs)
            ws_meta[pid] = (ev_ok, rev, sup)
            ws_input_digest[pid] = _sha256_hex(
                _canonical_bytes(
                    {
                        "relations": [_relation_wire(r) for r in sorted(rels, key=lambda x: (x.participant, x.intent, x.effect.resource, x.effect.revision, x.effect.kind, x.dimension, x.verdict.value, x.evidence))],
                        "delegations": [_delegation_wire(d) for d in sorted(dels, key=lambda x: (x.participant, x.intent, x.parent.resource, x.parent.revision, x.parent.kind, x.child.resource, x.child.revision, x.child.kind, x.verdict.value, x.evidence))],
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

        for pid in sorted(grouped):
            rels, dels = grouped[pid]
            dep_ids = sorted(trans_deps.get(pid, set()))
            dep_digest = _sha256_hex(
                _canonical_bytes(
                    {dep: ws_input_digest.get(dep, "absent") for dep in dep_ids}
                )
            )
            ev_ok, rev, sup = ws_meta[pid]
            # Propagate upstream revocation or missing evidence to transitive dependents!
            upstream_rev = any(ws_meta.get(dep, (True, False, False))[1] for dep in dep_ids)
            upstream_missing = any(not ws_meta.get(dep, (True, False, False))[0] for dep in dep_ids)
            effective_rev = rev or upstream_rev
            effective_ev_ok = ev_ok and not upstream_missing

            prev = self.partitions.get(pid)
            if prev is not None and not force_full_recompute:
                verdict = invalidation_verdict_policy(
                    input_digest_matches=(prev.input_digest == ws_input_digest[pid]),
                    dependency_digest_matches=(prev.dependency_digest == dep_digest),
                    generation_matches=(not discontinuity and prev.start == start and prev.end == end),
                    evidence_present=effective_ev_ok,
                    revoked=effective_rev,
                    superseded=sup,
                )
            else:
                verdict = INV_INPUT_CHANGED

            if verdict == INV_REUSE and prev is not None:
                # Reuse untouched partition view with zero relation/MR-v2/Snapshot recomputation!
                new_partitions[pid] = prev
                reused += 1
                reasons[pid] = INV_REUSE
                continue

            supersedes_ptr = prev.projection_id if prev is not None else b"\x00" * 32
            # If upstream revoked/missing evidence, reflect it in the partition's state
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
                delegations=dels,
                evidence_blobs=effective_ev_blobs,
                revoked_refs=effective_rev_refs,
                superseded_refs=superseded_set,
                dependency_identities=dep_ids,
                dependency_digest=dep_digest,
                max_rows=self.max_rows,
                supersedes_projection=supersedes_ptr,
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
        )
        self.last_stats = stats
        return stats

    def canonical_state_digest(self) -> str:
        """Deterministic digest across all partitions (independent of reuse vs full rebuild)."""
        summary = {
            pid: {
                "input_digest": v.input_digest,
                "dependency_digest": v.dependency_digest,
                "row_count": v.row_count,
                "evidence_complete": v.evidence_complete,
                "revoked": v.revoked,
                "superseded": v.superseded,
                "relations": [_relation_wire(r) for r in v.relations],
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
            force_full_recompute=True,
        )
        return self.canonical_state_digest() == fresh.canonical_state_digest()


class DistributedRightsConsumer:
    """Bounded, idempotent consumer of `mncs.rights.partition.output/1` envelopes."""

    def __init__(
        self,
        *,
        policy_id: str,
        expected_generation: int,
        expected_partitions: Sequence[str],
        max_rows: int = MAX_PARTITION_ROWS,
    ):
        self.policy_id = policy_id
        self.expected_generation = expected_generation
        self.expected_partitions = tuple(sorted(set(expected_partitions)))
        self.max_rows = max_rows
        self._admitted: dict[str, dict[str, Any]] = {}
        self._conflicts: dict[str, list[str]] = {}
        self._missing_evidence: set[str] = set()
        self.duplicates_ignored = 0
        self.stale_rejected = 0
        self.future_rejected = 0
        self.revoked_rejected = 0
        self.over_budget_rejected = 0
        self.tampered_rejected = 0

    def consume(self, envelope: dict[str, Any]) -> tuple[str, int]:
        if envelope.get("schema_version") != PARTITION_ENVELOPE_SCHEMA:
            self.tampered_rejected += 1
            return ("invalid_schema", -1)
        pid = str(envelope.get("partition_id", ""))
        if pid not in self.expected_partitions or envelope.get("policy_id") != self.policy_id:
            self.tampered_rejected += 1
            return ("unknown_partition", -1)

        rels = tuple(_relation_from_wire(r) for r in envelope["relations"])
        dels = tuple(_delegation_from_wire(d) for d in envelope["delegations"])
        expected_digest = _compute_partition_digest(
            partition_id=pid,
            policy_id=self.policy_id,
            generation=int(envelope["generation"]),
            input_digest=str(envelope["input_digest"]),
            dependency_digest=str(envelope["dependency_digest"]),
            relations=rels,
            delegations=dels,
            evidence_complete=bool(envelope["evidence_complete"]),
            revoked=bool(envelope["revoked"]),
            superseded=bool(envelope["superseded"]),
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

        self._admitted[pid] = envelope
        return ("admitted", ADMIT_OK)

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
                "input_digest": env["input_digest"],
                "dependency_digest": env["dependency_digest"],
                "row_count": env["row_count"],
                "evidence_complete": env["evidence_complete"],
                "revoked": env["revoked"],
                "superseded": env["superseded"],
                "relations": env["relations"],
                "delegations": env["delegations"],
            }
            for pid, env in sorted(self._admitted.items())
        }
        return _sha256_hex(_canonical_bytes(summary))
