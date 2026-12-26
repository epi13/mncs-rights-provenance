"""Bounded execution adapter for the native license action relation kernel.

This module owns only the host-to-MNCS value encoding and execution boundary.
The relationship classification itself is returned by the packaged MNCS
module; a missing or unusable runtime never falls back to a host rule table.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Any

from ._finite import lookup
from ._gen8_boundaries import ACTION_SOURCE

MODULE = "mncs.rights.license_actions.v01"
_SOURCE_NAME = "rights_license_actions.mncs"
_MAX_SOURCE_BYTES = 64 * 1024
_MAX_RESULT_BYTES = 256 * 1024
_TIMEOUT_SECONDS = 60
_MAX_RESULT_CACHE_ENTRIES = 4

_ACTION_VARIANTS = {
    "redistribute-source": ("Source", 0),
    "redistribute-binary": ("Binary", 1),
}
_CONDITION_VARIANTS = {
    "retain-copyright-and-permission-notice": ("RetainCopyNotice", 0),
    "retain-notice-conditions-and-disclaimer": ("RetainSourceNotice", 1),
    "reproduce-notice-conditions-and-disclaimer": ("ReproduceBinaryNotice", 2),
    "provide-license-copy": ("ProvideLicenseCopy", 3),
    "mark-modified-files": ("MarkModifiedFiles", 4),
    "preserve-applicable-source-notices": ("PreserveSourceNotices", 5),
    "preserve-notice-attributions": ("PreserveNoticeAttributions", 6),
    "no-endorsement-without-permission": ("NoEndorsement", 7),
    "do-not-misrepresent-origin": ("DoNotMisrepresentOrigin", 8),
    "mark-altered-source": ("MarkAlteredSource", 9),
    "preserve-zlib-source-notice": ("PreserveZlibSourceNotice", 10),
}
_RELATION_VARIANTS = {
    "OperationClassMatchesTrigger": (
        "operation-class-matches-trigger",
        0,
    ),
    "OtherTriggerPreservedForReview": (
        "other-trigger-preserved-for-review",
        1,
    ),
}
_ACTION_TYPE = f"mncs:0.2:finite-type:{MODULE}::RedistributionAction"
_CONDITION_TYPE = f"mncs:0.2:finite-type:{MODULE}::IndexedCondition"
_RELATION_TYPE = f"mncs:0.2:finite-type:{MODULE}::ActionRelation"

_CACHE_LOCK = threading.Lock()
_RESULT_CACHE: dict[tuple[Any, ...], tuple[dict[tuple[str, str], str] | None, str | None]] = {}


class NativeActionRuntimeError(RuntimeError):
    """The selected MNCS runtime could not produce bounded relation results."""


def _remember_result(
    key: tuple[Any, ...],
    value: tuple[dict[tuple[str, str], str] | None, str | None],
) -> None:
    _RESULT_CACHE[key] = value
    while len(_RESULT_CACHE) > _MAX_RESULT_CACHE_ENTRIES:
        _RESULT_CACHE.pop(next(iter(_RESULT_CACHE)))


def _source_bytes() -> bytes:
    try:
        resource = files("mncs_rights_provenance").joinpath("resources", _SOURCE_NAME)
        content = resource.read_bytes()
    except (OSError, TypeError, ValueError):
        raise NativeActionRuntimeError("packaged MNCS action source is unavailable") from None
    if not content or len(content) > _MAX_SOURCE_BYTES:
        raise NativeActionRuntimeError("packaged MNCS action source is missing or oversized")
    if f"module {MODULE};".encode("ascii") not in content:
        raise NativeActionRuntimeError("packaged MNCS action source has the wrong module identity")
    return content


def native_action_contract_inputs() -> dict[str, Any]:
    """Return the source and finite-value bindings covered by the ruleset id."""
    content = _source_bytes()
    return {
        "module": MODULE,
        "source_sha256": "sha256:" + hashlib.sha256(content).hexdigest(),
        "actions": _ACTION_VARIANTS,
        "conditions": _CONDITION_VARIANTS,
        "relations": _RELATION_VARIANTS,
    }


@lru_cache(maxsize=16)
def _probe_experiment(path: Path, identity: tuple[int, ...], pin: str | None) -> bool:
    # Include executable metadata in the cache key so rebuilds trigger a probe.
    try:
        if pin is not None:
            with path.open("rb") as executable:
                if hashlib.file_digest(executable, "sha256").hexdigest() != pin:
                    return False
        probe = subprocess.run(
            [str(path), "--help"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0 and b"experiment run" in probe.stdout


def _supports_experiment(path: Path, identity: tuple[int, ...]) -> bool:
    # A deployment may bind discovery to its independently provisioned digest.
    return _probe_experiment(path, identity, os.environ.get("MNCS_BIN_SHA256"))


def _language_binary_on_path() -> Path:
    # The offline validator also installs an executable named mncs.
    for name in ("mncs-language", "mncs"):
        for directory in os.get_exec_path():
            if not os.path.isabs(directory):
                continue
            located = shutil.which(name, path=directory)
            if located:
                path = Path(located)
                try:
                    info = path.stat()
                    identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                    if _supports_experiment(path, identity):
                        return path
                except OSError:
                    continue
    raise NativeActionRuntimeError(
        "no mncs language CLI supporting experiment run on PATH; "
        "set MNCS_BIN to the language executable path"
    )


def _sibling_language_binary() -> Path | None:
    """Discover a sibling mncs-language CLI binary without relying on PATH name collisions."""
    roots: list[Path] = []
    for var in ("MNCS_LANGUAGE_ROOT", "MNCS_LANGUAGE_CHECKOUT"):
        raw = os.environ.get(var)
        if raw:
            roots.append(Path(raw).expanduser())
    here = Path(__file__).resolve()
    for parent in list(here.parents)[:7]:
        roots.append(parent / "mncs-language")
    seen: set[Path] = set()
    for root in roots:
        for rel in ("target/release/mncs", "target/debug/mncs"):
            cand = (root / rel)
            if cand in seen or not cand.is_file() or not os.access(cand, os.X_OK):
                continue
            seen.add(cand)
            try:
                info = cand.stat()
                identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                if _supports_experiment(cand, identity):
                    return cand
            except OSError:
                continue
    return None


def _selected_binary() -> tuple[Path, tuple[Any, ...]]:
    selected = os.environ.get("MNCS_BIN") or os.environ.get("MNCS")
    if not selected:
        try:
            candidate = _language_binary_on_path()
        except NativeActionRuntimeError:
            sibling = _sibling_language_binary()
            if sibling is None:
                raise
            candidate = sibling
    else:
        candidate = _language_binary_on_path() if selected == "mncs" else Path(selected).expanduser()
    if not candidate.is_file() and candidate.parent == Path("."):
        located = shutil.which(selected)
        if located:
            candidate = Path(located)
    try:
        resolved = candidate.resolve(strict=True)
        info = resolved.stat()
    except (OSError, RuntimeError):
        raise NativeActionRuntimeError("selected MNCS runtime executable is unavailable") from None
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise NativeActionRuntimeError("selected MNCS runtime is not an executable file")
    identity = (
        str(resolved),
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )
    if not _supports_experiment(resolved, identity[1:]):
        raise NativeActionRuntimeError("selected MNCS runtime failed digest or experiment run capability check")
    return resolved, identity


def _finite_value(type_identity: str, variant_name: str, discriminant: int) -> dict[str, Any]:
    return {
        "finite": {
            "type_identity": type_identity,
            "variant_identity": f"mncs:0.2:finite-variant:{MODULE}::{type_identity.rsplit('::', 1)[-1]}::{variant_name}",
            "discriminant": discriminant,
        }
    }


def _case_id(action_name: str, condition_name: str) -> str:
    def kebab(value: str) -> str:
        output: list[str] = []
        for index, char in enumerate(value):
            if char.isupper() and index:
                output.append("-")
            output.append(char.lower())
        return "".join(output)

    return f"{action_name.lower()}-{kebab(condition_name)}"


def _build_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for action_name, action_discriminant in _ACTION_VARIANTS.values():
        action_label = "source" if action_name == "Source" else "binary"
        for condition_name, condition_discriminant in _CONDITION_VARIANTS.values():
            cases.append(
                {
                    "id": _case_id(action_label, condition_name),
                    "request": {
                        "schema_version": "0.1",
                        "target": {"module": MODULE, "function": "action_relation"},
                        "arguments": [
                            _finite_value(_ACTION_TYPE, action_name, action_discriminant),
                            _finite_value(_CONDITION_TYPE, condition_name, condition_discriminant),
                        ],
                        "step_budget": 256,
                    },
                }
            )
    return cases


def _run_all_relations(binary: Path, source: bytes) -> dict[tuple[str, str], str]:
    cases = _build_cases()
    expected_ids = {case["id"] for case in cases}
    with tempfile.TemporaryDirectory(prefix="mncs-rights-action-") as temporary:
        root = Path(temporary)
        source_path = root / _SOURCE_NAME
        corpus_path = root / "corpus.json"
        output_dir = root / "output"
        source_path.write_bytes(source)
        corpus_path.write_text(
            json.dumps(
                {
                    "schema_version": "0.1",
                    "name": "rights-license-action-production-consumer",
                    "cases": cases,
                },
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
        try:
            process = subprocess.run(
                [
                    str(binary),
                    "experiment",
                    "run",
                    str(source_path),
                    "--backend",
                    "portable-wasm",
                    "--corpus",
                    str(corpus_path),
                    "--output-dir",
                    str(output_dir),
                ],
                cwd=root,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise NativeActionRuntimeError(
                "native MNCS action execution exceeded its time limit"
            ) from None
        except OSError:
            raise NativeActionRuntimeError("native MNCS action execution could not start") from None
        if process.returncode != 0:
            raise NativeActionRuntimeError(
                f"native MNCS action execution exited with status {process.returncode}"
            )
        result_path = output_dir / "result.json"
        try:
            if result_path.stat().st_size > _MAX_RESULT_BYTES:
                raise NativeActionRuntimeError("native MNCS action result exceeded its size limit")
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except NativeActionRuntimeError:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError):
            raise NativeActionRuntimeError(
                "native MNCS action result is unavailable or malformed"
            ) from None

    if not isinstance(result, dict) or result.get("status") != "PASS":
        raise NativeActionRuntimeError("native MNCS action corpus did not complete successfully")
    result_cases = result.get("cases")
    if not isinstance(result_cases, list) or len(result_cases) != len(expected_ids):
        raise NativeActionRuntimeError(
            "native MNCS action corpus returned an incomplete result set"
        )
    by_id: dict[str, dict[str, Any]] = {}
    for case in result_cases:
        if not isinstance(case, dict) or not isinstance(case.get("case_id"), str):
            raise NativeActionRuntimeError("native MNCS action corpus returned an invalid case")
        if case["case_id"] in by_id:
            raise NativeActionRuntimeError("native MNCS action corpus returned a duplicate case")
        by_id[case["case_id"]] = case
    if set(by_id) != expected_ids:
        raise NativeActionRuntimeError("native MNCS action corpus returned unexpected cases")

    relations: dict[tuple[str, str], str] = {}
    for action, (action_name, _) in _ACTION_VARIANTS.items():
        for condition_id, (condition_name, _) in _CONDITION_VARIANTS.items():
            case = by_id[
                _case_id("source" if action_name == "Source" else "binary", condition_name)
            ]
            returned = case.get("returned")
            if (
                case.get("status") != "returned"
                or not isinstance(returned, list)
                or len(returned) != 1
            ):
                raise NativeActionRuntimeError(
                    "native MNCS action case did not return one finite value"
                )
            value = returned[0]
            finite = value.get("finite") if isinstance(value, dict) else None
            if not isinstance(finite, dict) or finite.get("type_identity") != _RELATION_TYPE:
                raise NativeActionRuntimeError(
                    "native MNCS action case returned the wrong finite type"
                )
            variant_identity = finite.get("variant_identity")
            relation_name = next(
                (
                    name
                    for name in _RELATION_VARIANTS
                    if variant_identity
                    == f"mncs:0.2:finite-variant:{MODULE}::ActionRelation::{name}"
                ),
                None,
            )
            if relation_name is None:
                raise NativeActionRuntimeError(
                    "native MNCS action case returned an unknown relation"
                )
            expected_discriminant = _RELATION_VARIANTS[relation_name][1]
            if finite.get("discriminant") != expected_discriminant:
                raise NativeActionRuntimeError(
                    "native MNCS action relation identity is inconsistent"
                )
            relations[(action, condition_id)] = _RELATION_VARIANTS[relation_name][0]
    return relations


def _cached_relations() -> dict[tuple[str, str], str]:
    source = _source_bytes()
    source_identity = hashlib.sha256(source).hexdigest()
    binary, binary_identity = _selected_binary()

    runtime_key = (binary_identity, source_identity)
    with _CACHE_LOCK:
        cached = _RESULT_CACHE.get(runtime_key)
        if cached is None:
            try:
                _remember_result(runtime_key, (_run_all_relations(binary, source), None))
            except NativeActionRuntimeError as error:
                _remember_result(runtime_key, (None, str(error)))
            cached = _RESULT_CACHE[runtime_key]
    if cached[0] is None:
        raise NativeActionRuntimeError(cached[1] or "native MNCS action execution failed")
    return cached[0]


def classify_action_relation(action: str, condition_id: str) -> str:
    """Return the native relation string for one indexed condition and action."""
    if action not in _ACTION_VARIANTS or condition_id not in _CONDITION_VARIANTS:
        raise NativeActionRuntimeError("action or condition has no MNCS finite-value binding")
    backend = os.environ.get("MNCS_RP_ACTION_BACKEND", "live")
    if backend == "gen8":
        if hashlib.sha256(_source_bytes()).hexdigest() != ACTION_SOURCE:
            raise NativeActionRuntimeError("packaged action source differs from Gen 8 qualification")
        relation = lookup("license_actions.action_relation", _ACTION_VARIANTS[action][0],
                          _CONDITION_VARIANTS[condition_id][0])
        return _RELATION_VARIANTS[relation][0]
    if backend != "live":
        raise NativeActionRuntimeError("unsupported MNCS action backend")
    return _cached_relations()[(action, condition_id)]
