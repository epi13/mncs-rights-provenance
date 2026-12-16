"""``mncs-rp`` command line interface.

Agent-first: every command emits a structured JSON document on stdout.
``--human`` adds an indented human-readable rendering where useful.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .artifact_binding import diagnose_native_artifact_binding
from .canonical import canonical_bytes
from .compiler_adapter import (
    COMPILER_BINDING_REQUEST_SCHEMA,
    LEGACY_COMPILER_BINDING_REQUEST_SCHEMA,
    build_compiler_application_artifact_binding,
)
from .evidence import SCHEMA_VERSION as EVIDENCE_SCHEMA_VERSION
from .evidence import (
    evidence_record_from_dict,
    seal_evidence_record,
    verify_evidence_digest,
)
from .forge_adapter import BUILD_BINDING_REQUEST_SCHEMA, build_forge_provider_artifact_binding
from .graph import check_graph_integrity
from .license_resolution import (
    license_action_guidance,
    resolve_license_expression,
    verify_license_candidate_text,
)
from .lineage import (
    lineage_record_from_artifact_binding,
    lineage_record_from_dict,
    seal_lineage_record,
    verify_lineage_digest,
)
from .manifest import (
    BASE_SCHEMA_VERSION,
    SCHEMA_VERSION,
    compute_manifest_identity,
    load_manifest_file,
)
from .manifest_action_guidance import (
    MAX_MANIFEST_ACTION_GUIDANCE_BYTES,
    manifest_action_guidance,
)
from .policy import evaluate_policy, profile_from_dict
from .policy_input import policy_input_from_manifest
from .promotion import promotion_inputs_from_dict, promotion_report
from .spdx import export_spdx
from .validation import (
    validate_lineage_structure,
    validate_manifest_structure,
)

MAX_FORGE_BINDING_REQUEST_BYTES = 2 * 1024 * 1024
MAX_COMPILER_BINDING_REQUEST_BYTES = 2 * 1024 * 1024
MAX_ARTIFACT_BINDING_DIAGNOSTIC_BYTES = 2 * 1024 * 1024
MAX_IMPLEMENTATION_LINEAGE_BYTES = 256 * 1024


def _emit(value: Any, *, human: bool = False) -> None:
    json.dump(value, sys.stdout, indent=2 if human else None, sort_keys=True)
    sys.stdout.write("\n")


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        document = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _emit({"valid": False, "outcome": "invalid", "issues": [f"cannot read manifest: {exc}"]})
        return 2

    issues = validate_manifest_structure(document)
    structurally_valid = not issues

    graph_ok = True
    graph_issues: list[str] = []
    if structurally_valid:
        graph_ok, graph_issues = check_graph_integrity(document)
        if not graph_ok:
            issues = issues + graph_issues

    hash_mismatch = False
    artifact_hashes = ((document.get("artifact") or {}).get("hashes")) or []
    declared_identity = document.get("manifest_identity")
    identity_ok = True
    identity_expected = compute_manifest_identity(document) if isinstance(document, dict) else ""
    if (
        isinstance(declared_identity, str)
        and declared_identity
        and declared_identity != identity_expected
    ):
        identity_ok = False
        issues.append("manifest_identity does not match canonical content")

    if args.artifact_file:
        digest = hashlib.sha256(Path(args.artifact_file).read_bytes()).hexdigest()
        expected = {item.get("value") for item in artifact_hashes if isinstance(item, dict)}
        if digest not in expected:
            hash_mismatch = True
            issues.append(
                f"artifact file sha256 {digest} does not match any declared artifact hash"
            )

    profile_enforcements: dict[str, int] | None = None
    if args.profile:
        try:
            profile_document = json.loads(Path(args.profile).read_text(encoding="utf-8"))
            profile_enforcements = profile_from_dict(profile_document)
        except (OSError, ValueError) as exc:
            _emit(
                {
                    "valid": False,
                    "outcome": "invalid",
                    "issues": [f"cannot read policy profile: {exc}"],
                }
            )
            return 2

    policy_input = policy_input_from_manifest(
        document,
        hash_mismatch=hash_mismatch,
        broken_evidence_refs=_count_broken_refs(document, args.evidence_dir),
        graph_invalid=not graph_ok,
    )
    outcome = evaluate_policy(
        policy_input, structurally_valid=structurally_valid, enforcements=profile_enforcements
    )

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "manifest": str(args.manifest),
        "structural_valid": structurally_valid,
        "issues": sorted(set(issues)),
        "manifest_identity_expected": identity_expected,
        "manifest_identity_matches": identity_ok,
        "policy_profile": args.profile or "default-canonical-release",
        **outcome.to_dict(),
        "legal_conclusion": "NOT_MADE",
    }
    _emit(report, human=args.human)

    if report["outcome"] == "invalid":
        return 1
    if report["outcome"] == "blocked":
        return 3
    if report["outcome"] in {"review-required", "pass-with-findings"}:
        return 0 if args.findings_are_not_failures else 4
    return 0


def _count_broken_refs(document: dict[str, Any], evidence_dir: str | None) -> int:
    """Count evidence references that cannot be resolved locally when a dir is given."""
    if not evidence_dir:
        return 0
    root = Path(evidence_dir)
    refs: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("kind"), str) and isinstance(node.get("reference"), str):
                refs.append(node)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(document)
    broken = 0
    for ref in refs:
        reference = str(ref["reference"])
        candidate = root / reference
        if ref.get("kind") == "commit":
            continue
        if not candidate.exists():
            broken += 1
    return broken


def cmd_identity(args: argparse.Namespace) -> int:
    try:
        document = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2
    expected = compute_manifest_identity(document)
    declared = document.get("manifest_identity")
    _emit(
        {
            "ok": declared in (None, "", expected),
            "manifest_identity": expected,
            "declared": declared,
            "canonical_bytes": len(
                canonical_bytes({k: v for k, v in document.items() if k != "manifest_identity"})
            ),
        }
    )
    return 0


def cmd_graph(args: argparse.Namespace) -> int:
    manifest = load_manifest_file(args.manifest)
    nodes = [
        {
            "id": node.node_id,
            "kind": node.kind,
            **({"label": node.label} if node.label else {}),
            **({"external_ref": node.external_ref} if node.external_ref else {}),
        }
        for node in manifest.graph_nodes
    ]
    edges = [
        {"from": edge.source, "to": edge.target, "relation": edge.relation}
        | ({"transformation": edge.transformation} if edge.transformation else {})
        for edge in manifest.graph_edges
    ]
    ok, issues = check_graph_integrity(manifest_to_dict_compat(manifest))
    _emit({"dag_valid": ok, "nodes": nodes, "edges": edges, "issues": issues}, human=args.human)
    return 0 if ok else 1


def manifest_to_dict_compat(manifest: Any) -> dict[str, Any]:
    from .manifest import manifest_to_dict

    return manifest_to_dict(manifest)


def cmd_attest(args: argparse.Namespace) -> int:
    attestation = {
        "assertion_type": args.type,
        "assertedBy": args.by,
        "assertedAt": args.at or _now_iso(),
        "statement": args.statement,
    }
    if args.identity:
        attestation["assertedByIdentity"] = args.identity
    if args.applies_to:
        attestation["appliesTo"] = [
            item.strip() for item in args.applies_to.split(",") if item.strip()
        ]
    _emit(attestation)
    return 0


def cmd_export_spdx(args: argparse.Namespace) -> int:
    document = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    spdx_document = export_spdx(document)
    _emit(spdx_document)
    return 0


def cmd_action_guidance(args: argparse.Namespace) -> int:
    try:
        report = license_action_guidance(args.expression, args.action)
    except (TypeError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc), "legal_conclusion": "NOT_MADE"})
        return 2
    _emit(report, human=args.human)
    # Unknown terms are a useful diagnostic result, not a command failure.
    return 0


def cmd_manifest_action_guidance(args: argparse.Namespace) -> int:
    try:
        with Path(args.manifest).open("rb") as stream:
            raw = stream.read(MAX_MANIFEST_ACTION_GUIDANCE_BYTES + 1)
        if len(raw) > MAX_MANIFEST_ACTION_GUIDANCE_BYTES:
            raise ValueError("rights manifest exceeds the 2 MiB query bound")
        document = json.loads(raw.decode("utf-8"))
        if not isinstance(document, dict):
            raise TypeError("rights manifest must be a JSON object")
        path = Path(args.manifest)
        manifest_ref = args.manifest_ref
        if manifest_ref is None:
            manifest_ref = path.as_posix() if not path.is_absolute() else path.name
        report = manifest_action_guidance(
            document,
            args.action,
            manifest_ref=manifest_ref,
            manifest_content_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
            offset=args.offset,
            limit=args.limit,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)[:512], "legal_conclusion": "NOT_MADE"})
        return 2
    _emit(report, human=args.human)
    # Partial or unresolved rights remain structured preflight results.
    return 0


def cmd_license_resolve(args: argparse.Namespace) -> int:
    try:
        report = resolve_license_expression(args.expression)
    except (TypeError, ValueError) as exc:
        _emit(
            {
                "ok": False,
                "error": str(exc),
                "legal_conclusion": "NOT_MADE",
            }
        )
        return 2
    _emit(report, human=args.human)
    # Unresolved terms are a useful structured result, not a command failure.
    return 0


def cmd_license_candidate_verify_text(args: argparse.Namespace) -> int:
    try:
        report = verify_license_candidate_text(args.identifier, args.repository_root)
    except (OSError, TypeError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)[:256], "legal_conclusion": "NOT_MADE"})
        return 2
    _emit(report, human=args.human)
    return 0 if report["status"] == "digest-match" else 1


def cmd_evidence_verify(args: argparse.Namespace) -> int:
    try:
        document = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc), "legal_conclusion": "NOT_MADE"})
        return 2

    if not isinstance(document, dict):
        _emit(
            {
                "ok": False,
                "error": "evidence record must be a JSON object",
                "record_interpretation": "uninterpreted",
                "legal_conclusion": "NOT_MADE",
            }
        )
        return 2

    schema_version = document.get("schema_version")
    evidence_id = document.get("evidence_id")
    kind = document.get("kind")
    producer = document.get("producer")
    if (
        not isinstance(schema_version, str)
        or not schema_version
        or len(schema_version) > 160
        or not isinstance(evidence_id, str)
        or not evidence_id
        or len(evidence_id) > 512
        or not isinstance(kind, str)
        or not kind
        or len(kind) > 128
        or not isinstance(producer, dict)
    ):
        _emit(
            {
                "ok": False,
                "error": "evidence record envelope is missing bounded schema, identity, kind, or producer fields",
                "record_interpretation": "uninterpreted",
                "legal_conclusion": "NOT_MADE",
            }
        )
        return 2

    ok, expected = verify_evidence_digest(document)
    producer_identity = producer.get("producer")
    producer_record_kind = producer.get("recordKind")
    result: dict[str, Any] = {
        "schema_version": "mncs.rights-provenance.evidence-verification/1",
        "ok": ok,
        "evidence_id": evidence_id,
        "record_schema_version": schema_version,
        "record_kind": kind,
        "declared_producer": (
            producer_identity[:160] if isinstance(producer_identity, str) else None
        ),
        "declared_producer_record_kind": (
            producer_record_kind[:160] if isinstance(producer_record_kind, str) else None
        ),
        "content_digest_expected": expected,
        "content_digest_matches": ok,
        "verification_scope": "canonical-content-digest-only",
        "legal_conclusion": "NOT_MADE",
    }
    if ok:
        if schema_version == EVIDENCE_SCHEMA_VERSION:
            try:
                record = evidence_record_from_dict(document)
            except (TypeError, ValueError) as exc:
                result.update(
                    {
                        "ok": False,
                        "record_interpretation": "invalid-rights-evidence-record",
                        "error": str(exc)[:256],
                    }
                )
                _emit(result, human=args.human)
                return 2
            sealed = seal_evidence_record(record)
            result["record_interpretation"] = "rights-evidence-record/0.2.0"
            result["claims"] = [
                {
                    "claim_type": claim.get("claim_type", "other"),
                    "confidence": claim.get("confidence"),
                }
                for claim in sealed.claims
            ]
        else:
            result["record_interpretation"] = "uninterpreted-external-record"
    else:
        result["record_interpretation"] = "uninterpreted"
        result["reason"] = "content_digest does not match canonical content"
    _emit(result, human=args.human)
    return 0 if ok else 1


def cmd_init(args: argparse.Namespace) -> int:
    manifest = {
        # Scaffolds carry no lineage yet, so they stay at the base version
        # that every pinned consumer (Forge, mncs-validator-rs) accepts.
        "schema_version": BASE_SCHEMA_VERSION,
        "spec_profile": args.profile,
        "artifact": {"id": args.artifact_id, "class": args.artifact_class},
        "provenance": {
            "origin_classification": "origin-uncertain",
            "participants": [],
            "process_evidence": [],
        },
        "rights": {
            "distribution_license": args.license,
            "copyright_status": "unresolved",
            "rights_basis": "unknown-needs-review",
            "third_party_material": "unknown",
            "sources": [],
            "notes": "Scaffolded by mncs-rp init; unresolved states are intentional until evidence arrives.",
        },
        "review": {
            "technical_validation": "not-run",
            "provenance_validation": "not-run",
            "human_acceptance": "not-reviewed",
        },
    }
    if args.seal:
        from .manifest import seal_manifest

        manifest = seal_manifest(manifest)
    _emit(manifest)
    return 0


def cmd_lineage_verify(args: argparse.Namespace) -> int:
    try:
        document = json.loads(Path(args.lineage).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2
    issues = validate_lineage_structure(document)
    ok_digest, expected = verify_lineage_digest(document)
    if not ok_digest:
        issues = sorted(set(issues + ["content_digest does not match canonical content"]))
    try:
        record = lineage_record_from_dict(document)
        parsed: dict[str, Any] = {
            "lineage_id": record.lineage_id,
            "changesets": [item.get("changeset_id") for item in record.changesets],
            "authority_claims": len(record.authority_claims),
            "capability_gap_links": len(record.capability_gap_links),
        }
    except (TypeError, ValueError) as exc:
        issues = sorted(set(issues + [f"cannot parse lineage record: {exc}"]))
        parsed = {}
    result: dict[str, Any] = {
        "ok": not issues,
        "issues": issues,
        "content_digest_expected": expected,
        "content_digest_matches": ok_digest,
        **parsed,
    }
    _emit(result, human=args.human)
    return 0 if not issues else 1


def cmd_lineage_from_artifact_binding(args: argparse.Namespace) -> int:
    try:
        binding = json.loads(Path(args.binding).read_text(encoding="utf-8"))
        implementation_lineage = None
        if args.implementation_lineage:
            raw_extension = Path(args.implementation_lineage).read_bytes()
            if len(raw_extension) > MAX_IMPLEMENTATION_LINEAGE_BYTES:
                raise ValueError("implementation-lineage extension exceeds the 256 KiB bound")
            implementation_lineage = json.loads(raw_extension.decode("utf-8"))
        record = lineage_record_from_artifact_binding(
            binding,
            lineage_id=args.lineage_id,
            binding_reference=args.reference,
            implementation_lineage=implementation_lineage,
        )
        seal_lineage_record(record)
        document = record.to_dict()
    except (OSError, TypeError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2
    issues = validate_lineage_structure(document)
    if issues:
        _emit({"ok": False, "issues": issues})
        return 1
    _emit(document)
    return 0


def cmd_promotion_evaluate(args: argparse.Namespace) -> int:
    try:
        document = json.loads(Path(args.document).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2
    dimensions_value: Any = None
    if isinstance(document, dict):
        if "promotion_dimensions" in document:
            dimensions_value = document.get("promotion_dimensions")
        elif isinstance(document.get("lineage"), dict):
            dimensions_value = document["lineage"].get("promotion_dimensions")
    if not isinstance(dimensions_value, dict):
        _emit(
            {
                "ok": False,
                "error": "no promotion_dimensions found (lineage record or manifest lineage block required)",
            }
        )
        return 2
    inputs = promotion_inputs_from_dict(dimensions_value)
    report = promotion_report(inputs)
    _emit({"ok": True, **report}, human=args.human)
    return 0


def cmd_forge_build_binding(args: argparse.Namespace) -> int:
    """Build a Rights binding from a bounded Forge receipt request document."""
    try:
        with Path(args.request).open("rb") as request_file:
            raw = request_file.read(MAX_FORGE_BINDING_REQUEST_BYTES + 1)
        if len(raw) > MAX_FORGE_BINDING_REQUEST_BYTES:
            raise ValueError("Forge binding request exceeds the 2 MiB input bound")
        request = json.loads(raw.decode("utf-8"))
        if not isinstance(request, dict):
            raise TypeError("Forge binding request must be an object")
        if set(request) - {
            "schema_version",
            "build_receipt",
            "contributing_manifests",
            "context_identity",
        }:
            raise ValueError("Forge binding request contains unsupported fields")
        if request.get("schema_version") != BUILD_BINDING_REQUEST_SCHEMA:
            raise ValueError(f"schema_version must be {BUILD_BINDING_REQUEST_SCHEMA}")
        if "build_receipt" not in request:
            raise ValueError("Forge binding request requires build_receipt")
        manifests = request.get("contributing_manifests", [])
        if not isinstance(manifests, list):
            raise TypeError("contributing_manifests must be a list")
        binding = build_forge_provider_artifact_binding(
            request["build_receipt"],
            manifests,
            context_identity=request.get("context_identity"),
        )
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        _emit({"ok": False, "error": str(exc), "legal_conclusion": "NOT_MADE"})
        return 2
    _emit(binding, human=args.human)
    return 0


def cmd_compiler_build_binding(args: argparse.Namespace) -> int:
    """Build a Rights binding from a bounded Compiler application response."""
    try:
        with Path(args.request).open("rb") as request_file:
            raw = request_file.read(MAX_COMPILER_BINDING_REQUEST_BYTES + 1)
        if len(raw) > MAX_COMPILER_BINDING_REQUEST_BYTES:
            raise ValueError("Compiler binding request exceeds the 2 MiB input bound")
        request = json.loads(raw.decode("utf-8"))
        if not isinstance(request, dict):
            raise TypeError("Compiler binding request must be an object")
        request_schema = request.get("schema_version")
        if request_schema == LEGACY_COMPILER_BINDING_REQUEST_SCHEMA:
            allowed_fields = {
                "schema_version",
                "application_build",
                "contributing_manifests",
                "context_identity",
            }
        elif request_schema == COMPILER_BINDING_REQUEST_SCHEMA:
            allowed_fields = {
                "schema_version",
                "application_build",
                "contributing_manifests",
                "context_identity",
                "store_ref",
            }
        else:
            raise ValueError(
                "schema_version must be "
                f"{LEGACY_COMPILER_BINDING_REQUEST_SCHEMA} or {COMPILER_BINDING_REQUEST_SCHEMA}"
            )
        if set(request) - allowed_fields:
            raise ValueError("Compiler binding request contains unsupported fields")
        if "application_build" not in request:
            raise ValueError("Compiler binding request requires application_build")
        manifests = request.get("contributing_manifests", [])
        if not isinstance(manifests, list):
            raise TypeError("contributing_manifests must be a list")
        binding = build_compiler_application_artifact_binding(
            request["application_build"],
            manifests,
            context_identity=request.get("context_identity"),
            store_ref=request.get("store_ref"),
        )
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        _emit({"ok": False, "error": str(exc), "legal_conclusion": "NOT_MADE"})
        return 2
    _emit(binding, human=args.human)
    return 0


def cmd_artifact_binding_diagnose(args: argparse.Namespace) -> int:
    """Explain unresolved rights or lineage in a bounded native binding."""
    try:
        with Path(args.binding).open("rb") as binding_file:
            raw = binding_file.read(MAX_ARTIFACT_BINDING_DIAGNOSTIC_BYTES + 1)
        if len(raw) > MAX_ARTIFACT_BINDING_DIAGNOSTIC_BYTES:
            raise ValueError("Artifact binding exceeds the 2 MiB input bound")
        binding = json.loads(raw.decode("utf-8"))
        if not isinstance(binding, dict):
            raise TypeError("Artifact binding must be an object")
        report = diagnose_native_artifact_binding(binding)
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        _emit({"ok": False, "error": str(exc), "legal_conclusion": "NOT_MADE"})
        return 2
    _emit(report, human=args.human)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mncs-rp", description="MNCS Rights & Provenance tooling")
    parser.add_argument("--version", action="version", version=f"mncs-rp {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate", help="validate a manifest and evaluate release policy"
    )
    validate_parser.add_argument("manifest")
    validate_parser.add_argument(
        "--artifact-file", help="verify sha256 of this file against declared artifact hashes"
    )
    validate_parser.add_argument("--profile", help="path to a policy-profile JSON document")
    validate_parser.add_argument(
        "--evidence-dir", help="root for resolving local evidence references"
    )
    validate_parser.add_argument("--human", action="store_true")
    validate_parser.add_argument(
        "--findings-are-not-failures",
        action="store_true",
        help="exit 0 even when outcome is pass-with-findings/review-required",
    )
    validate_parser.set_defaults(func=cmd_validate)

    identity_parser = subparsers.add_parser("identity", help="compute/verify manifest identity")
    identity_parser.add_argument("manifest")
    identity_parser.set_defaults(func=cmd_identity)

    graph_parser = subparsers.add_parser("graph", help="show the provenance graph")
    graph_parser.add_argument("manifest")
    graph_parser.add_argument("--human", action="store_true")
    graph_parser.set_defaults(func=cmd_graph)

    attest_parser = subparsers.add_parser(
        "attest", help="emit a contribution attestation JSON fragment"
    )
    attest_parser.add_argument("--type", required=True, dest="type")
    attest_parser.add_argument("--by", required=True)
    attest_parser.add_argument("--statement", required=True)
    attest_parser.add_argument("--at")
    attest_parser.add_argument("--identity")
    attest_parser.add_argument("--applies-to")
    attest_parser.set_defaults(func=cmd_attest)

    spdx_parser = subparsers.add_parser("export-spdx", help="export an SPDX 2.3 document")
    spdx_parser.add_argument("manifest")
    spdx_parser.set_defaults(func=cmd_export_spdx)

    action_parser = subparsers.add_parser(
        "action-guidance",
        help="show indexed notice conditions for one declared SPDX redistribution expression",
    )
    action_parser.add_argument("expression", help="quoted SPDX expression to inspect")
    action_parser.add_argument(
        "--action",
        required=True,
        choices=("redistribute-source", "redistribute-binary"),
    )
    action_parser.add_argument("--human", action="store_true")
    action_parser.set_defaults(func=cmd_action_guidance)

    manifest_action_parser = subparsers.add_parser(
        "manifest-action-guidance",
        help="show redistribution conditions per declared manifest input",
    )
    manifest_action_parser.add_argument("manifest", help="rights manifest JSON file")
    manifest_action_parser.add_argument(
        "--manifest-ref", help="stable reference to use in the report; defaults to the input path"
    )
    manifest_action_parser.add_argument(
        "--action",
        required=True,
        choices=("redistribute-source", "redistribute-binary"),
    )
    manifest_action_parser.add_argument("--offset", type=int, default=0)
    manifest_action_parser.add_argument("--limit", type=int, default=4)
    manifest_action_parser.add_argument("--human", action="store_true")
    manifest_action_parser.set_defaults(func=cmd_manifest_action_guidance)

    license_resolve_parser = subparsers.add_parser(
        "license-resolve",
        help="resolve a bounded SPDX license-expression summary",
    )
    license_resolve_parser.add_argument("expression", help="quoted SPDX expression to inspect")
    license_resolve_parser.add_argument("--human", action="store_true")
    license_resolve_parser.set_defaults(func=cmd_license_resolve)

    candidate_parser = subparsers.add_parser(
        "license-candidate",
        help="inspect versioned local license-candidate text",
    )
    candidate_sub = candidate_parser.add_subparsers(dest="license_candidate_command", required=True)
    candidate_verify = candidate_sub.add_parser(
        "verify-text",
        help="compare a candidate text file with its registry-declared SHA-256",
    )
    candidate_verify.add_argument("identifier", help="local LicenseRef candidate identifier")
    candidate_verify.add_argument(
        "--repository-root", default=".", help="project root containing the declared text_ref"
    )
    candidate_verify.add_argument("--human", action="store_true")
    candidate_verify.set_defaults(func=cmd_license_candidate_verify_text)

    evidence_parser = subparsers.add_parser("evidence", help="evidence-record operations")
    evidence_sub = evidence_parser.add_subparsers(dest="evidence_command", required=True)
    evidence_verify = evidence_sub.add_parser(
        "verify", help="verify an evidence record's content digest"
    )
    evidence_verify.add_argument("evidence")
    evidence_verify.add_argument("--human", action="store_true")
    evidence_verify.set_defaults(func=cmd_evidence_verify)

    init_parser = subparsers.add_parser("init", help="scaffold an uncertain-by-default manifest")
    init_parser.add_argument("artifact_id")
    init_parser.add_argument(
        "--artifact-class",
        default="source-code",
        choices=sorted(
            {
                "source-code",
                "documentation",
                "dataset",
                "model-weights",
                "configuration",
                "experiment-output",
                "receipt",
                "binary",
                "other",
            }
        ),
    )
    init_parser.add_argument("--license", default="Apache-2.0")
    init_parser.add_argument(
        "--profile", default="canonical-release", choices=["development", "canonical-release"]
    )
    init_parser.add_argument(
        "--seal", action="store_true", help="attach computed manifest_identity"
    )
    init_parser.set_defaults(func=cmd_init)

    lineage_parser = subparsers.add_parser("lineage", help="lineage-record operations")
    lineage_sub = lineage_parser.add_subparsers(dest="lineage_command", required=True)
    lineage_verify = lineage_sub.add_parser("verify", help="verify a lineage record")
    lineage_verify.add_argument("lineage")
    lineage_verify.add_argument("--human", action="store_true")
    lineage_verify.set_defaults(func=cmd_lineage_verify)
    lineage_from_binding = lineage_sub.add_parser(
        "from-artifact-binding",
        help="create a v0.4 lineage record from one native artifact binding",
    )
    lineage_from_binding.add_argument("binding", help="native artifact binding JSON document")
    lineage_from_binding.add_argument("--lineage-id", required=True)
    lineage_from_binding.add_argument(
        "--reference", required=True, help="stable reference for the input artifact binding"
    )
    lineage_from_binding.add_argument(
        "--implementation-lineage",
        help="optional versioned implementation-lineage extension JSON (at most 256 KiB)",
    )
    lineage_from_binding.set_defaults(func=cmd_lineage_from_artifact_binding)

    promotion_parser = subparsers.add_parser("promotion", help="promotion-input operations")
    promotion_sub = promotion_parser.add_subparsers(dest="promotion_command", required=True)
    promotion_eval = promotion_sub.add_parser(
        "evaluate", help="combine promotion dimensions (FAIL > UNKNOWN > PASS)"
    )
    promotion_eval.add_argument("document", help="lineage record or manifest with lineage block")
    promotion_eval.add_argument("--human", action="store_true")
    promotion_eval.set_defaults(func=cmd_promotion_evaluate)

    artifact_binding = subparsers.add_parser(
        "artifact-binding", help="produce bounded cross-system artifact bindings"
    )
    artifact_binding_sub = artifact_binding.add_subparsers(
        dest="artifact_binding_command", required=True
    )
    forge_build = artifact_binding_sub.add_parser(
        "forge-build", help="bind one Forge provider build receipt to Rights references"
    )
    forge_build.add_argument(
        "request", help="versioned JSON request containing a Forge build receipt"
    )
    forge_build.add_argument("--human", action="store_true")
    forge_build.set_defaults(func=cmd_forge_build_binding)

    compiler_build = artifact_binding_sub.add_parser(
        "compiler-build", help="bind one supported Compiler application-build response"
    )
    compiler_build.add_argument(
        "request", help="versioned JSON request containing a Compiler application build"
    )
    compiler_build.add_argument("--human", action="store_true")
    compiler_build.set_defaults(func=cmd_compiler_build_binding)

    diagnose = artifact_binding_sub.add_parser(
        "diagnose", help="explain unresolved rights or lineage in a native binding"
    )
    diagnose.add_argument("binding", help="native artifact binding JSON document")
    diagnose.add_argument("--human", action="store_true")
    diagnose.set_defaults(func=cmd_artifact_binding_diagnose)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    exit_code = args.func(args)
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
