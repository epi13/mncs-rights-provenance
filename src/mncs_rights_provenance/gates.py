"""Normative per-gate severity semantics (canonical-release baseline).

This module mirrors gate functions in ``language/rights_policy.mncs``. Each
gate returns the severity it *would* speak at under the default canonical
release policy; profiles then cap severities via enforcement ceilings.

Severity lattice: BLOCKING(3) > REVIEW(2) > FINDING(1) > NONE(0).
"""

from __future__ import annotations

from ._finite import lookup
from .policy_input import (
    BLOCKING,
    COPYRIGHT_CODES,
    FINDING,
    HUMAN_ACCEPTANCE_CODES,
    NONE,
    PROVENANCE_VALIDATION_CODES,
    REVIEW,
    RIGHTS_BASIS_CODES,
    THIRD_PARTY_CODES,
    PolicyInput,
)

ENFORCEMENT_DISABLED = 0
ENFORCEMENT_FINDING = 1
ENFORCEMENT_REVIEW = 2
ENFORCEMENT_FATAL = 3


_LEVELS = ("None", "Finding", "Review", "Blocking")
_CAPS = ("Disabled", "FindingCap", "ReviewCap", "Fatal")


def apply_enforcement(severity: int, enforcement: int) -> int:
    """Bind the profile ceiling to the native enforcement projection."""
    if severity not in range(4):
        raise ValueError(f"invalid severity: {severity!r}")
    cap = _CAPS[max(0, min(3, enforcement))]
    return _LEVELS.index(lookup("policy.apply_enforcement", _LEVELS[severity], cap))


def combine_severity(left: int, right: int) -> int:
    return _LEVELS.index(lookup("policy.combine", _LEVELS[left], _LEVELS[right]))


def severity_outcome(severity: int) -> str:
    return lookup("policy.outcome_from_severity", _LEVELS[severity])


def g_hash_correspondence(i: PolicyInput) -> int:
    return BLOCKING if i.hash_mismatch else NONE


def g_evidence_refs(i: PolicyInput) -> int:
    return REVIEW if i.broken_evidence_refs > 0 else NONE


def g_graph_integrity(i: PolicyInput) -> int:
    return BLOCKING if i.graph_invalid else NONE


def g_incompatible_license(i: PolicyInput) -> int:
    return BLOCKING if i.incompatible_source_count > 0 else NONE


def g_contradictory_license(i: PolicyInput) -> int:
    return REVIEW if i.contradiction_count > 0 else NONE


def g_rights_basis(i: PolicyInput) -> int:
    return REVIEW if i.rights_basis_code == RIGHTS_BASIS_CODES["unknown-needs-review"] else NONE


def g_third_party(i: PolicyInput) -> int:
    if i.third_party_code in (THIRD_PARTY_CODES["possible"], THIRD_PARTY_CODES["unknown"]):
        return REVIEW if i.canonical_release_profile else FINDING
    return NONE


def g_copyright_status(i: PolicyInput) -> int:
    if i.copyright_code == COPYRIGHT_CODES["unresolved"]:
        return REVIEW if i.canonical_release_profile else FINDING
    return NONE


def g_provenance_passed(i: PolicyInput) -> int:
    return (
        BLOCKING if i.provenance_validation_code == PROVENANCE_VALIDATION_CODES["failed"] else NONE
    )


def g_provenance_complete(i: PolicyInput) -> int:
    if i.provenance_validation_code in (
        PROVENANCE_VALIDATION_CODES["incomplete"],
        PROVENANCE_VALIDATION_CODES["not-run"],
    ):
        return REVIEW
    return NONE


def g_human_review(i: PolicyInput) -> int:
    if i.human_acceptance_code == HUMAN_ACCEPTANCE_CODES["rejected"]:
        return BLOCKING
    if i.human_acceptance_code == HUMAN_ACCEPTANCE_CODES["not-reviewed"]:
        return REVIEW if i.canonical_release_profile else FINDING
    return NONE


def g_unknown_sources(i: PolicyInput) -> int:
    if i.unknown_source_count > 0:
        return REVIEW if i.canonical_release_profile else FINDING
    return NONE


def g_attestation_integrity(i: PolicyInput) -> int:
    return REVIEW if i.attestation_conflicts > 0 else NONE


def g_impossible_evidence(i: PolicyInput) -> int:
    return BLOCKING if i.impossible_evidence else NONE


# Canonical order; also the order of the fixed-severity record in the
# MNCS-language core and the Rust implementation.
GATE_TABLE = (
    ("artifact_hash_correspondence", g_hash_correspondence, ENFORCEMENT_FATAL),
    ("evidence_references_resolve", g_evidence_refs, ENFORCEMENT_REVIEW),
    ("graph_integrity", g_graph_integrity, ENFORCEMENT_FATAL),
    ("no_incompatible_third_party_license", g_incompatible_license, ENFORCEMENT_FATAL),
    ("no_contradictory_license_evidence", g_contradictory_license, ENFORCEMENT_REVIEW),
    ("rights_basis_resolved", g_rights_basis, ENFORCEMENT_REVIEW),
    ("third_party_material_resolved", g_third_party, ENFORCEMENT_REVIEW),
    ("copyright_status_resolved", g_copyright_status, ENFORCEMENT_REVIEW),
    ("provenance_validation_passed", g_provenance_passed, ENFORCEMENT_FATAL),
    ("provenance_complete", g_provenance_complete, ENFORCEMENT_REVIEW),
    ("human_review_state_acceptable", g_human_review, ENFORCEMENT_REVIEW),
    ("unknown_source_license", g_unknown_sources, ENFORCEMENT_REVIEW),
    ("attestation_integrity", g_attestation_integrity, ENFORCEMENT_REVIEW),
    ("no_falsified_or_impossible_evidence", g_impossible_evidence, ENFORCEMENT_FATAL),
)

GATE_NAMES = tuple(name for name, _, _ in GATE_TABLE)
DEFAULT_ENFORCEMENTS = {name: enforcement for name, _, enforcement in GATE_TABLE}

GATE_FINDINGS = {
    "artifact_hash_correspondence": "artifact/hash correspondence failed",
    "evidence_references_resolve": "one or more evidence references are missing or unresolvable",
    "graph_integrity": "provenance graph violates integrity rules",
    "no_incompatible_third_party_license": "known incompatible third-party license terms",
    "no_contradictory_license_evidence": "contradictory license evidence present",
    "rights_basis_resolved": "rights basis is explicitly unknown and needs review",
    "third_party_material_resolved": "third-party material state is unresolved",
    "copyright_status_resolved": "copyright status remains unresolved",
    "provenance_validation_passed": "provenance validation failed",
    "provenance_complete": "provenance validation is incomplete or has not run",
    "human_review_state_acceptable": "human review state is unacceptable for release",
    "unknown_source_license": "one or more source license statuses are unknown or unverified",
    "attestation_integrity": "contribution attestations conflict or supersede unsoundly",
    "no_falsified_or_impossible_evidence": "evidence appears falsified or internally impossible",
}

__all__ = [
    "BLOCKING",
    "DEFAULT_ENFORCEMENTS",
    "ENFORCEMENT_DISABLED",
    "ENFORCEMENT_FATAL",
    "ENFORCEMENT_FINDING",
    "ENFORCEMENT_REVIEW",
    "FINDING",
    "GATE_FINDINGS",
    "GATE_NAMES",
    "GATE_TABLE",
    "NONE",
    "REVIEW",
    "apply_enforcement",
]
