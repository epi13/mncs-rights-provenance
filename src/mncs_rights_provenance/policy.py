"""Release-policy evaluation: gates -> severities -> structured outcome."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .gates import (
    BLOCKING,
    DEFAULT_ENFORCEMENTS,
    ENFORCEMENT_DISABLED,
    ENFORCEMENT_FATAL,
    FINDING,
    GATE_FINDINGS,
    GATE_NAMES,
    GATE_TABLE,
    NONE,
    REVIEW,
    apply_enforcement,
    combine_severity,
    severity_outcome,
)
from .policy_diagnostics import project_source_policy_diagnostics
from .policy_input import PolicyInput

OUTCOME_PASS = "pass"
OUTCOME_PASS_WITH_FINDINGS = "pass-with-findings"
OUTCOME_REVIEW_REQUIRED = "review-required"
OUTCOME_BLOCKED = "blocked"
OUTCOME_INVALID = "invalid"

SEVERITY_NAMES = {NONE: "none", FINDING: "finding", REVIEW: "review", BLOCKING: "blocking"}
ENFORCEMENT_NAMES = {0: "disabled", 1: "finding", 2: "review", 3: "fatal"}

DEFAULT_PROFILE_ID = "mncs-rights-provenance/canonical-release@0.2.0"


@dataclass(frozen=True)
class GateResult:
    gate: str
    severity: int
    enforcement: int
    effective_severity: int


@dataclass
class PolicyOutcome:
    outcome: str
    severity: int
    gate_results: list[GateResult] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    diagnostics: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "severity": SEVERITY_NAMES[self.severity],
            "gate_results": [
                {
                    "gate": result.gate,
                    "severity": SEVERITY_NAMES[result.severity],
                    "enforcement": ENFORCEMENT_NAMES[result.enforcement],
                    "effective_severity": SEVERITY_NAMES[result.effective_severity],
                }
                for result in self.gate_results
            ],
            "findings": list(self.findings),
            "diagnostics": list(self.diagnostics),
            "note": (
                "Passing means project evidence requirements were satisfied; "
                "this is not a legal warranty of title or non-infringement."
            ),
        }


def profile_from_dict(value: Mapping[str, Any]) -> dict[str, int]:
    """Extract per-gate enforcement ceilings from a policy-profile document."""
    enforcements = dict(DEFAULT_ENFORCEMENTS)
    if not isinstance(value, Mapping):
        return enforcements
    gates = value.get("gates")
    mapping = {
        "disabled": ENFORCEMENT_DISABLED,
        "finding": 1,
        "review": 2,
        "fatal": ENFORCEMENT_FATAL,
    }
    if isinstance(gates, Mapping):
        for name in GATE_NAMES:
            gate = gates.get(name)
            if isinstance(gate, Mapping):
                enforcement = mapping.get(str(gate.get("enforcement")))
                if enforcement is not None:
                    enforcements[name] = enforcement
    return enforcements


def evaluate_policy(
    policy_input: PolicyInput,
    *,
    structurally_valid: bool = True,
    enforcements: Mapping[str, int] | None = None,
) -> PolicyOutcome:
    """Evaluate all gates and derive the release outcome.

    ``structurally_valid=False`` short-circuits to ``invalid``: structural
    validation is a distinct layer that must pass before policy speaks.
    """

    if not structurally_valid:
        return PolicyOutcome(outcome=OUTCOME_INVALID, severity=BLOCKING)

    caps = enforcements or DEFAULT_ENFORCEMENTS
    gate_results: list[GateResult] = []
    findings: list[str] = []
    combined = NONE

    for name, gate_fn, _default in GATE_TABLE:
        raw = gate_fn(policy_input)
        cap = caps.get(name, DEFAULT_ENFORCEMENTS[name])
        effective = apply_enforcement(raw, cap)
        gate_results.append(
            GateResult(gate=name, severity=raw, enforcement=cap, effective_severity=effective)
        )
        if effective > NONE:
            findings.append(GATE_FINDINGS[name])
        combined = combine_severity(combined, effective)

    outcome = {
        "Pass": OUTCOME_PASS,
        "PassWithFindings": OUTCOME_PASS_WITH_FINDINGS,
        "ReviewRequired": OUTCOME_REVIEW_REQUIRED,
        "Blocked": OUTCOME_BLOCKED,
    }[severity_outcome(combined)]

    severity_by_gate = {
        result.gate: SEVERITY_NAMES[result.effective_severity] for result in gate_results
    }
    diagnostics = project_source_policy_diagnostics(
        source_declarations=policy_input.source_license_declarations,
        source_count=policy_input.source_license_count,
        omitted_sources=max(
            0, policy_input.source_license_count - len(policy_input.source_license_declarations)
        ),
        source_conflicts=policy_input.source_license_conflicts,
        conflict_count=policy_input.source_license_conflict_count,
        omitted_conflicts=policy_input.omitted_source_license_conflicts,
        unknown_source_severity=severity_by_gate.get("unknown_source_license", "none"),
        contradiction_severity=severity_by_gate.get("no_contradictory_license_evidence", "none"),
    )

    return PolicyOutcome(
        outcome=outcome,
        severity=combined,
        gate_results=gate_results,
        findings=sorted(set(findings)),
        diagnostics=diagnostics,
    )


__all__ = [
    "DEFAULT_PROFILE_ID",
    "OUTCOME_BLOCKED",
    "OUTCOME_INVALID",
    "OUTCOME_PASS",
    "OUTCOME_PASS_WITH_FINDINGS",
    "OUTCOME_REVIEW_REQUIRED",
    "GateResult",
    "PolicyOutcome",
    "evaluate_policy",
    "profile_from_dict",
]
