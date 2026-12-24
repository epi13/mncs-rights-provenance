#!/usr/bin/env python3
"""Generate the execution corpus and host golden vectors for the normative
explicit-governance core (language/rights_governance.mncs).

Emits:
  language/corpora/governance-corpus.json
  conformance/governance-golden-vectors.json
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = "mncs.rights.governance.v01"
CORPORA_DIR = ROOT / "language" / "corpora"
CONFORMANCE_DIR = ROOT / "conformance"

ENUMS = {
    "Verdict": ("Pass", "Fail", "Unknown"),
    "Truth": ("No", "Yes"),
    "GrantState": ("Active", "Pending", "Expired", "Revoked", "Superseded", "Incomplete"),
    "ResponsibilityState": ("Accepted", "Proposed", "Declined", "Released", "Revoked", "Expired", "Incomplete"),
    "ScopeKind": ("Workspace", "Repository", "Worktree", "Project", "Path", "Artifact"),
}


def enum(enum_name: str, variant: str) -> dict:
    variants = ENUMS[enum_name]
    return {
        "finite": {
            "type_identity": f"mncs:0.2:finite-type:{MODULE}::{enum_name}",
            "variant_identity": f"mncs:0.2:finite-variant:{MODULE}::{enum_name}::{variant}",
            "discriminant": variants.index(variant),
        }
    }


def truth(value: bool) -> dict:
    return enum("Truth", "Yes" if value else "No")


def verdict(value: str) -> dict:
    return enum("Verdict", value)


def request(function: str, arguments: list) -> dict:
    return {
        "schema_version": "0.1",
        "target": {"module": MODULE, "function": function},
        "arguments": arguments,
        "step_budget": 4096,
    }


def case(case_id: str, function: str, arguments: list, expected: dict) -> dict:
    return {"id": case_id, "request": request(function, arguments), "expected": [expected]}


def grant_case(case_id: str, state: str, actor: bool, scope: bool, evidence: bool, deny: bool, expected: str):
    args = [state, actor, scope, evidence, deny]
    return (
        case(case_id, "grant_verdict", [enum("GrantState", state), truth(actor), truth(scope), truth(evidence), truth(deny)], verdict(expected)),
        {"case_id": case_id, "function": "grant_verdict", "inputs": {"args": args}, "output": expected},
    )


def responsibility_case(case_id: str, state: str, actor: bool, scope: bool, expected: str):
    args = [state, actor, scope]
    return (
        case(case_id, "responsibility_verdict", [enum("ResponsibilityState", state), truth(actor), truth(scope)], verdict(expected)),
        {"case_id": case_id, "function": "responsibility_verdict", "inputs": {"args": args}, "output": expected},
    )


def scope_case(case_id: str, grant_kind: str, request_kind: str, same: bool, expected: str):
    args = [grant_kind, request_kind, same]
    return (
        case(case_id, "scope_level_verdict", [enum("ScopeKind", grant_kind), enum("ScopeKind", request_kind), truth(same)], verdict(expected)),
        {"case_id": case_id, "function": "scope_level_verdict", "inputs": {"args": args}, "output": expected},
    )


def transition_case(case_id: str, dims: list[str], responsible: bool, expected: str):
    args = [*dims, responsible]
    encoded = [verdict(item) for item in dims] + [truth(responsible)]
    return (
        case(case_id, "transition_verdict", encoded, verdict(expected)),
        {"case_id": case_id, "function": "transition_verdict", "inputs": {"args": args}, "output": expected},
    )


def build() -> tuple[list, list]:
    corpus, golden = [], []

    def add(pair):
        corpus.append(pair[0])
        golden.append(pair[1])

    # Grant verdict lattice: terminal and mismatched facts are Fail, missing
    # facts are Unknown, only active matching allow grants pass.
    add(grant_case("grant-active-allow-pass", "Active", True, True, True, False, "Pass"))
    add(grant_case("grant-active-deny-fail", "Active", True, True, True, True, "Fail"))
    add(grant_case("grant-actor-mismatch-fail", "Active", False, True, True, False, "Fail"))
    add(grant_case("grant-scope-mismatch-fail", "Active", True, False, True, False, "Fail"))
    add(grant_case("grant-evidence-missing-unknown", "Active", True, True, False, False, "Unknown"))
    add(grant_case("grant-pending-unknown", "Pending", True, True, True, False, "Unknown"))
    add(grant_case("grant-incomplete-unknown", "Incomplete", True, True, True, False, "Unknown"))
    add(grant_case("grant-revoked-fail", "Revoked", True, True, True, False, "Fail"))
    add(grant_case("grant-expired-fail", "Expired", True, True, True, False, "Fail"))
    add(grant_case("grant-superseded-fail", "Superseded", True, True, True, False, "Fail"))
    add(grant_case("grant-revoked-dominates-mismatch", "Revoked", False, False, False, False, "Fail"))
    add(grant_case("grant-terminal-dominates-deny", "Revoked", True, True, True, True, "Fail"))

    # Responsibility verdict lattice: assignment is not acceptance.
    add(responsibility_case("responsibility-accepted-pass", "Accepted", True, True, "Pass"))
    add(responsibility_case("responsibility-actor-mismatch-fail", "Accepted", False, True, "Fail"))
    add(responsibility_case("responsibility-scope-mismatch-fail", "Accepted", True, False, "Fail"))
    add(responsibility_case("responsibility-proposed-unknown", "Proposed", True, True, "Unknown"))
    add(responsibility_case("responsibility-incomplete-unknown", "Incomplete", True, True, "Unknown"))
    add(responsibility_case("responsibility-declined-fail", "Declined", True, True, "Fail"))
    add(responsibility_case("responsibility-released-fail", "Released", True, True, "Fail"))
    add(responsibility_case("responsibility-revoked-fail", "Revoked", True, True, "Fail"))
    add(responsibility_case("responsibility-expired-fail", "Expired", True, True, "Fail"))
    add(responsibility_case("responsibility-revoked-dominates-mismatch", "Revoked", False, False, "Fail"))

    # Explicit mismatches dominate pending or incomplete state.
    for actor, scope in ((False, False), (True, False), (False, True)):
        for state in ("Pending", "Incomplete"):
            for current in (False, True):
                for deny in (False, True):
                    key = f"grant-{state}-{actor}-{scope}-{current}-{deny}"
                    add(grant_case(key, state, actor, scope, current, deny, "Fail"))
        for state in ("Proposed", "Incomplete"):
            key = f"responsibility-{state}-{actor}-{scope}"
            add(responsibility_case(key, state, actor, scope, "Fail"))

    # Scope coverage lattice by kind and verified identity.
    add(scope_case("scope-workspace-covers-artifact", "Workspace", "Artifact", False, "Pass"))
    add(scope_case("scope-repository-same-pass", "Repository", "Repository", True, "Pass"))
    add(scope_case("scope-repository-mismatch-fail", "Repository", "Repository", False, "Fail"))
    add(scope_case("scope-repository-covers-path", "Repository", "Path", True, "Pass"))
    add(scope_case("scope-repository-covers-worktree", "Repository", "Worktree", True, "Pass"))
    add(scope_case("scope-repository-covers-project", "Repository", "Project", True, "Pass"))
    add(scope_case("scope-worktree-covers-path", "Worktree", "Path", True, "Pass"))
    add(scope_case("scope-worktree-does-not-cover-repository", "Worktree", "Repository", True, "Fail"))
    add(scope_case("scope-project-covers-path", "Project", "Path", True, "Pass"))
    add(scope_case("scope-project-does-not-cover-worktree", "Project", "Worktree", True, "Fail"))
    add(scope_case("scope-path-same-pass", "Path", "Path", True, "Pass"))
    add(scope_case("scope-path-mismatch-fail", "Path", "Path", False, "Fail"))
    add(scope_case("scope-path-does-not-cover-repository", "Path", "Repository", True, "Fail"))
    add(scope_case("scope-artifact-same-pass", "Artifact", "Artifact", True, "Pass"))
    add(scope_case("scope-artifact-mismatch-fail", "Artifact", "Artifact", False, "Fail"))
    add(scope_case("scope-artifact-does-not-cover-path", "Artifact", "Path", True, "Fail"))

    pass_dims = ["Pass", "Pass", "Pass", "Pass", "Pass", "Pass"]
    # Transition fold: every required dimension must pass; Fail > Unknown.
    add(transition_case("transition-all-pass", pass_dims, True, "Pass"))
    add(transition_case("transition-authority-fail", ["Fail", "Pass", "Pass", "Pass", "Pass", "Pass"], True, "Fail"))
    add(transition_case("transition-responsibility-fail", ["Pass", "Fail", "Pass", "Pass", "Pass", "Pass"], True, "Fail"))
    add(transition_case("transition-provenance-unknown", ["Pass", "Pass", "Unknown", "Pass", "Pass", "Pass"], True, "Unknown"))
    add(transition_case("transition-state-fail", ["Pass", "Pass", "Pass", "Fail", "Pass", "Pass"], True, "Fail"))
    add(transition_case("transition-precondition-unknown", ["Pass", "Pass", "Pass", "Pass", "Unknown", "Pass"], True, "Unknown"))
    add(transition_case("transition-evidence-fail", ["Pass", "Pass", "Pass", "Pass", "Pass", "Fail"], True, "Fail"))
    add(transition_case("transition-fail-beats-unknown", ["Unknown", "Pass", "Pass", "Fail", "Pass", "Pass"], True, "Fail"))
    add(transition_case("transition-responsibility-ignored-when-not-required", ["Pass", "Fail", "Pass", "Pass", "Pass", "Pass"], False, "Pass"))
    add(transition_case("transition-unknown-remains-when-not-required", ["Pass", "Fail", "Unknown", "Pass", "Pass", "Pass"], False, "Unknown"))
    return corpus, golden


def main() -> None:
    corpus, golden = build()
    corpus_doc = {"schema_version": "0.1", "name": "rights-governance-v1", "cases": corpus}
    golden_doc = {
        "schema_version": "0.1",
        "source_module": MODULE,
        "description": "Symbolic contract for the explicit-governance core; executable form in language/corpora/governance-corpus.json.",
        "cases": golden,
    }
    corpus_path = CORPORA_DIR / "governance-corpus.json"
    golden_path = CONFORMANCE_DIR / "governance-golden-vectors.json"
    corpus_path.write_text(json.dumps(corpus_doc, indent=1) + "\n")
    golden_path.write_text(json.dumps(golden_doc, indent=1) + "\n")
    print(f"wrote {len(corpus)} corpus cases -> {corpus_path}")
    print(f"wrote {len(golden)} golden vectors -> {golden_path}")


if __name__ == "__main__":
    main()
