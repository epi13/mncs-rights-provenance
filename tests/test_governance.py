"""Canonical governance core: host agreement and lifecycle behavior."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from copy import deepcopy
from pathlib import Path

import pytest

from mncs_rights_provenance import governance as host

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "language" / "corpora" / "governance-corpus.json"
GOLDEN = ROOT / "conformance" / "governance-golden-vectors.json"
PROGRAM = ROOT / "language" / "rights_governance.mncs"


def _golden_cases() -> list[dict]:
    return json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"]


def _truth(value: bool) -> bool:
    return value


def _host_vector(vector: dict) -> str:
    function = vector["function"]
    args = vector["inputs"]["args"]
    if function == "grant_verdict":
        state, actor, scope, evidence, deny = args
        return host.grant_verdict(
            state.lower(),
            actor_matches=_truth(actor),
            scope_matches=_truth(scope),
            evidence_current=_truth(evidence),
            effect="deny" if deny else "allow",
        )
    if function == "responsibility_verdict":
        state, actor, scope = args
        return host.responsibility_verdict(
            state.lower(), actor_matches=_truth(actor), scope_matches=_truth(scope)
        )
    if function == "scope_level_verdict":
        grant_kind, request_kind, same = args
        return host.scope_level_verdict(grant_kind.lower(), request_kind.lower(), _truth(same))
    if function == "transition_verdict":
        dims = [item.lower() for item in args[:6]]
        return host.transition_verdict(*dims, responsibility_required=_truth(args[6]))
    raise AssertionError(f"unknown golden function {function!r}")


def test_generated_corpus_and_golden_are_deterministic() -> None:
    from language.tools.gen_governance_corpus import build

    corpus, golden = build()
    assert corpus == json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]
    assert golden == json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"]
    assert len(corpus) == len(golden) == 48


def test_host_mirror_matches_every_normative_golden_vector() -> None:
    vectors = _golden_cases()
    corpus_cases = json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]
    assert len(corpus_cases) == len(vectors) == len({v["case_id"] for v in vectors})
    for case, vector in zip(corpus_cases, vectors, strict=True):
        assert case["id"] == vector["case_id"]
        assert _host_vector(vector) == vector["output"].lower(), case["id"]


def _mncs_binary() -> str:
    override = os.environ.get("MNCS_BIN")
    if override and Path(override).is_file():
        return override
    candidates = []
    found = shutil.which("mncs")
    if found:
        candidates.append(found)
    sibling = ROOT.parent / "mncs-language" / "target" / "release" / "mncs"
    if sibling.is_file():
        candidates.append(str(sibling))
    for candidate in candidates:
        probe = subprocess.run(
            [candidate, "experiment", "run"], check=False, capture_output=True, text=True, timeout=15
        )
        if probe.returncode == 0 or "invalid choice: 'experiment'" not in probe.stderr:
            return candidate
    pytest.skip("no MNCS experiment runner (MNCS_BIN, PATH, or sibling target)")


@pytest.mark.parametrize("backend", ["research-bytecode", "portable-wasm"])
def test_native_corpus_agreement(backend: str) -> None:
    with tempfile.TemporaryDirectory(prefix="mncs-governance-") as temporary:
        output = Path(temporary) / "out"
        proc = subprocess.run(
            [
                _mncs_binary(),
                "experiment",
                "run",
                str(PROGRAM),
                "--backend",
                backend,
                "--corpus",
                str(CORPUS),
                "--output-dir",
                str(output),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr[-2000:]
        result = json.loads((output / "result.json").read_text(encoding="utf-8"))
    failed = [case["case_id"] for case in result["cases"] if not case.get("expectation_met")]
    assert failed == []


def _grant(**overrides):
    grant = {
        "grant_id": "grant-1",
        "issuer": "owner",
        "subject": "agent-a",
        "actions": ["write"],
        "scope": {"kind": "repository", "repository": "repo-a"},
        "basis": "explicit-assignment",
        "issued_at": 100,
        "effective_at": 100,
        "expires_at": 1000,
        "evidence": [{"kind": "approval", "digest": "sha256:a"}],
    }
    grant.update(overrides)
    return grant


def _scope(**overrides):
    scope = {"kind": "repository", "repository": "repo-a"}
    scope.update(overrides)
    return scope


def _responsibility(**overrides):
    item = {
        "responsibility_id": "resp-1",
        "assigned_by": "owner",
        "subject": "agent-a",
        "actions": ["write"],
        "scope": _scope(),
        "assigned_at": 100,
        "effective_at": 100,
        "expires_at": 1000,
    }
    item.update(overrides)
    return item


def _accepted(**overrides):
    item = host.accept_responsibility(
        _responsibility(**overrides),
        actor="agent-a",
        accepted_at=200,
        evidence=[{"kind": "acceptance", "digest": "sha256:accept"}],
    )
    return item


def _provenance(**overrides):
    record = {
        "record_id": "prov-1",
        "actor": "agent-a",
        "action": "write",
        "resource": _scope(),
        "evidence": [{"kind": "operation", "digest": "sha256:op"}],
        "recorded_at": 300,
    }
    record.update(overrides)
    return host.seal_provenance_record(record)


def _transition(**overrides):
    request = {
        "schema_version": host.TRANSITION_SCHEMA,
        "transition_id": "transition-1",
        "actor": "agent-a",
        "action": "write",
        "resource": _scope(),
        "from_state": "draft",
        "to_state": "approved",
        "precondition": {"expected": "draft", "actual": "draft"},
        "evidence": [{"kind": "operation", "digest": "sha256:op"}],
        "allowed_transitions": {"draft": ["approved"], "approved": ["published"]},
    }
    request.update(overrides)
    return request


def test_default_deny_and_explicit_allow() -> None:
    scope = _scope()
    missing = host.evaluate_authority([], actor="agent-a", action="write", scope=scope, now=500)
    assert missing["verdict"] == "unknown"
    allowed = host.evaluate_authority([_grant()], actor="agent-a", action="write", scope=scope, now=500)
    assert allowed["verdict"] == "pass"
    wrong_action = host.evaluate_authority([_grant()], actor="agent-a", action="delete", scope=scope, now=500)
    assert wrong_action["verdict"] == "unknown"


def test_terminal_pending_and_stale_grants_never_pass() -> None:
    scope = _scope()
    assert host.evaluate_authority(
        [_grant(grant_id="old", revoked=True, supersedes=[])],
        actor="agent-a", action="write", scope=scope, now=500,
    )["verdict"] == "fail"
    future = _grant(grant_id="future", issued_at=600, effective_at=600)
    assert host.evaluate_authority([future], actor="agent-a", action="write", scope=scope, now=500)["verdict"] == "unknown"
    no_evidence = _grant(grant_id="bare", evidence=[])
    assert host.evaluate_authority([no_evidence], actor="agent-a", action="write", scope=scope, now=500)["verdict"] == "unknown"
    stale = host.evaluate_authority(
        [_grant()], actor="agent-a", action="write", scope=scope, now=500, evidence_digest="sha256:changed"
    )
    assert stale["verdict"] == "unknown"
    expired = _grant(grant_id="expired", expires_at=400)
    assert host.evaluate_authority([expired], actor="agent-a", action="write", scope=scope, now=500)["verdict"] == "fail"


def test_explicit_deny_dominates_and_unrelated_grants_are_ignored() -> None:
    scope = _scope()
    allow = _grant(grant_id="allow")
    deny = _grant(grant_id="deny", effect="deny")
    decided = host.evaluate_authority([allow, deny], actor="agent-a", action="write", scope=scope, now=500)
    assert decided["verdict"] == "fail"
    other_actor = _grant(grant_id="other", subject="agent-b")
    ignored = host.evaluate_authority([allow, other_actor], actor="agent-a", action="write", scope=scope, now=500)
    assert ignored["verdict"] == "pass"
    other_scope = _grant(grant_id="other-scope", scope=_scope(repository="repo-b"))
    scoped = host.evaluate_authority([allow, other_scope], actor="agent-a", action="write", scope=scope, now=500)
    assert scoped["verdict"] == "pass"


def test_scope_coverage_requires_all_requested_paths() -> None:
    grant = {"kind": "path", "repository": "repo-a", "paths": ["src"]}
    request = {"kind": "path", "repository": "repo-a", "paths": ["src/main.py", "docs/readme.md"]}
    assert host.scope_decision(grant, request)["verdict"] == "fail"
    covered = {"kind": "path", "repository": "repo-a", "paths": ["src/main.py"]}
    assert host.scope_decision(grant, covered)["verdict"] == "pass"
    project_grant = host.normalize_scope({"kind": "project", "project": "proj-1"})
    project_request = host.normalize_scope({"kind": "project", "project": "proj-1"})
    assert host.scope_decision(project_grant, project_request)["verdict"] == "pass"
    other_project = host.normalize_scope({"kind": "project", "project": "proj-2"})
    assert host.scope_decision(project_grant, other_project)["verdict"] == "fail"


def test_responsibility_requires_explicit_acceptance() -> None:
    proposed = host.evaluate_responsibility(
        [_responsibility()], actor="agent-a", action="write", scope=_scope(), now=500
    )
    assert proposed["verdict"] == "unknown"
    accepted = host.evaluate_responsibility(
        [_accepted()], actor="agent-a", action="write", scope=_scope(), now=500
    )
    assert accepted["verdict"] == "pass"
    with pytest.raises(host.GovernanceError):
        host.accept_responsibility(_responsibility(), actor="agent-b", accepted_at=200, evidence=[{"digest": "sha256:x"}])
    released = _accepted()
    released["released"] = True
    assert host.evaluate_responsibility(
        [released], actor="agent-a", action="write", scope=_scope(), now=500
    )["verdict"] == "fail"
    wrong_actor = host.evaluate_responsibility(
        [_accepted()], actor="agent-b", action="write", scope=_scope(), now=500
    )
    assert wrong_actor["verdict"] == "unknown"


def test_provenance_digest_chain_detects_tampering() -> None:
    first = _provenance()
    assert host.verify_provenance_record(first)["verdict"] == "pass"
    tampered = deepcopy(first)
    tampered["action"] = "delete"
    assert host.verify_provenance_record(tampered)["verdict"] == "fail"
    second = _provenance(
        record_id="prov-2", recorded_at=400, predecessor_digest=first["content_digest"]
    )
    assert host.verify_provenance_chain([first, second])["verdict"] == "pass"
    broken = deepcopy(second)
    broken.pop("content_digest")
    broken["predecessor_digest"] = "sha256:other"
    broken = host.seal_provenance_record(broken)
    assert host.verify_provenance_chain([first, broken])["verdict"] == "fail"
    assert host.verify_provenance_chain([])["verdict"] == "unknown"


def test_transition_requires_every_dimension_and_emits_receipt() -> None:
    decision = host.evaluate_transition(
        _transition(), grants=[_grant()], responsibilities=[_accepted()],
        provenance=[_provenance()], now=500,
    )
    assert decision["verdict"] == "pass"
    assert decision["allowed"] is True
    receipt = decision["receipt"]
    assert receipt is not None and receipt["schema_version"] == host.RECEIPT_SCHEMA
    assert host.verify_receipt_chain([receipt])["verdict"] == "pass"
    assert receipt["authority"]["grant_ids"] == ["grant-1"]
    assert receipt["responsibility"]["responsibility_ids"] == ["resp-1"]


def test_transition_failure_modes_never_emit_receipt() -> None:
    cases = [
        (_transition(), [], [_accepted()], [_provenance()], "unknown"),
        (_transition(), [_grant()], [_responsibility()], [_provenance()], "unknown"),
        (_transition(), [_grant()], [_accepted()], [], "fail"),
        (_transition(evidence=[{"digest": "sha256:unbound"}]), [_grant()], [_accepted()], [_provenance()], "fail"),
        (_transition(precondition={"expected": "draft", "actual": "approved"}), [_grant()], [_accepted()], [_provenance()], "fail"),
        (_transition(to_state="rejected"), [_grant()], [_accepted()], [_provenance()], "fail"),
        (_transition(from_state="draft", to_state="approved"), [_grant(grant_id="deny", effect="deny")], [_accepted()], [_provenance()], "fail"),
    ]
    for request, grants, responsibilities, provenance, expected in cases:
        decision = host.evaluate_transition(
            request, grants=grants, responsibilities=responsibilities,
            provenance=provenance, now=500,
        )
        assert decision["verdict"] == expected, decision["reasons"]
        assert decision["allowed"] is False
        assert decision["receipt"] is None


def test_transition_can_explicitly_waive_responsibility() -> None:
    decision = host.evaluate_transition(
        _transition(), grants=[_grant()], responsibilities=[], provenance=[_provenance()],
        now=500, require_responsibility=False,
    )
    assert decision["verdict"] == "pass"
    assert decision["checks"]["responsibility"]["verdict"] == "pass"


def test_ledger_chains_receipts_replays_and_rejects_conflicts() -> None:
    ledger = host.TransitionLedger()
    first_request = _transition()
    first = ledger.apply(
        first_request, grants=[_grant()], responsibilities=[_accepted()],
        provenance=[_provenance()], now=500,
    )
    assert first["verdict"] == "pass" and first["receipt"] is not None
    assert ledger.current_state(_scope()) == "approved"
    replay = ledger.apply(
        first_request, grants=[_grant()], responsibilities=[_accepted()],
        provenance=[_provenance()], now=500,
    )
    assert replay["replayed"] is True and replay["receipt"] == first["receipt"]
    conflict = ledger.apply(
        _transition(to_state="published", precondition={"expected": "approved", "actual": "approved"}),
        grants=[_grant()], responsibilities=[_accepted()], provenance=[_provenance()], now=500,
    )
    assert conflict["verdict"] == "fail" and conflict["receipt"] is None
    second = ledger.apply(
        _transition(
            transition_id="transition-2", from_state="approved", to_state="published",
            precondition={"expected": "approved", "actual": "approved"},
        ),
        grants=[_grant()], responsibilities=[_accepted()], provenance=[_provenance()], now=600,
    )
    assert second["verdict"] == "pass"
    assert second["receipt"]["previous_receipt_digest"] == first["receipt"]["content_digest"]
    assert ledger.current_state(_scope()) == "published"
    assert host.verify_receipt_chain(ledger.receipts)["verdict"] == "pass"
    restored = host.TransitionLedger.from_dict(ledger.to_dict())
    assert restored.current_state(_scope()) == "published"
    tampered = ledger.to_dict()
    tampered["receipts"][0]["to_state"] = "rejected"
    with pytest.raises(host.GovernanceError):
        host.TransitionLedger.from_dict(tampered)


def test_ledger_rejects_stale_from_state() -> None:
    ledger = host.TransitionLedger()
    ledger.states[host.digest_prefixed(_scope())] = "published"
    decision = ledger.apply(
        _transition(), grants=[_grant()], responsibilities=[_accepted()],
        provenance=[_provenance()], now=500,
    )
    assert decision["verdict"] == "fail"
    assert "from_state" in decision["reasons"][0]
