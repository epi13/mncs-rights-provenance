"""Signed delegation and continuity at the service admission boundary."""
import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest

from mncs_rights_provenance import provider, relations as r
from mncs_rights_provenance.attenuation import Connection, Refused
from scripts.qualify_phase3 import SPEC, ZERO, exercise, provision, save

CASES = {s["id"]: s for s in json.loads(SPEC.read_text())["scenarios"]}


def setup_case(folder, name):
    case = CASES[name]
    if case["category"] == "mncs-alpine" and not Path("/proc/sys/kernel/random/boot_id").is_file():
        pytest.skip("requires Linux boot identity")
    return provision(folder, case)


@pytest.mark.parametrize("name", CASES)
def test_signed_case(tmp_path, name):
    path, request, edges = setup_case(tmp_path, name)
    case = CASES[name]
    decision = provider.evaluate(path, request)
    assert decision.eligible.value == case["expected_eligibility"]
    assert decision.outcome.value == exercise(path, request, None) == case["expected_outcome"]
    assert decision.freshness == (r.Verdict.PASS if case["snapshot_fresh"] else r.Verdict.UNKNOWN)
    assert {e.evidence for e in edges} <= set(decision.findings[0].evidence)


@pytest.mark.parametrize("name", ["worker-delegation-independent-evaluation", "alpine-daemon-service-authority"])
def test_requires_complete_pinned_edges(tmp_path, name):
    path, request, _ = setup_case(tmp_path, name)
    cfg = json.loads(path.read_text())
    bundle = Path(cfg["bundle"])
    doc = json.loads(bundle.read_text())
    save(bundle, doc | {"delegations": doc["delegations"][:1]})
    assert provider.evaluate(path, request).outcome == r.Response.OBSERVE
    save(bundle, {k: v for k, v in doc.items() if k != "delegations"})
    with pytest.raises(ValueError):
        provider.evaluate(path, request)
    save(bundle, doc)
    save(path, {k: v for k, v in cfg.items() if k != "hierarchy_digest"})
    with pytest.raises(ValueError):
        provider.evaluate(path, request)
    save(path, cfg)
    doc["delegations"][0]["parent"]["revision"] = "modified"
    save(bundle, doc)
    with pytest.raises(ValueError, match="verification"):
        provider.evaluate(path, request)


def test_pin_change_before_redemption(tmp_path):
    path, request, _ = setup_case(tmp_path, "worker-delegation-independent-evaluation")
    with Connection(path, peer=request.participant, ceiling=request, lifetime_ns=10**10) as conn:
        token = conn.issue("job", request, lifetime_ns=10**10)
        save(path, json.loads(path.read_text()) | {"hierarchy_digest": ZERO})
        with pytest.raises(Refused) as err:
            conn.redeem(token, "job", request)
        assert err.value.outcome == r.Response.OBSERVE


def test_succession_requires_bound_process_and_release(tmp_path):
    path, request, _ = setup_case(tmp_path, "alpine-init-process-succession")
    prior = replace(request, participant="process:pid-9012:start-43659000")
    with pytest.raises(ValueError, match="operation"):
        provider.evaluate(path, prior)
    bundle = tmp_path / "bundle"
    doc = json.loads(bundle.read_text())
    del doc["events"][2]
    save(bundle, doc)
    with pytest.raises(ValueError, match="broken history"):
        provider.evaluate(path, request)


def test_delegation_does_not_cross_tenants_or_revisions(tmp_path):
    path, request, _ = setup_case(tmp_path, "concurrent-isolated-worktrees")
    other = replace(request.effects[0], revision="unrelated")
    for q in (replace(request, participant="agent:other"), replace(request, effects=(other,)),
              replace(request, effects=(*request.effects, other))):
        assert provider.evaluate(path, q).outcome == r.Response.OBSERVE


def test_receipt():
    receipt = json.loads((SPEC.parents[1]/"evidence/phase-III-E.json").read_text())
    assert receipt["scenarios_sha256"] == sha256(SPEC.read_bytes()).hexdigest()
    assert receipt["effects_executed"] == 0
    for name, expected in receipt["qualification_pins"].items():
        file = SPEC.parents[1] / f"evidence/gen8-{name}-qualification.json"
        assert sha256(file.read_bytes()).hexdigest() == expected
    assert len(receipt["results"]) == len(CASES) == 17
    assert {row["id"] for row in receipt["results"]} == set(CASES)
    for row in receipt["results"]:
        assert row["outcome"] == CASES[row["id"]]["expected_outcome"]
        assert row["eligible"] == CASES[row["id"]]["expected_eligibility"]


def test_pin_rotation_during_traversal(tmp_path):
    path, request, _ = setup_case(tmp_path, "worker-delegation-independent-evaluation")

    class RotatingIndex:
        def intern(self, rows):
            return tuple(range(1, len(rows)+1))

        def routes(self, req, effects, parents, digest):
            save(path, json.loads(path.read_text()) | {"hierarchy_digest": ZERO})
            leaf, = effects
            middle = parents[req.participant, req.intent, leaf][0].parent
            root = parents[req.participant, req.intent, middle][0].parent
            return {leaf: ((leaf, middle, root), None)}

    with pytest.raises(ValueError, match="configuration changed"):
        provider.evaluate(path, request, native_index=RotatingIndex())
