"""Internal consistency of the independently recorded Phase VI observations."""
import json
from pathlib import Path


def test_independent_ledger_scope_and_coverage():
    root = Path(__file__).resolve().parents[1]
    ledger = json.loads((root / "evidence/phase-6-independent-20261225.json").read_text())
    scenarios = json.loads((root / "conformance/phase-1-operational-scenarios.json").read_text())
    expected = {case["id"]: case["expected_outcome"] for case in scenarios["scenarios"]}
    signed = ledger["signed_fixtures"]
    assert signed["effects"] == 0
    assert len(signed["results"]) == len(expected) == 17
    assert {case["id"]: case["outcome"] for case in signed["results"]} == expected
    assert len(ledger["repetitions"]) == 3
    sessions = set()
    for run in ledger["repetitions"]:
        lifecycle, daemon = run["trials"]
        assert lifecycle["env_entry_ok"] and lifecycle["session_closed"]
        sessions.add(lifecycle["actions"][0])
        assert any(a.startswith("controlled_publication:") for a in lifecycle["actions"])
        assert daemon["env_entry_ok"] is None
        assert daemon["recovered_without_intervention"] is None
        assert daemon["instances"][2]["pid"] != daemon["instances"][3]["pid"]
    assert len(sessions) == 3
