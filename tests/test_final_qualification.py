"""Keep qualification evidence and advancement claims aligned."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return json.loads((ROOT / path).read_bytes())


def test_final_entry_gate_and_dependencies():
    package = read("evidence/gen-9-entry-package-20261225.json")
    ledger = read(package["qualification_ledger"])
    assert package["decision"] == ledger["decision"] == "READY FOR GEN 9"
    assert package["pre_gen9_blockers"] == []
    assert not package["gen9_compilation_initiated"] and not package["canonical_promotion"]
    assert not ledger["compiler_advancement_started"]
    custody = package["custody"]
    assert len(custody["sources"]) == 15 and len(custody["receipts"]) == 13
    assert (
        custody["baseline"]["artifact_sha256"] == custody["resources"]["producer_artifact_sha256"]
    )
    assert (
        package["provider_stage0"]
        == custody["copies"]["existing_generation"]["locked_stage0_revision"]
    )
    assert package["provider"]["state"] == "ready" and not package["provider"]["mismatches"]
    assert ledger["product"]["before"]["stale_reuse"]
    assert not ledger["product"]["after"]["stale_reuse"]
    rows = package["prioritized_unresolved_pressures"]
    assert len({r["roadmap_id"] for r in rows}) == len(rows)
    for rank, row in enumerate(rows, 1):
        assert row["rank"] == rank and row["classification"] in {"B", "C"}
        assert row["reproducer"] and row["acceptance_test"]
        for key, value in row.items():
            if key.endswith("commons_id"):
                assert package["commons"][value]["status"] != "obsolete"


def test_committed_trial_populations_and_restart():
    ledger = read("evidence/phase-6-final-20261225.json")
    scenarios = read("conformance/phase-1-operational-scenarios.json")["scenarios"]
    assert len(ledger["signed"]) == len(scenarios) == 17
    assert {r["id"]: r["outcome"] for r in ledger["signed"]} == {
        r["id"]: r["expected_outcome"] for r in scenarios
    }
    assert ledger["coordination"]["passed"] == ledger["coordination"]["total"] == 10
    restart = ledger["supervised"]
    assert restart["restarts"] == 2
    first, failed, last = restart["events"]
    assert len({r["actor"] for r in restart["events"]}) == 3
    assert first["generation"] == last["generation"] == restart["pin"]
    assert first["stale"] == last["stale"] == 3
    assert failed["event"] == "dependency_unavailable"
    cold, warm = ledger["environment"]["compiler"]["measurements"]
    assert cold["session"] == warm["session"] and warm["reused"]
    assert warm["summary"]["deferred_verdict"] == "UNKNOWN"
    assert warm["summary"]["invalid"] == warm["summary"]["executed"] == 0
