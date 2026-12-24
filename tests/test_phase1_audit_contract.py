"""Regression contract for Rights & Provenance Phase I relational audit deliverables."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mncs_rights_provenance.relations import (
    DIMENSIONS,
    Effect,
    Relation,
    Request,
    Snapshot,
    Verdict,
)

REPO = Path(__file__).resolve().parents[1]
AUDIT_DOC = REPO / "docs" / "phase-1-relational-responsibility-audit.md"
ROADMAP_DOC = REPO / "docs" / "relational-architecture-roadmap.md"
AUDIT_SCRIPT = REPO / "scripts" / "audit_ecosystem_relations.py"
AUDIT_EVIDENCE = REPO / "evidence" / "phase-1-relational-responsibility-audit-20261224.json"
SCENARIOS_SPEC = REPO / "conformance" / "phase-1-operational-scenarios.json"


def _load_scenarios() -> dict:
    assert SCENARIOS_SPEC.is_file(), f"missing {SCENARIOS_SPEC}"
    return json.loads(SCENARIOS_SPEC.read_text(encoding="utf-8"))


def test_phase1_deliverables_exist_and_cover_required_sections():
    for path in (AUDIT_DOC, ROADMAP_DOC, AUDIT_SCRIPT, AUDIT_EVIDENCE, SCENARIOS_SPEC):
        assert path.is_file(), f"missing Phase I deliverable: {path}"

    audit_text = AUDIT_DOC.read_text(encoding="utf-8")
    for required_heading in (
        "## 1. Ecosystem-Wide Inventory of Relational Responsibilities",
        "## 2. Duplicated Implementations, Authority Conflicts & Fragmented Relationships",
        "## 3. First-Principles Analysis of Procedural Restrictions & Simplification Opportunities",
        "## 4. Native MNCS Inventory, Host Dependencies & Gen 9 Compiler Pressures",
        "## 5. Relational Projection, Incremental Invalidation, Scalability & Distributed Requirements",
        "## 6. Environmental Ambience, Participant Capability Independence & Autonomous Operation Baseline",
        "## 7. Architectural Readiness for MNCS-Alpine",
        "## 8. Remaining Uncertainties & Explicit Non-Goals",
    ):
        assert required_heading in audit_text, f"audit doc missing section: {required_heading}"

    roadmap_text = ROADMAP_DOC.read_text(encoding="utf-8")
    for phase in (
        "## Phase II — Native MNCS Semantic Conversion",
        "## Phase III — Relational Expression, Composition & Hierarchy Support",
        "## Phase IV — Efficient Relational Projections & Incremental Invalidation",
        "## Phase V — Consumer Integration & Elimination of Redundant Mechanisms",
        "## Phase VI — Autonomous Operation, Verification & Ambience Measurement",
        "## Concrete Gen 9 Compiler Pressure Checklist",
        "## Fresh Participant Entry Checklist for Phase II",
    ):
        assert phase in roadmap_text, f"roadmap missing section: {phase}"


def test_phase1_evidence_json_integrity_and_epistemic_boundaries():
    data = json.loads(AUDIT_EVIDENCE.read_text(encoding="utf-8"))
    assert data["schema_version"] == "mncs.rights-provenance.phase1-relational-audit/1"
    assert data["observed_content_digest"].startswith("sha256:")
    assert data["measurement_limits"], "evidence must record explicit measurement limits"
    inv = data["observed"]["rights_provenance_inventory"]
    assert inv["mncs_module_count"] >= 11
    assert inv["python_module_count"] >= 34
    assert data["observed"]["ecosystem_summary"]["total_mncs_family_dirs"] >= 50


def test_audit_script_self_only_mode_is_deterministic():
    proc1 = subprocess.run(
        [sys.executable, str(AUDIT_SCRIPT), "--rp-root", str(REPO), "--self-only"],
        capture_output=True,
        text=True,
        check=True,
    )
    proc2 = subprocess.run(
        [sys.executable, str(AUDIT_SCRIPT), "--rp-root", str(REPO), "--self-only"],
        capture_output=True,
        text=True,
        check=True,
    )
    d1 = json.loads(proc1.stdout)
    d2 = json.loads(proc2.stdout)
    assert d1["mode"] == "self-only"
    assert d1["observed_content_digest"] == d2["observed_content_digest"]
    inventory = d1["observed"]["rights_provenance_inventory"]
    paths = {str(p.relative_to(REPO)) for p in (REPO / "language").glob("*.mncs")}
    assert "language/rights_hierarchy.mncs" in paths
    assert inventory["mncs_module_count"] == len(paths)
    assert {row["path"] for row in inventory["mncs_modules"]} == paths


@pytest.mark.parametrize(
    "scenario",
    _load_scenarios()["scenarios"],
    ids=lambda s: s["id"],
)
def test_operational_scenario_matches_relations_core(scenario: dict):
    effects = tuple(
        Effect(e["resource"], e["revision"], e["kind"]) for e in scenario["effects"]
    )
    request = Request(scenario["participant"], scenario["intent"], effects)

    rows: list[Relation] = []
    for effect in effects:
        for dim in DIMENSIONS:
            verdict = Verdict(scenario["dimensions"][dim])
            rows.append(
                Relation(
                    participant=scenario["participant"],
                    intent=scenario["intent"],
                    effect=effect,
                    dimension=dim,
                    verdict=verdict,
                    evidence=f"ev:{scenario['id']}:{dim}:{verdict.value.lower()}",
                )
            )

    snapshot = Snapshot(
        "phase1-audit-policy",
        1,
        100,
        200,
        tuple(rows),
    )
    current_digest = snapshot.digest if scenario["snapshot_fresh"] else ("0" * 64)
    decision = snapshot.evaluate(request, now=150, current_digest=current_digest)

    assert decision.outcome.value == scenario["expected_outcome"], (
        f"{scenario['id']}: expected outcome {scenario['expected_outcome']}, got {decision.outcome}"
    )
    assert decision.eligible.value == scenario["expected_eligibility"], (
        f"{scenario['id']}: expected eligibility {scenario['expected_eligibility']}, got {decision.eligible}"
    )
    if not scenario["snapshot_fresh"]:
        assert decision.outcome.value != "Proceed", "stale snapshot must never produce Proceed"


def test_operational_scenarios_cover_both_ecosystem_and_alpine():
    scenarios = _load_scenarios()["scenarios"]
    categories = {s["category"] for s in scenarios}
    assert categories == {"ecosystem", "mncs-alpine"}
    assert sum(1 for s in scenarios if s["category"] == "ecosystem") >= 11
    assert sum(1 for s in scenarios if s["category"] == "mncs-alpine") >= 6


def test_wire_probe_distinguishes_legacy_from_dual_reader(tmp_path):
    from scripts.audit_ecosystem_relations import probe_drift_invariants

    store = tmp_path / "mncs-store/src/store"
    store.mkdir(parents=True)
    (store / "relationship.mncs").write_text("fn validate_exact(view: [byte; 172]) { if view[2] != 2 {} }")
    feed = tmp_path / "mncs-index/runner/mncs_index/store_feed.py"
    feed.parent.mkdir(parents=True)
    key = "store_index_relationship_wire_format"
    legacy = r'LEGACY_RELATION_SIZE = 80; old = b"MR\x01\x00"'
    feed.write_text(legacy + r' # RELATION_SIZE = 172; new = b"MR\x02\x00"')
    assert probe_drift_invariants(tmp_path)[key]["index_v1_only"]
    feed.write_text(legacy + r'''
RELATION_SIZE = 172
new = b"MR\x02\x00"
PROJECTION_SIZE = 132
pj = b"PJ\x01\x00"
''')
    probe = probe_drift_invariants(tmp_path)[key]
    assert probe["index_decodes_v1_80b"] and probe["index_decodes_v2_172b"]
    assert not probe["index_v1_only"]
    assert probe["index_decodes_projection_v1_132b"]
    assert probe["store_uses_projection_v1_132b"] is None
