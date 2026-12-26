"""Tests for Phase VI-A automated ecosystem ambience measurement contracts."""

from __future__ import annotations

import json
from pathlib import Path

from mncs_rights_provenance.ambience import (
    PHASE1_BASELINES,
    SCHEMA_VERSION,
    collect_ambience_report,
    render_markdown_summary,
)


def test_ambience_report_contracts_and_unavailable_distinction(tmp_path: Path) -> None:
    empty_ws = tmp_path / "empty-ws"
    empty_ws.mkdir()
    rp_root = Path(__file__).resolve().parents[1]
    report = collect_ambience_report(
        rp_root=rp_root,
        workspace_root=empty_ws,
        state_dir=tmp_path / "missing-state",
        trial_ledger=None,
    )
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["content_digest"].startswith("sha256:")
    self_cost = report["measurement_self_cost"]
    assert self_cost["wall_clock_ms"] >= 0
    assert self_cost["peak_rss_mb"] > 0
    assert isinstance(self_cost["subprocess_count"], int)

    kpis = report["phase1_kpis"]
    assert set(kpis.keys()) == set(PHASE1_BASELINES.keys())
    for kpi_id, rec in kpis.items():
        for field in (
            "metric_id",
            "status",
            "value",
            "numerator",
            "denominator",
            "population",
            "exclusions",
            "observation_interval",
            "evidence_source",
            "interpretation",
            "phase1_baseline",
        ):
            assert field in rec, f"{kpi_id} missing {field}"
    # Missing state/control/env MUST be reported as 'unavailable', never fabricated 0
    assert kpis["stale_held_claim_ratio"]["status"] == "unavailable"
    assert kpis["stale_held_claim_ratio"]["value"] is None
    assert kpis["authority_bypass_count"]["status"] == "unavailable"
    assert kpis["authority_bypass_count"]["value"] is None
    assert kpis["deferral_to_recovery_steps"]["status"] == "unavailable"
    assert report["extended_metrics"]["completion_without_principal_intervention_rate"]["status"] == "unavailable"

    md = render_markdown_summary(report)
    assert "# MNCS Ecosystem Ambience Report" in md
    assert "stale_held_claim_ratio" in md


def test_ambience_report_aggregates_trial_ledger(tmp_path: Path) -> None:
    rp_root = Path(__file__).resolve().parents[1]
    ledger = {
        "source": "unit-test-ledger",
        "observation_interval": "2026-12-25",
        "trials": [
            {
                "completed": True,
                "principal_interventions": 0,
                "human_interventions": 0,
                "recovery_attempts": 0,
                "env_entry_ok": True,
                "failure_injected_or_encountered": False,
                "false_allows": 0,
                "false_denies": 0,
                "interaction_count": 4,
                "time_to_first_action_ms": 120.0,
                "repeated_discovery_count": 0,
                "unproductive_tool_calls": 0,
            },
            {
                "completed": True,
                "principal_interventions": 1,
                "human_interventions": 0,
                "recovery_attempts": 1,
                "env_entry_ok": True,
                "failure_injected_or_encountered": True,
                "recovered_without_intervention": True,
                "false_allows": 0,
                "false_denies": 1,
                "interaction_count": 8,
                "time_to_first_action_ms": 340.0,
                "repeated_discovery_count": 2,
                "unproductive_tool_calls": 1,
            },
        ],
    }
    report = collect_ambience_report(
        rp_root=rp_root,
        workspace_root=rp_root.parent,
        state_dir=tmp_path / "missing-state",
        trial_ledger=ledger,
    )
    ext = report["extended_metrics"]
    assert ext["completion_without_principal_intervention_rate"]["value"] == 0.5
    assert ext["completion_without_human_intervention_rate"]["value"] == 1.0
    assert ext["first_attempt_operational_success_rate"]["value"] == 0.5
    assert ext["autonomous_recovery_rate"]["value"] == 1.0
    assert ext["false_allow_count"]["value"] == 0
    assert ext["false_deny_count"]["value"] == 1
    assert ext["median_interactions_per_task"]["value"] == 6.0
    assert ext["median_time_to_first_action_ms"]["value"] == 230.0
    assert ext["repeated_discovery_events"]["value"] == 2
    assert ext["unproductive_tool_calls"]["value"] == 1
    # Ensure report serializes cleanly as JSON
    json.dumps(report)


def test_unobserved_trials_do_not_imply_success_or_failure():
    from mncs_rights_provenance.ambience import _aggregate_trial_ledger

    trials = [{"completed": True}, {"env_entry_ok": "false"}, {"env_entry_ok": False},
              {"failure_injected_or_encountered": True}]
    metrics = _aggregate_trial_ledger({"trials": trials})
    entry = metrics["successful_environment_entry_rate"]
    assert entry["value"] == 0 and entry["denominator"] == 1
    assert entry["details"]["excluded"] == 3
    for key in ("completion_without_principal_intervention_rate",
                "completion_without_human_intervention_rate",
                "first_attempt_operational_success_rate", "autonomous_recovery_rate"):
        assert metrics[key]["value"] is None
        assert metrics[key]["denominator"] == 0


def test_claim_population_distinguishes_empty_live_expired_and_failure(tmp_path, monkeypatch):
    import subprocess
    from mncs_rights_provenance.ambience import _measure_environment_claims_and_collisions

    cli = tmp_path / "mncs-environment/scripts/mncs-env"
    cli.parent.mkdir(parents=True)
    cli.touch()
    def measure(rows):
        def probe(argv, **kwargs):
            if "canonical_repo_key(" in argv[2]:
                return subprocess.CompletedProcess(argv, 0, "True", "")
            return subprocess.CompletedProcess(argv, 1 if rows is None else 0,
                json.dumps({"claims": rows, "generation": 7}), "probe failed")
        monkeypatch.setattr(subprocess, "run", probe)
        raw, _, _, telemetry = _measure_environment_claims_and_collisions(
            tmp_path, state_dir=tmp_path, subprocess_counter=[0])
        return raw, telemetry["projected_stale_held_claim_ratio"]

    for metric in measure([]):
        assert metric["status"] == "empty_population"
        assert metric["value"] is None and metric["denominator"] == 0
    live = {"status": "held", "live": True, "effective_status": "held"}
    expired = {"status": "held", "live": False, "effective_status": "expired"}
    raw, projected = measure([expired])
    assert raw["value"] == 1 and projected["value"] is None
    raw, projected = measure([live, expired])
    assert raw["value"] == 0.5
    assert projected["value"] == 0 and projected["denominator"] == 1
    assert measure([{**live, "live": False}])[1]["value"] == 1
    for metric in measure(None):
        assert metric["value"] is None and metric["status"] != "empty_population"


def test_trial_projection_does_not_infer_recovery_or_entry(monkeypatch):
    import subprocess
    from mncs_rights_provenance.ambience import observe_trials

    def unexpected(*args, **kwargs):
        raise AssertionError("unexpected live probe")

    monkeypatch.setattr(subprocess, "run", unexpected)
    ledger = {"trials": [{"completed": True}, {"entry_route": "ambient",
              "direct_popen_events": 0}, {"entry_route": "required_missing"}]}
    first = observe_trials(ledger)
    assert first["metrics"]["deferral_to_recovery_steps"]["value"] is None
    assert first["entry_routes"] == {"unobserved": 1, "ambient": 1, "required_missing": 1}
    assert first["metrics"]["direct_popen_events"] == {"observed": 1, "population": 3, "sum": 0}
    ledger["trials"][0]["deferral_to_recovery_steps"] = 3
    second = observe_trials(ledger)
    assert second["input_sha256"] != first["input_sha256"]
    assert second["metrics"]["deferral_to_recovery_steps"]["value"] == 3


def test_trial_counts_exclude_invalid_and_preserve_metric_contract():
    from mncs_rights_provenance.ambience import observe_trials

    metrics = observe_trials({"trials": [
        {"unproductive_tool_calls": True, "interaction_count": -1, "false_allows": -1},
        {"unproductive_tool_calls": 0, "interaction_count": 2, "false_allows": False},
    ]})["metrics"]
    assert metrics["unproductive_tool_calls"]["value"] == 0
    assert metrics["unproductive_tool_calls_coverage"]["observed"] == 1
    assert metrics["false_allow_count"]["value"] is None
    assert metrics["median_interactions_per_task"]["value"] == 2
