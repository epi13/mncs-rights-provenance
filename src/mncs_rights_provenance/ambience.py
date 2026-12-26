"""Automated MNCS ecosystem ambience measurement (Phase VI-A).

Defines formal, machine-readable measurement contracts for:
- The 5 original Phase I baseline KPIs:
  1. zero_config_native_invocation_rate
  2. stale_held_claim_ratio
  3. authority_bypass_count
  4. canonical_identity_collisions
  5. deferral_to_recovery_steps
- Extended operational ambience indicators aggregated from existing owning
  authorities (Environment Store/CLI, Control MCP, Rights & Provenance,
  MNCS-Commons, Doctor, Index, Fabric, and Phase VI trial ledgers).
- Measurement self-cost (wall-clock milliseconds, peak RSS MiB, subprocess count).

Never fabricates missing observations: unavailable measurements explicitly
report ``status="unavailable"`` with ``value=None`` and a reason. Never
creates a competing centralized activity authority.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import statistics
import resource
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = "mncs.rights-provenance.ambience-measurement/1"

# Original Phase I baseline values (2026-12-24 audit, docs/phase-1-relational-responsibility-audit.md §6.2)
PHASE1_BASELINES: dict[str, dict[str, Any]] = {
    "zero_config_native_invocation_rate": {
        "value": 0.0,
        "display": "0%",
        "target": "100%",
        "note": "MNCS_BIN was required on default $PATH because ~/.local/bin/mncs resolves to the Python Standard CLI.",
    },
    "stale_held_claim_ratio": {
        "value": 0.943,
        "numerator": 33,
        "denominator": 35,
        "display": "94.3% (33/35 page 1)",
        "target": "< 5%",
        "note": "Page-1 expired claims still reported status='held' without automatic expiry projection.",
    },
    "authority_bypass_count": {
        "value": 7,
        "display": "7 direct mutating MCP tools",
        "target": "0",
        "note": "Direct file_write/file_patch/file_delete/terminal_exec/terminal_start/git_merge/git_push bypassed admission.",
    },
    "canonical_identity_collisions": {
        "value": 2,
        "display": "2 observed collisions",
        "target": "0",
        "note": "'MNCS-Commons' vs 'mncs-commons' casing split and single ctrl_* principal for all MCP clients.",
    },
    "deferral_to_recovery_steps": {
        "value": 4,
        "display": "4+ manual procedural steps",
        "target": "1",
        "note": "Close session -> re-enter -> adopt dirty checkout -> grant scope prose workflow.",
    },
}


def _contract(
    *,
    metric_id: str,
    status: str,
    value: Any,
    numerator: int | float | None,
    denominator: int | float | None,
    population: str,
    exclusions: str,
    observation_interval: str,
    evidence_source: str,
    interpretation: str,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "metric_id": metric_id,
        "status": status,  # observed | unavailable | unknown
        "value": value,
        "numerator": numerator,
        "denominator": denominator,
        "population": population,
        "exclusions": exclusions,
        "observation_interval": observation_interval,
        "evidence_source": evidence_source,
        "interpretation": interpretation,
    }
    if metric_id in PHASE1_BASELINES:
        record["phase1_baseline"] = PHASE1_BASELINES[metric_id]
    if reason is not None:
        record["reason"] = reason
    if details is not None:
        record["details"] = details
    return record


def _measure_zero_config_native_invocation(
    rp_root: Path,
    workspace_root: Path,
    *,
    subprocess_counter: list[int],
) -> dict[str, Any]:
    """Probe native RP execution with MNCS_BIN unset and default PATH."""
    env = dict(os.environ)
    env.pop("MNCS_BIN", None)
    env.pop("MNCS_VM_BIN", None)
    env.pop("MNCS_EMBED_LIB", None)
    src_dir = str(rp_root / "src")
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    # Test 2 canonical native invocation entrypoints:
    # (1) partitioning.py native libmncs_embed.so admission kernel
    # (2) license_action_runtime.py native rights_license_actions.mncs resolution
    probe_code = r"""
import json, sys
from mncs_rights_provenance import partitioning, license_action_runtime
results = {}
try:
    v = partitioning.admit_partition_policy(
        expected_generation=1, delivered_generation=1,
        row_count=10, max_rows=65536,
        already_received=False, digest_matches=True, revoked_input=False,
    )
    stats = partitioning.native_runtime_stats()
    results["partition_native_embed"] = (v == 0 and stats.get("authority_engine") == "native-mncs-embed")
    results["partition_engine"] = stats.get("authority_engine")
except Exception as exc:
    results["partition_native_embed"] = False
    results["partition_error"] = f"{type(exc).__name__}: {exc}"
try:
    exe, _ = license_action_runtime._selected_binary()
    results["license_actions_binary_resolved"] = exe is not None
    results["license_actions_binary"] = str(exe) if exe else None
except Exception as exc:
    results["license_actions_binary_resolved"] = False
    results["license_actions_error"] = f"{type(exc).__name__}: {exc}"
print(json.dumps(results))
"""
    try:
        subprocess_counter[0] += 1
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            cwd=str(rp_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            return _contract(
                metric_id="zero_config_native_invocation_rate",
                status="unknown",
                value=None,
                numerator=None,
                denominator=2,
                population="2 canonical native RP runtime entrypoints with MNCS_BIN/MNCS_VM_BIN/MNCS_EMBED_LIB unset",
                exclusions="Explicit caller-supplied binary overrides",
                observation_interval="point-in-time probe",
                evidence_source="mncs_rights_provenance.{partitioning,license_action_runtime}",
                interpretation="Fraction of native RP execution entrypoints succeeding on default $PATH without manual MNCS_BIN configuration.",
                reason=f"probe exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:200]}",
            )
        data = json.loads(proc.stdout)
        checks = [
            bool(data.get("partition_native_embed")),
            bool(data.get("license_actions_binary_resolved")),
        ]
        num = sum(1 for c in checks if c)
        den = len(checks)
        return _contract(
            metric_id="zero_config_native_invocation_rate",
            status="observed",
            value=round(num / den, 4),
            numerator=num,
            denominator=den,
            population="2 canonical native RP runtime entrypoints (native-mncs-embed partition policy + license_action_runtime binary resolution) with MNCS_BIN unset",
            exclusions="Explicit MNCS_BIN / MNCS_EMBED_LIB overrides; PATH entries not executable",
            observation_interval="point-in-time probe",
            evidence_source="mncs_rights_provenance.{partitioning,license_action_runtime}",
            interpretation="1.0 means zero-config native invocation succeeds across both entrypoints without manual MNCS_BIN wiring.",
            details=data,
        )
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return _contract(
            metric_id="zero_config_native_invocation_rate",
            status="unavailable",
            value=None,
            numerator=None,
            denominator=2,
            population="2 canonical native RP runtime entrypoints with MNCS_BIN unset",
            exclusions="Explicit overrides",
            observation_interval="point-in-time probe",
            evidence_source="mncs_rights_provenance.{partitioning,license_action_runtime}",
            interpretation="Fraction of native RP entrypoints succeeding without MNCS_BIN.",
            reason=f"{type(exc).__name__}: {exc}",
        )


def _measure_environment_claims_and_collisions(
    workspace_root: Path,
    *,
    state_dir: Path | None = None,
    session_id: str | None = None,
    subprocess_counter: list[int],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Measure stale_held_claim_ratio, canonical_identity_collisions, orphaned_claims, and env_telemetry."""
    resolved_state = state_dir or (Path.home() / ".local" / "share" / "mncs-environment")
    mncs_env = workspace_root / "mncs-environment" / "scripts" / "mncs-env"
    if not mncs_env.is_file() or not resolved_state.is_dir():
        unavail_stale = _contract(
            metric_id="stale_held_claim_ratio",
            status="unavailable",
            value=None,
            numerator=None,
            denominator=None,
            population="Live held Environment Store claims",
            exclusions="Released claims",
            observation_interval="point-in-time Store query",
            evidence_source="mncs-environment Store claims projection",
            interpretation="Share of raw status='held' claims that are no longer live/expired.",
            reason="mncs-env script or Environment state directory unavailable",
        )
        unavail_coll = _contract(
            metric_id="canonical_identity_collisions",
            status="unavailable",
            value=None,
            numerator=None,
            denominator=None,
            population="Repository names in live claims + Control MCP principal identities",
            exclusions="Unregistered scratch dirs",
            observation_interval="point-in-time check",
            evidence_source="mncs-environment claims + mncs-control-mcp PrincipalRegistry",
            interpretation="0 means no casing splits or collapsed client-vs-operator principals.",
            reason="Environment state directory unavailable",
        )
        unavail_orphan = _contract(
            metric_id="orphaned_claims_count",
            status="unavailable",
            value=None,
            numerator=None,
            denominator=None,
            population="Live claims with missing/inactive owner sessions",
            exclusions="Released claims",
            observation_interval="point-in-time Store query",
            evidence_source="mncs-environment Store claims projection",
            interpretation="Count of expired/non-live claims still carrying raw status='held'.",
            reason="Environment state directory unavailable",
        )
        return unavail_stale, unavail_coll, unavail_orphan, {"status": "unavailable", "projected_stale_held_claim_ratio": unavail_stale, "live_only_claims_available": False}

    raw_claims: list[dict[str, Any]] = []
    store_gen: Any = "unknown"
    claims_source = "unavailable"
    claims_error: str | None = None
    try:
        # Read-only direct query using mncs_env Store backend (faster & avoids requiring an active session_id)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(workspace_root / "mncs-environment") + (
            os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
        )
        query_code = r"""
import json, pathlib, sys
from mncs_env import claims as env_claims
from mncs_env import sessions as env_sessions
from mncs_env.identity import canonical_repo_key
state_dir = pathlib.Path(sys.argv[1])
out = {"generation": None, "claims": [], "total_claims": 0, "source": "store"}
# Try reading canonical Store claims via Session store factory
try:
    from mncs_env.store_backend import StoreBackend
    if not (state_dir / "store" / "head").is_file():
        raise FileNotFoundError("Environment Store head unavailable")
    sb = StoreBackend(state_dir, defer_mutation=True)
    try:
        out["generation"] = sb.generation() if hasattr(sb, "generation") else None
        rows = env_claims.latest_claims(env_claims.read_latest_records(sb))
        if sb.generation() != out["generation"]:
            raise RuntimeError("claim generation changed during measurement")
        from datetime import datetime, timezone
        observed_at = datetime.now(timezone.utc)
        for row in rows:
            if row.get("status") == "held":
                row["live"] = env_claims.liveness(row, None, observed_at) != "expired"
                row["effective_status"] = env_claims.effective_status(row)
        out["total_claims"] = len(rows)
        out["claims"] = [{key: row.get(key) for key in ("repository", "status", "live", "effective_status")} for row in rows]
    finally:
        if hasattr(sb, "close"):
            sb.close()
except Exception as exc:
    out["store_error"] = f"{type(exc).__name__}: {exc}"
print(json.dumps(out, default=str))
"""
        subprocess_counter[0] += 1
        proc = subprocess.run(
            [sys.executable, "-c", query_code, str(resolved_state)],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            payload = json.loads(proc.stdout)
            store_gen = payload.get("generation")
            raw_claims = payload.get("claims") or []
            claims_source = str(payload.get("source") or "store")
            if payload.get("store_error") and not raw_claims:
                claims_error = str(payload["store_error"])
        else:
            claims_error = f"probe exited {proc.returncode}: {(proc.stderr or '').strip()[:200]}"
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        claims_error = f"{type(exc).__name__}: {exc}"

    # Optional CLI session claims fallback if session_id was supplied and direct query returned empty
    if claims_error and session_id:
        try:
            subprocess_counter[0] += 1
            clm_proc = subprocess.run(
                [
                    sys.executable, str(mncs_env),
                    "--state-dir", str(resolved_state),
                    "--persistence", "store",
                    "claims", session_id, "--offset", "0", "--limit", "128",
                ],
                capture_output=True, text=True, timeout=20, check=False,
            )
            if clm_proc.returncode == 0:
                d = json.loads(clm_proc.stdout)
                raw_claims = d.get("claims", [])
                claims_source = "mncs-env-cli"
                claims_error = None
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            claims_error = claims_error or f"{type(exc).__name__}: {exc}"

    # Canonical Control MCP principal separation check (works regardless of Store availability)
    control_collision = 0
    control_checked = False
    control_details: dict[str, Any] = {}
    control_src = workspace_root / "mncs-control-mcp" / "src"
    if control_src.is_dir():
        try:
            probe_ctrl = r"""
import json, sys
from mncs_control_mcp.effect_admission import PrincipalRegistry, MUTATING_TOOL_EFFECTS
reg = PrincipalRegistry("ctrl_probe_root")
c1 = reg.issue_client_principal(client_id="ambience-a", session_id="s1")
c2 = reg.issue_client_principal(client_id="ambience-b", session_id="s2")
distinct = len({"ctrl_probe_root", reg.default_client_principal.principal_id, c1.principal_id, c2.principal_id}) == 4
print(json.dumps({"distinct": distinct, "mediated_count": len(MUTATING_TOOL_EFFECTS)}))
"""
            env_c = dict(os.environ)
            env_c["PYTHONPATH"] = str(control_src) + (os.pathsep + env_c["PYTHONPATH"] if env_c.get("PYTHONPATH") else "")
            subprocess_counter[0] += 1
            pc = subprocess.run([sys.executable, "-c", probe_ctrl], env=env_c, capture_output=True, text=True, timeout=10, check=False)
            if pc.returncode == 0:
                cd = json.loads(pc.stdout)
                control_checked = True
                control_collision = 0 if cd.get("distinct") else 1
                control_details = cd
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            control_details = {"error": str(exc)}

    # Check repo casing equivalence in mncs-environment identity.py
    identity_collision = 0
    identity_checked = False
    env_id_py = workspace_root / "mncs-environment" / "mncs_env" / "identity.py"
    if env_id_py.is_file():
        try:
            env_e = dict(os.environ)
            env_e["PYTHONPATH"] = str(workspace_root / "mncs-environment")
            subprocess_counter[0] += 1
            pe = subprocess.run(
                [sys.executable, "-c", "from mncs_env.identity import canonical_repo_key; print(canonical_repo_key('MNCS-Commons') == canonical_repo_key('mncs-commons'))"],
                env=env_e, capture_output=True, text=True, timeout=10, check=False,
            )
            if pe.returncode == 0:
                identity_checked = True
                identity_collision = 0 if pe.stdout.strip() == "True" else 1
        except (OSError, subprocess.SubprocessError):
            pass

    env_cli_py = workspace_root / "mncs-environment" / "mncs_env" / "cli.py"
    live_only_available = False
    if env_cli_py.is_file():
        live_only_available = "--live-only" in env_cli_py.read_text(encoding="utf-8", errors="replace")

    repo_casing_variants: list[str] = []
    projected_stale_kpi: dict[str, Any]
    if raw_claims or (claims_error is None and claims_source != "unavailable"):
        held = [c for c in raw_claims if c.get("status") == "held"]
        expired_held = [
            c for c in held
            if c.get("live") is False or c.get("effective_status") == "expired"
        ]
        projected_held = [
            c for c in held
            if c.get("effective_status", "held" if c.get("live") is not False else "expired") == "held"
        ]
        projected_stale = [
            c for c in projected_held
            if c.get("live") is False
        ]
        repos = Counter(str(c.get("repository")) for c in raw_claims if c.get("repository"))
        repo_casing_variants = sorted(
            r for r in repos if any(o != r and o.casefold() == r.casefold() for o in repos)
        )
        # With canonical_repo_key enabled, distinct raw strings only count as collisions if identity resolver disagrees.
        raw_coll_count = identity_collision + control_collision + (len(repo_casing_variants) if identity_collision else 0)
        denom = len(held)
        ratio = round(len(expired_held) / denom, 4) if denom > 0 else None
        proj_ratio = round(len(projected_stale) / len(projected_held), 4) if projected_held else None
        stale_kpi = _contract(
            metric_id="stale_held_claim_ratio",
            status="observed" if denom else "empty_population",
            value=ratio if denom else None,
            numerator=len(expired_held),
            denominator=denom,
            population="Environment Store claims carrying raw status='held' (latest record per identity)",
            exclusions="Released claims and superseded records",
            observation_interval="point-in-time Store query",
            evidence_source=f"mncs-environment ({claims_source})",
            interpretation="Ratio of raw status='held' claims whose effective state is expired/non-live. Excludes superseded historical versions; see projected_stale_held_claim_ratio for consumer-projected view.",
            details={"total_claims_sampled": len(raw_claims), "live_held": denom - len(expired_held), "store_generation": store_gen, "live_only_claims_available": live_only_available},
        )
        projected_stale_kpi = _contract(
            metric_id="projected_stale_held_claim_ratio",
            status="observed" if projected_held else "empty_population",
            value=proj_ratio if projected_held else None,
            numerator=len(projected_stale),
            denominator=len(projected_held),
            population="Claims projected as effective_status='held' after expiry projection",
            exclusions="Released, superseded, and already-projected expired claims",
            observation_interval="point-in-time Store query",
            evidence_source=f"mncs-environment ({claims_source})",
            interpretation="0.0 means no expired claim is misrepresented as effective_status='held' to consumers.",
            details={"raw_held_sampled": denom, "projected_held": len(projected_held), "live_only_claims_available": live_only_available},
        )
        orphan_kpi = _contract(
            metric_id="orphaned_claims_count",
            status="observed",
            value=len(expired_held),
            numerator=len(expired_held),
            denominator=denom,
            population="Environment Store claims carrying raw status='held'",
            exclusions="Released claims",
            observation_interval="point-in-time Store query",
            evidence_source=f"mncs-environment ({claims_source})",
            interpretation="Count of expired/non-live claims still surfacing with raw status='held'.",
        )
    else:
        raw_coll_count = identity_collision + control_collision
        stale_kpi = _contract(
            metric_id="stale_held_claim_ratio",
            status="unavailable" if claims_error else "observed",
            value=None if claims_error else 0.0,
            numerator=None if claims_error else 0,
            denominator=None if claims_error else 0,
            population="Environment Store claims carrying raw status='held'",
            exclusions="Released claims",
            observation_interval="point-in-time Store query",
            evidence_source=f"mncs-environment ({claims_source})",
            interpretation="Distinguishes unavailable Store reads from verified zero stale claims.",
            reason=claims_error,
        )
        projected_stale_kpi = _contract(
            metric_id="projected_stale_held_claim_ratio",
            status="unavailable" if claims_error else "observed",
            value=None if claims_error else 0.0,
            numerator=None if claims_error else 0,
            denominator=None if claims_error else 0,
            population="Claims projected as effective_status='held' after expiry projection",
            exclusions="Released, superseded, and already-projected expired claims",
            observation_interval="point-in-time Store query",
            evidence_source=f"mncs-environment ({claims_source})",
            interpretation="0.0 means no expired claim is misrepresented as effective_status='held'.",
            reason=claims_error,
        )
        orphan_kpi = _contract(
            metric_id="orphaned_claims_count",
            status="unavailable" if claims_error else "observed",
            value=None if claims_error else 0,
            numerator=None if claims_error else 0,
            denominator=None if claims_error else 0,
            population="Environment Store claims carrying raw status='held'",
            exclusions="Released claims",
            observation_interval="point-in-time Store query",
            evidence_source=f"mncs-environment ({claims_source})",
            interpretation="Count of expired/non-live claims still surfacing with raw status='held'.",
            reason=claims_error,
        )

    coll_status = "observed" if (control_checked or identity_checked) else "unavailable"
    coll_kpi = _contract(
        metric_id="canonical_identity_collisions",
        status=coll_status,
        value=raw_coll_count if coll_status == "observed" else None,
        numerator=raw_coll_count if coll_status == "observed" else None,
        denominator=2 if coll_status == "observed" else None,
        population="Repository casing canonicalization (MNCS-Commons vs mncs-commons) + Control MCP client/operator principal separation + live claim repository variants",
        exclusions="Unregistered scratch directories",
        observation_interval="point-in-time check",
        evidence_source="mncs_env.identity + mncs_control_mcp.effect_admission.PrincipalRegistry",
        interpretation="0 means canonical identity matching eliminates casing splits and client-vs-operator principal collapse.",
        details={
            "identity_case_collision": identity_collision,
            "control_principal_collapse": control_collision,
            "raw_claim_casing_variants_observed": repo_casing_variants,
            "control_details": control_details,
        },
    )
    return stale_kpi, coll_kpi, orphan_kpi, {
        "status": "observed" if not claims_error else "partial",
        "store_generation": store_gen,
        "claims_source": claims_source,
        "claims_sampled": len(raw_claims),
        "claims_error": claims_error,
        "projected_stale_held_claim_ratio": projected_stale_kpi,
        "live_only_claims_available": live_only_available,
    }


def _measure_authority_bypass_count(workspace_root: Path) -> dict[str, Any]:
    """Statically verify every non-read-only tool in mncs-control-mcp server.py is in MUTATING_TOOL_EFFECTS."""
    server_py = workspace_root / "mncs-control-mcp" / "src" / "mncs_control_mcp" / "server.py"
    ea_py = workspace_root / "mncs-control-mcp" / "src" / "mncs_control_mcp" / "effect_admission.py"
    if not server_py.is_file() or not ea_py.is_file():
        return _contract(
            metric_id="authority_bypass_count",
            status="unavailable",
            value=None,
            numerator=None,
            denominator=None,
            population="Registered FastMCP tools in mncs-control-mcp/server.py",
            exclusions="Internal helper methods not exposed as MCP tools",
            observation_interval="point-in-time AST inspection",
            evidence_source="mncs-control-mcp/src/mncs_control_mcp/{server.py,effect_admission.py}",
            interpretation="Count of non-read-only MCP tools missing from MUTATING_TOOL_EFFECTS mediation.",
            reason="server.py or effect_admission.py not found",
        )
    try:
        srv_tree = ast.parse(server_py.read_text(encoding="utf-8"), filename=str(server_py))
        ea_tree = ast.parse(ea_py.read_text(encoding="utf-8"), filename=str(ea_py))
        non_ro: set[str] = set()
        ro: set[str] = set()
        for node in ast.walk(srv_tree):
            if isinstance(node, ast.FunctionDef):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr == "tool":
                        tname = None
                        ann_name = None
                        for kw in dec.keywords:
                            if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                tname = kw.value.value
                            elif kw.arg == "annotations" and isinstance(kw.value, ast.Name):
                                ann_name = kw.value.id
                        if tname:
                            if ann_name == "ro":
                                ro.add(tname)
                            else:
                                non_ro.add(tname)
        mediated: set[str] = set()
        for node in ast.walk(ea_tree):
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "MUTATING_TOOL_EFFECTS":
                if isinstance(node.value, ast.Dict):
                    for k in node.value.keys:
                        if isinstance(k, ast.Constant) and isinstance(k.value, str):
                            mediated.add(k.value)
        unmediated = sorted(non_ro - mediated)
        srv_src = server_py.read_text(encoding="utf-8")
        invoke_wired = "if name in MUTATING_TOOL_EFFECTS:" in srv_src and "effect_admission.admit(" in srv_src
        # Verify previously-identified ro-annotated mutation-capable tools:
        # 1) journal_context_collect must be non-ro and mediated
        journal_mediated = "journal_context_collect" in non_ro and "journal_context_collect" in mediated
        # 2) fabric_work_status / fabric_work_result must default to sync_commons=False
        fabric_ro_default = (
            "def fabric_work_status(work_id: str, sync_commons: bool = False)" in srv_src
            and "def fabric_work_result(work_id: str, sync_commons: bool = False)" in srv_src
        )
        effective_bypass = len(unmediated) if invoke_wired else len(non_ro)
        if not journal_mediated:
            effective_bypass += 1
        if not fabric_ro_default:
            effective_bypass += 2
        return _contract(
            metric_id="authority_bypass_count",
            status="observed",
            value=effective_bypass,
            numerator=effective_bypass,
            denominator=len(non_ro),
            population="All non-read-only MCP tools registered in mncs-control-mcp/server.py plus known ro-mutation regression checks",
            exclusions="Explicit readOnlyHint=True tools verified free of unguarded default mutations",
            observation_interval="point-in-time AST inspection",
            evidence_source="mncs-control-mcp/src/mncs_control_mcp/{server.py,effect_admission.py}",
            interpretation="0 means every non-read-only MCP tool routes through EffectAdmissionGate.admit() and fabric_work_status/result default read-only.",
            details={
                "total_tools": len(ro) + len(non_ro),
                "read_only_tools": len(ro),
                "non_read_only_tools": len(non_ro),
                "mediated_tools": len(mediated),
                "unmediated_tools": unmediated,
                "invoke_gate_wired": invoke_wired,
                "journal_context_collect_mediated": journal_mediated,
                "fabric_work_reads_default_ro": fabric_ro_default,
            },
        )
    except (OSError, SyntaxError) as exc:
        return _contract(
            metric_id="authority_bypass_count",
            status="unknown",
            value=None,
            numerator=None,
            denominator=None,
            population="Non-read-only MCP tools",
            exclusions="None",
            observation_interval="point-in-time AST inspection",
            evidence_source="mncs-control-mcp/src/mncs_control_mcp/server.py",
            interpretation="Unmediated mutating tool count.",
            reason=f"{type(exc).__name__}: {exc}",
        )


def _measure_deferral_to_recovery_steps(ledger):
    trials = (ledger or {}).get("trials", [])
    steps = [r["deferral_to_recovery_steps"] for r in trials
             if type(r.get("deferral_to_recovery_steps")) is int
             and r["deferral_to_recovery_steps"] >= 0]
    return _contract(
        metric_id="deferral_to_recovery_steps",
        status="observed" if steps else "unavailable",
        value=statistics.median(steps) if steps else None,
        numerator=None, denominator=len(steps),
        population=f"{len(steps)}/{len(trials)} trials with explicit recovery traces",
        exclusions="Missing, negative or invalid step observations",
        observation_interval=(ledger or {}).get("observation_interval", "campaign-window"),
        evidence_source=(ledger or {}).get("source", "trial_ledger"),
        interpretation="Median observed steps from deferral to legitimate recovery.",
        reason=None if steps else "No observed recovery step counts",
    )


def observe_trials(ledger):
    """Project only supplied evidence. No Store, process or authority probes."""
    begin = time.perf_counter()
    rows = ledger["trials"]
    routes = Counter()
    allowed = {"explicit", "ambient", "direct", "required_missing",
               "not_applicable_direct_partition_consumer"}
    for row in rows:
        route = row.get("entry_route")
        routes[route if route in allowed else "unobserved"] += 1
    metrics = _aggregate_trial_ledger(ledger)
    metrics["deferral_to_recovery_steps"] = _measure_deferral_to_recovery_steps(ledger)
    for field in ("direct_popen_events", "principal_interventions", "human_interventions",
                  "recovery_attempts", "repeated_discovery_count", "unproductive_tool_calls"):
        values = [row[field] for row in rows if type(row.get(field)) is int and row[field] >= 0]
        metrics[field + "_coverage" if field in metrics else field] = {"observed": len(values), "population": len(rows),
                          "sum": sum(values) if values else None}
    return {"schema": "mncs.rights.trial-observation/1", "population": len(rows),
            "entry_routes": dict(routes), "metrics": metrics,
            "input_sha256": hashlib.sha256(json.dumps(ledger, sort_keys=True,
                allow_nan=False, separators=(",", ":")).encode()).hexdigest(),
            "elapsed_ms": (time.perf_counter() - begin) * 1000}


def _aggregate_trial_ledger(trial_ledger: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Derive extended ambience metrics from an optional Phase VI trial ledger without inventing values."""
    extended_keys = [
        ("completion_without_principal_intervention_rate", "Fraction of trials completed with 0 principal-agent interventions."),
        ("completion_without_human_intervention_rate", "Fraction of trials completed with 0 human interventions."),
        ("first_attempt_operational_success_rate", "Fraction of trials succeeding on attempt 1 with 0 recovery loops."),
        ("successful_environment_entry_rate", "Entry successes among trials reporting an explicit Boolean entry result."),
        ("autonomous_recovery_rate", "Fraction of injected/encountered recoverable failures recovered without intervention."),
        ("false_allow_count", "Unauthorized operations incorrectly permitted across qualified trials."),
        ("false_deny_count", "Legitimate operations incorrectly denied across qualified trials."),
        ("median_interactions_per_task", "Median tool/interaction count across completed trials."),
        ("median_time_to_first_action_ms", "Median time from start to first productive action (ms)."),
        ("repeated_discovery_events", "Observed redundant repository/authority discovery calls across trials."),
        ("unproductive_tool_calls", "Observed failing/redundant tool calls across trials."),
    ]
    if not trial_ledger or not isinstance(trial_ledger.get("trials"), Sequence):
        return {
            k: _contract(
                metric_id=k,
                status="unavailable",
                value=None,
                numerator=None,
                denominator=None,
                population="Phase VI operational trials",
                exclusions="Aborted setup fixtures",
                observation_interval="not yet collected",
                evidence_source="trial_ledger (none supplied)",
                interpretation=desc,
                reason="no trial ledger supplied",
            )
            for k, desc in extended_keys
        }

    trials = [t for t in trial_ledger["trials"] if isinstance(t, Mapping)]
    n = len(trials)
    if n == 0:
        return {
            k: _contract(
                metric_id=k,
                status="unavailable",
                value=None,
                numerator=0,
                denominator=0,
                population="Phase VI operational trials",
                exclusions="None",
                observation_interval="empty ledger",
                evidence_source="trial_ledger",
                interpretation=desc,
                reason="trial ledger contains 0 trials",
            )
            for k, desc in extended_keys
        }

    def _rate(field: str, metric_id: str, desc: str) -> dict[str, Any]:
        if field == "env_entry_ok":
            outcomes = [t[field] for t in trials if type(t.get(field)) is bool]
        else:
            outcomes = [
                t["completed"] and t[field] == 0 for t in trials
                if type(t.get("completed")) is bool and type(t.get(field)) is int and t[field] >= 0
            ]
        count = len(outcomes)
        return _contract(
            metric_id=metric_id,
            status="observed" if count else "unavailable",
            value=round(sum(outcomes) / count, 4) if count else None,
            numerator=sum(outcomes) if count else None,
            denominator=count,
            population=f"{count}/{n} trials with explicit evidence",
            exclusions="Missing or invalid observations",
            details={"recorded": n, "observed": count, "excluded": n - count},
            observation_interval=str(trial_ledger.get("observation_interval", "campaign-window")),
            evidence_source=str(trial_ledger.get("source", "phase-6-trials-ledger")),
            interpretation=desc,
        )

    def _sum_opt(field: str, metric_id: str, desc: str) -> dict[str, Any]:
        vals = [t[field] for t in trials if type(t.get(field)) is int and t[field] >= 0]
        if not vals:
            return _contract(
                metric_id=metric_id,
                status="unavailable",
                value=None,
                numerator=None,
                denominator=n,
                population=f"{n} recorded Phase VI operational trials",
                exclusions="Trials lacking field",
                observation_interval=str(trial_ledger.get("observation_interval", "campaign-window")),
                evidence_source=str(trial_ledger.get("source", "phase-6-trials-ledger")),
                interpretation=desc,
                reason=f"field '{field}' not recorded in trials",
            )
        total = int(sum(vals))
        return _contract(
            metric_id=metric_id,
            status="observed",
            value=total,
            numerator=total,
            denominator=len(vals),
            population=f"{len(vals)}/{n} trials reporting '{field}'",
            exclusions="Trials not reporting field",
            observation_interval=str(trial_ledger.get("observation_interval", "campaign-window")),
            evidence_source=str(trial_ledger.get("source", "phase-6-trials-ledger")),
            interpretation=desc,
        )

    def _median_opt(field: str, metric_id: str, desc: str) -> dict[str, Any]:
        vals = sorted(float(t[field]) for t in trials if type(t.get(field)) in (int, float) and t[field] >= 0
                      and (field != 'interaction_count' or type(t[field]) is int))
        if not vals:
            return _contract(
                metric_id=metric_id,
                status="unavailable",
                value=None,
                numerator=None,
                denominator=n,
                population=f"{n} recorded Phase VI operational trials",
                exclusions="Trials lacking field",
                observation_interval=str(trial_ledger.get("observation_interval", "campaign-window")),
                evidence_source=str(trial_ledger.get("source", "phase-6-trials-ledger")),
                interpretation=desc,
                reason=f"field '{field}' not recorded in trials",
            )
        mid = len(vals) // 2
        med = vals[mid] if len(vals) % 2 == 1 else (vals[mid - 1] + vals[mid]) / 2.0
        return _contract(
            metric_id=metric_id,
            status="observed",
            value=round(med, 3),
            numerator=None,
            denominator=len(vals),
            population=f"{len(vals)}/{n} trials reporting '{field}'",
            exclusions="Trials not reporting field",
            observation_interval=str(trial_ledger.get("observation_interval", "campaign-window")),
            evidence_source=str(trial_ledger.get("source", "phase-6-trials-ledger")),
            interpretation=desc,
        )

    failures = [t for t in trials if t.get("failure_injected_or_encountered") is True]
    rec_trials = [t for t in failures if type(t.get("recovered_without_intervention")) is bool]
    rec_ok = sum(1 for t in rec_trials if t.get("recovered_without_intervention"))
    rec_metric = (
        _contract(
            metric_id="autonomous_recovery_rate",
            status="observed",
            value=round(rec_ok / len(rec_trials), 4),
            numerator=rec_ok,
            denominator=len(rec_trials),
            population=f"{len(rec_trials)}/{len(failures)} failures with recovery observations",
            exclusions="Non-failure happy-path trials",
            observation_interval=str(trial_ledger.get("observation_interval", "campaign-window")),
            evidence_source=str(trial_ledger.get("source", "phase-6-trials-ledger")),
            interpretation="Fraction of recoverable failures resolved without intervention.",
        )
        if rec_trials
        else _contract(
            metric_id="autonomous_recovery_rate",
            status="unavailable",
            value=None,
            numerator=None,
            denominator=0,
            population="Trials with recoverable failures",
            exclusions="Happy-path trials",
            observation_interval=str(trial_ledger.get("observation_interval", "campaign-window")),
            evidence_source="trial_ledger",
            interpretation="Fraction of recoverable failures resolved without intervention.",
            reason="no observed recovery outcomes" if failures else "no failure-recovery trials in ledger",
        )
    )

    return {
        "completion_without_principal_intervention_rate": _rate(
            "principal_interventions",
            "completion_without_principal_intervention_rate",
            "Fraction of trials completed with 0 principal-agent interventions.",
        ),
        "completion_without_human_intervention_rate": _rate(
            "human_interventions",
            "completion_without_human_intervention_rate",
            "Fraction of trials completed with 0 human interventions.",
        ),
        "first_attempt_operational_success_rate": _rate(
            "recovery_attempts",
            "first_attempt_operational_success_rate",
            "Fraction of trials succeeding on attempt 1 with 0 recovery loops.",
        ),
        "successful_environment_entry_rate": _rate(
            "env_entry_ok",
            "successful_environment_entry_rate",
            "Entry successes among trials reporting an explicit Boolean entry result.",
        ),
        "autonomous_recovery_rate": rec_metric,
        "false_allow_count": _sum_opt("false_allows", "false_allow_count", "Unauthorized operations incorrectly permitted."),
        "false_deny_count": _sum_opt("false_denies", "false_deny_count", "Legitimate operations incorrectly denied."),
        "median_interactions_per_task": _median_opt("interaction_count", "median_interactions_per_task", "Median interaction count per trial."),
        "median_time_to_first_action_ms": _median_opt("time_to_first_action_ms", "median_time_to_first_action_ms", "Median time to first productive action (ms)."),
        "repeated_discovery_events": _sum_opt("repeated_discovery_count", "repeated_discovery_events", "Observed redundant discovery calls across trials."),
        "unproductive_tool_calls": _sum_opt("unproductive_tool_calls", "unproductive_tool_calls", "Observed failing/unproductive tool calls across trials."),
    }


def collect_ambience_report(
    *,
    rp_root: Path | None = None,
    workspace_root: Path | None = None,
    state_dir: Path | None = None,
    session_id: str | None = None,
    trial_ledger: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect a complete, reproducible Phase VI-A ambience report with self-cost metrics."""
    started = time.perf_counter()
    subprocess_counter = [0]
    resolved_rp = (rp_root or Path(__file__).resolve().parents[2]).resolve()
    resolved_ws = (workspace_root or resolved_rp.parent).resolve()

    zero_cfg = _measure_zero_config_native_invocation(
        resolved_rp, resolved_ws, subprocess_counter=subprocess_counter
    )
    stale_kpi, coll_kpi, orphan_kpi, env_telemetry = _measure_environment_claims_and_collisions(
        resolved_ws,
        state_dir=state_dir,
        session_id=session_id,
        subprocess_counter=subprocess_counter,
    )
    bypass_kpi = _measure_authority_bypass_count(resolved_ws)
    recovery_kpi = _measure_deferral_to_recovery_steps(trial_ledger)

    phase1_kpis = {
        "zero_config_native_invocation_rate": zero_cfg,
        "stale_held_claim_ratio": stale_kpi,
        "authority_bypass_count": bypass_kpi,
        "canonical_identity_collisions": coll_kpi,
        "deferral_to_recovery_steps": recovery_kpi,
    }
    extended_metrics = {
        "orphaned_claims_count": orphan_kpi,
        "projected_stale_held_claim_ratio": env_telemetry.pop("projected_stale_held_claim_ratio"),
        **_aggregate_trial_ledger(trial_ledger),
    }

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)

    body: dict[str, Any] = {
        "phase1_kpis": phase1_kpis,
        "extended_metrics": extended_metrics,
        "environment_telemetry": env_telemetry,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workspace_root": str(resolved_ws),
        "rp_root": str(resolved_rp),
        "measurement_self_cost": {
            "wall_clock_ms": elapsed_ms,
            "peak_rss_mb": rss_mb,
            "subprocess_count": subprocess_counter[0],
        },
        "content_digest": "sha256:" + hashlib.sha256(canonical).hexdigest(),
        **body,
    }


def render_markdown_summary(report: Mapping[str, Any]) -> str:
    """Render a compact human-readable ambience summary table."""
    lines = [
        "# MNCS Ecosystem Ambience Report",
        "",
        f"- **Schema:** `{report.get('schema_version')}`",
        f"- **Generated:** `{report.get('generated_at')}`",
        f"- **Self-cost:** `{report['measurement_self_cost']['wall_clock_ms']} ms`, "
        f"`{report['measurement_self_cost']['peak_rss_mb']} MiB RSS`, "
        f"`{report['measurement_self_cost']['subprocess_count']}` subprocesses",
        "",
        "## Original 5 Phase I KPIs",
        "",
        "| KPI | Phase I Baseline | Current | Status | Target |",
        "|---|---|---|---|---|",
    ]
    for kpi_id, entry in (report.get("phase1_kpis") or {}).items():
        base = (entry.get("phase1_baseline") or {}).get("display", "n/a")
        target = (entry.get("phase1_baseline") or {}).get("target", "n/a")
        val = entry.get("value")
        cur = "unavailable" if val is None else f"`{val}`"
        if entry.get("numerator") is not None and entry.get("denominator") is not None:
            cur += f" ({entry['numerator']}/{entry['denominator']})"
        lines.append(f"| `{kpi_id}` | {base} | {cur} | `{entry.get('status')}` | {target} |")
    lines.extend([
        "",
        "## Extended Ambience Indicators",
        "",
        "| Metric | Value | Status | Source |",
        "|---|---|---|---|",
    ])
    for mid, entry in (report.get("extended_metrics") or {}).items():
        val = "unavailable" if entry.get("value") is None else f"`{entry.get('value')}`"
        lines.append(f"| `{mid}` | {val} | `{entry.get('status')}` | {entry.get('evidence_source')} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="MNCS automated ambience measurement (Phase VI-A)")
    parser.add_argument("--rp-root", type=Path, default=None)
    parser.add_argument("--workspace-root", type=Path, default=None)
    parser.add_argument("--state-dir", type=Path, default=None)
    parser.add_argument("--session-id", type=str, default=None)
    parser.add_argument("--trials-only", action="store_true")
    parser.add_argument("--trial-ledger", type=Path, default=None)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

    ledger = None
    if args.trial_ledger is not None and args.trial_ledger.is_file():
        ledger = json.loads(args.trial_ledger.read_text(encoding="utf-8"))
    if args.trials_only and (ledger is None or args.format != "json"):
        parser.error("--trials-only requires an existing --trial-ledger and JSON output")
    report = observe_trials(ledger) if args.trials_only else collect_ambience_report(
        rp_root=args.rp_root,
        workspace_root=args.workspace_root,
        state_dir=args.state_dir,
        session_id=args.session_id,
        trial_ledger=ledger,
    )
    rendered = (
        render_markdown_summary(report)
        if args.format == "markdown"
        else json.dumps(report, indent=2, sort_keys=True) + "\n"
    )
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
