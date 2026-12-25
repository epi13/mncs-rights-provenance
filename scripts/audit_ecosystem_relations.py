#!/usr/bin/env python3
"""Reproducible, read-only Phase I ecosystem relational responsibility audit tool.

Surveys the MNCS ecosystem (or repository-local state under --self-only) to
produce deterministic, machine-readable observational evidence covering:
- Ecosystem repository inventory (manifests, native .mncs vs host .py/.rs, RP refs)
- mncs-rights-provenance native core vs Python host-mirror / host-only inventory
- Verified cross-repository drift & ambience probes (read-only)
- Optional live Environment telemetry (claims, Store generation)

This tool is strictly read-only against inspected repositories and never
fabricates missing facts: unavailable probes are recorded as "unknown" or
"unavailable" with explicit measurement limits.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "mncs.rights-provenance.phase1-relational-audit/1"

# Classification of src/mncs_rights_provenance/*.py modules
RP_PYTHON_CATEGORIES: dict[str, tuple[str, str]] = {
    "gates.py": ("host-mirror", "language/rights_policy.mncs"),
    "policy.py": ("host-mirror", "language/rights_policy.mncs"),
    "policy_input.py": ("host-mirror+host-only-semantic", "language/source_license_status.mncs"),
    "promotion.py": ("host-mirror", "language/pressure_provenance.mncs"),
    "authority.py": ("host-mirror+glue", "language/pressure_provenance.mncs"),
    "lineage.py": ("host-mirror+host-only-semantic", "language/pressure_provenance.mncs"),
    "claims.py": ("host-mirror+host-only-semantic", "language/rights_claims.mncs"),
    "governance.py": ("host-mirror+host-only-semantic", "language/rights_governance.mncs"),
    "native_index.py": ("host-glue", "language/rights_index.mncs"),
    "_gen8_index.py": ("generated-projection", "language/rights_index.mncs"),
    "hierarchy.py": ("host-mirror+host-only-semantic", "language/rights_hierarchy.mncs"),
    "_gen8_hierarchy.py": ("generated-projection", "language/rights_hierarchy.mncs"),
    "relations.py": ("host-mirror+host-only-semantic", "language/rights_relations.mncs"),
    "implementation_lineage.py": ("host-mirror+host-only-semantic", "language/implementation_lineage.mncs"),
    "manifest_reference_consistency.py": ("host-mirror", "language/manifest_reference_consistency.mncs"),
    "check_projection.py": ("host-mirror+projection-glue", "language/check_projection.mncs"),
    "agent_context.py": ("host-mirror+projection-glue", "language/rights_agent_governance.mncs"),
    "validation.py": ("host-only-semantic", ""),
    "spdx.py": ("host-only-semantic", ""),
    "license_resolution.py": ("host-only-semantic", "language/rights_license_actions.mncs"),
    "canonical.py": ("host-only-semantic", ""),
    "continuity.py": ("host-mirror+host-only-semantic", "language/rights_freshness.mncs"),
    "boot_clock.py": ("host-glue", ""),
    "_gen8_freshness.py": ("generated-projection", "language/rights_freshness.mncs"),
    "graph.py": ("host-only-semantic", ""),
    "artifact_binding.py": ("host-only-semantic", "language/manifest_reference_consistency.mncs"),
    "host_gate.py": ("host-only-semantic", ""),
    "policy_diagnostics.py": ("host-only-semantic", ""),
    "evidence.py": ("host-only-semantic", ""),
    "manifest.py": ("io-crypto-transport-adapter", ""),
    "attenuation.py": ("host-mirror+glue", "language/rights_attenuation.mncs"),
    "_gen8_attenuation.py": ("generated-projection", "language/rights_attenuation.mncs"),
    "provider.py": ("io-crypto-transport-adapter", ""),
    "license_action_runtime.py": ("io-crypto-transport-adapter", "language/rights_license_actions.mncs"),
    "compiler_adapter.py": ("io-crypto-transport-adapter", ""),
    "forge_adapter.py": ("io-crypto-transport-adapter", ""),
    "cli.py": ("cli-model-projection-glue", ""),
    "manifest_action_guidance.py": ("cli-model-projection-glue", ""),
    "model.py": ("cli-model-projection-glue", ""),
    "participant.py": ("cli-model-projection-glue", ""),
    "context_identity.py": ("cli-model-projection-glue", ""),
    "__init__.py": ("cli-model-projection-glue", ""),
}

SKIP_DIR_NAMES = {
    ".git",
    ".worktrees",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    ".mncs-cache",
}


def _line_count(path: Path) -> int:
    try:
        with path.open("rb") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def _iter_source_files(root: Path, suffixes: tuple[str, ...]) -> list[Path]:
    out: list[Path] = []
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            entries = list(cur.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                continue
            name = entry.name
            if entry.is_dir():
                if name in SKIP_DIR_NAMES or name.startswith(".mncs-"):
                    continue
                stack.append(entry)
            elif entry.is_file() and name.endswith(suffixes):
                out.append(entry)
    return out


def _repo_mentions_rp(repo_dir: Path) -> bool:
    """Fast bounded check for explicit mncs-rights-provenance references."""
    pattern = re.compile(r"mncs[-_]rights[-_]provenance|RIGHTS\.json|mncs-rp\b")
    for path in _iter_source_files(repo_dir, (".py", ".rs", ".mncs", ".json", ".md", ".yml", ".yaml", ".toml")):
        try:
            if path.stat().st_size > 512_000:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if pattern.search(text):
            return True
    return False


def audit_rp_self(rp_root: Path) -> dict[str, Any]:
    """Inventory native .mncs cores vs Python modules in mncs-rights-provenance."""
    mncs_modules: list[dict[str, Any]] = []
    lang_dir = rp_root / "language"
    if lang_dir.is_dir():
        for path in sorted(lang_dir.glob("*.mncs")):
            text = path.read_text(encoding="utf-8", errors="replace")
            profile_m = re.search(r"^\s*mncs\s+([0-9.]+)\s*;", text, re.MULTILINE)
            module_m = re.search(r"^\s*module\s+([A-Za-z0-9_.]+)\s*;", text, re.MULTILINE)
            executed_at_runtime = path.name in {
                "rights_license_actions.mncs",
                "rights_partition.mncs",
                "rights_index.mncs",
                "rights_hierarchy.mncs",
                "rights_freshness.mncs",
                "rights_attenuation.mncs",
            }
            mncs_modules.append(
                {
                    "path": f"language/{path.name}",
                    "module": module_m.group(1) if module_m else "unknown",
                    "profile": profile_m.group(1) if profile_m else "unknown",
                    "lines": _line_count(path),
                    "executed_at_runtime": executed_at_runtime,
                }
            )

    py_modules: list[dict[str, Any]] = []
    src_dir = rp_root / "src" / "mncs_rights_provenance"
    category_lines: Counter[str] = Counter()
    category_counts: Counter[str] = Counter()
    if src_dir.is_dir():
        for path in sorted(src_dir.glob("*.py")):
            lines = _line_count(path)
            cat, core = RP_PYTHON_CATEGORIES.get(path.name, ("unclassified", ""))
            category_lines[cat] += lines
            category_counts[cat] += 1
            py_modules.append(
                {
                    "path": f"src/mncs_rights_provenance/{path.name}",
                    "lines": lines,
                    "category": cat,
                    "related_mncs_core": core or None,
                }
            )

    return {
        "mncs_module_count": len(mncs_modules),
        "mncs_total_lines": sum(m["lines"] for m in mncs_modules),
        "mncs_runtime_executed_count": sum(1 for m in mncs_modules if m["executed_at_runtime"]),
        "mncs_modules": mncs_modules,
        "python_module_count": len(py_modules),
        "python_total_lines": sum(m["lines"] for m in py_modules),
        "python_category_counts": dict(sorted(category_counts.items())),
        "python_category_lines": dict(sorted(category_lines.items())),
        "python_modules": py_modules,
    }


def audit_workspace_repos(workspace_root: Path) -> list[dict[str, Any]]:
    """Survey all MNCS-family directories under workspace_root."""
    repos: list[dict[str, Any]] = []
    for entry in sorted(workspace_root.iterdir()):
        if not entry.is_dir() or entry.is_symlink() or entry.name.startswith("."):
            continue
        name = entry.name
        if not (
            name.startswith("mncs-")
            or name.startswith("MNCS-")
            or name.startswith("machine-native-")
            or name == "RAVEL"
        ):
            continue
        src_files = _iter_source_files(entry, (".mncs", ".py", ".rs"))
        mncs_cnt = sum(1 for f in src_files if f.suffix == ".mncs")
        py_cnt = sum(1 for f in src_files if f.suffix == ".py")
        rs_cnt = sum(1 for f in src_files if f.suffix == ".rs")
        repos.append(
            {
                "name": name,
                "is_git": (entry / ".git").exists(),
                "has_project_manifest": (entry / ".mncs" / "project.json").is_file(),
                "has_environment_def": (entry / ".mncs" / "environment.json").is_file()
                or (entry / ".mncs" / "project-environment.json").is_file(),
                "has_projections": (entry / ".mncs" / "projections.json").is_file(),
                "has_boundary_json": (entry / "mncs-boundary.json").is_file(),
                "has_rights_manifest": (entry / "RIGHTS.json").is_file(),
                "mncs_file_count": mncs_cnt,
                "python_file_count": py_cnt,
                "rust_file_count": rs_cnt,
                "references_rights_provenance": _repo_mentions_rp(entry),
            }
        )
    return repos


def probe_drift_invariants(workspace_root: Path) -> dict[str, Any]:
    """Run read-only probes for verified cross-repository drift & ambience issues."""
    probes: dict[str, Any] = {}

    # 1. PATH mncs binary collision probe
    mncs_on_path = shutil.which("mncs")
    if mncs_on_path:
        try:
            proc = subprocess.run(
                [mncs_on_path, "--help"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            help_text = (proc.stdout + proc.stderr)[:2000]
            has_experiment = "experiment" in help_text
            has_validate_bundle = "validate-bundle" in help_text
            probes["path_mncs_binary_collision"] = {
                "status": "observed",
                "resolved_path": mncs_on_path,
                "supports_language_experiment_cmd": has_experiment,
                "is_standard_validator_cli": has_validate_bundle and not has_experiment,
                "collision_detected": has_validate_bundle and not has_experiment,
            }
        except (OSError, subprocess.SubprocessError) as exc:
            probes["path_mncs_binary_collision"] = {"status": "unknown", "reason": str(exc)}
    else:
        probes["path_mncs_binary_collision"] = {"status": "unavailable", "resolved_path": None}

    # 2. Forge license_evidence 0.3.0 vs MNCS-Commons rights adapter 0.2.0 probe
    forge_le = workspace_root / "mncs-forge" / "src" / "mncs_forge" / "application" / "license_evidence.py"
    commons_rp = workspace_root / "MNCS-Commons" / "src" / "mncs_commons" / "adapters" / "rights.py"
    if forge_le.is_file() and commons_rp.is_file():
        forge_txt = forge_le.read_text(encoding="utf-8", errors="replace")
        commons_txt = commons_rp.read_text(encoding="utf-8", errors="replace")
        forge_ver = re.search(r'EVIDENCE_SCHEMA_VERSION\s*=\s*"([^"]+)"', forge_txt)
        commons_vers = re.search(r"RIGHTS_EVIDENCE_SCHEMA_VERSIONS\s*=\s*frozenset\(\{([^}]+)\}\)", commons_txt)
        f_v = forge_ver.group(1) if forge_ver else "unknown"
        c_v = [s.strip().strip('"\'') for s in commons_vers.group(1).split(",")] if commons_vers else []
        probes["evidence_schema_version_alignment"] = {
            "status": "observed",
            "forge_license_evidence_version": f_v,
            "commons_accepted_versions": c_v,
            "mismatch_detected": (f_v != "unknown" and bool(c_v) and f_v not in c_v),
        }
    else:
        probes["evidence_schema_version_alignment"] = {"status": "unavailable"}

    # 3. Structural signatures only. Index tests exercise native Store bytes.
    store_rel = workspace_root / "mncs-store" / "src" / "store" / "relationship.mncs"
    index_feed = workspace_root / "mncs-index" / "runner" / "mncs_index" / "store_feed.py"
    if store_rel.is_file() and index_feed.is_file():
        s_txt = store_rel.read_text(encoding="utf-8", errors="replace")
        i_txt = index_feed.read_text(encoding="utf-8", errors="replace")
        store_v2 = "fn validate_exact(view: [byte; 172])" in s_txt and "view[2] != 2" in s_txt
        pj = store_rel.with_name("projection.mncs")
        pj_text = pj.read_text(encoding="utf-8", errors="replace") if pj.is_file() else None
        try:
            tree = ast.parse(i_txt)
        except SyntaxError:
            tree = None
        sizes = {node.targets[0].id: node.value.value for node in (tree.body if tree else [])
                 if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                 and isinstance(node.value, ast.Constant)}
        headers = {node.value for node in (ast.walk(tree) if tree else [])
                   if isinstance(node, ast.Constant) and isinstance(node.value, bytes)}
        v1 = b"MR\x01\x00" in headers and 80 in (sizes.get("LEGACY_RELATION_SIZE"), sizes.get("RELATION_SIZE"))
        v2 = b"MR\x02\x00" in headers and sizes.get("RELATION_SIZE") == 172
        probes["store_index_relationship_wire_format"] = {
            "status": "observed",
            "store_relationship_source": "mncs-store/src/store/relationship.mncs",
            "index_store_feed_source": "mncs-index/runner/mncs_index/store_feed.py",
            "store_uses_v2_172b": store_v2,
            "measurement": "source signatures only",
            "index_decodes_v1_80b": v1,
            "index_decodes_v2_172b": v2,
            "index_v1_only": v1 and not v2,
            "store_uses_projection_v1_132b": None if pj_text is None else (
                "fn validate_exact(view: [byte; 132])" in pj_text and "view[2] != 1" in pj_text),
            "index_decodes_projection_v1_132b": (
                b"PJ\x01\x00" in headers and sizes.get("PROJECTION_SIZE") == 132),
        } if tree else {"status": "unavailable"}
    else:
        probes["store_index_relationship_wire_format"] = {"status": "unavailable"}

    # 4. Unretired worktrees in mncs-rights-provenance
    rp_wt = workspace_root / "mncs-rights-provenance" / ".worktrees"
    if rp_wt.is_dir():
        wt_dirs = sorted(p.name for p in rp_wt.iterdir() if p.is_dir())
        probes["rp_unretired_worktrees"] = {
            "status": "observed",
            "count": len(wt_dirs),
            "sample": wt_dirs[:5],
        }
    else:
        probes["rp_unretired_worktrees"] = {"status": "unavailable"}

    return probes


def probe_environment_telemetry(workspace_root: Path, session_id: str | None) -> dict[str, Any]:
    """Optional read-only probe of live Environment claims and Store generation."""
    mncs_env = workspace_root / "mncs-environment" / "scripts" / "mncs-env"
    state_dir = Path.home() / ".local" / "share" / "mncs-environment"
    if not mncs_env.is_file() or not state_dir.is_dir():
        return {"status": "unavailable", "reason": "mncs-env or canonical state_dir not present"}

    result: dict[str, Any] = {"status": "observed"}
    try:
        gen_proc = subprocess.run(
            [sys.executable, str(mncs_env), "--state-dir", str(state_dir), "--persistence", "store", "store", "--generation"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if gen_proc.returncode == 0:
            result["store_generation"] = json.loads(gen_proc.stdout).get("generation")
        else:
            result["store_generation"] = "unknown"
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        result["store_generation"] = "unknown"

    if session_id:
        try:
            clm_proc = subprocess.run(
                [
                    sys.executable,
                    str(mncs_env),
                    "--state-dir",
                    str(state_dir),
                    "--persistence",
                    "store",
                    "claims",
                    session_id,
                    "--offset",
                    "0",
                    "--limit",
                    "128",
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if clm_proc.returncode == 0:
                d = json.loads(clm_proc.stdout)
                claims = d.get("claims", [])
                repos = Counter(c.get("repository") for c in claims)
                result["claims_summary"] = {
                    "total_claims": d.get("total"),
                    "live_count": d.get("live_count"),
                    "history_record_count": d.get("history_record_count"),
                    "page_returned_count": len(claims),
                    "response_budget_truncated": d.get("response_budget_truncated"),
                    "held_but_expired_in_page": sum(1 for c in claims if c.get("status") == "held" and not c.get("live")),
                    "generic_local_agent_count_in_page": sum(1 for c in claims if c.get("consumer_id") == "local-agent"),
                    "missing_checkout_identity_in_page": sum(1 for c in claims if "checkout_identity" not in c.get("scope", {})),
                    "repository_casing_variants_detected": sorted(
                        {r for r in repos if r and any(o != r and o.lower() == r.lower() for o in repos if o)}
                    ),
                }
            else:
                result["claims_summary"] = {"status": "unknown"}
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            result["claims_summary"] = {"status": "unknown"}
    else:
        result["claims_summary"] = {"status": "not-queried"}

    return result


def build_report(
    rp_root: Path,
    workspace_root: Path | None,
    *,
    self_only: bool = False,
    include_env_telemetry: bool = False,
    session_id: str | None = None,
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": "self-only" if self_only else "ecosystem",
        "measurement_limits": [
            "Read-only static inspection and optional read-only Environment CLI queries; does not modify any repository or acquire claims.",
            "Repository file counts exclude .git, .worktrees, target, .venv, and cache directories.",
            "Explicit reference scans bound individual file reads to 512 KiB; larger generated artifacts are skipped.",
            "Observed facts are separated from inferred deficiencies and proposed architectural improvements.",
        ],
        "observed": {
            "rights_provenance_inventory": audit_rp_self(rp_root),
        },
    }

    if not self_only and workspace_root is not None:
        repos = audit_workspace_repos(workspace_root)
        report["observed"]["ecosystem_summary"] = {
            "total_mncs_family_dirs": len(repos),
            "git_repositories": sum(1 for r in repos if r["is_git"]),
            "non_git_projects": [r["name"] for r in repos if not r["is_git"]],
            "with_project_manifest": sum(1 for r in repos if r["has_project_manifest"]),
            "with_boundary_json_only": [r["name"] for r in repos if r["has_boundary_json"] and not r["has_project_manifest"]],
            "with_rights_manifest": [r["name"] for r in repos if r["has_rights_manifest"]],
            "referencing_rights_provenance_count": sum(1 for r in repos if r["references_rights_provenance"]),
            "not_referencing_rights_provenance_count": sum(1 for r in repos if not r["references_rights_provenance"]),
            "with_native_mncs_files": sum(1 for r in repos if r["mncs_file_count"] > 0),
            "with_python_files": sum(1 for r in repos if r["python_file_count"] > 0),
            "with_rust_files": sum(1 for r in repos if r["rust_file_count"] > 0),
        }
        report["observed"]["repositories"] = repos
        report["observed"]["drift_probes"] = probe_drift_invariants(workspace_root)
        if include_env_telemetry:
            report["observed"]["environment_telemetry"] = probe_environment_telemetry(workspace_root, session_id)
        else:
            report["observed"]["environment_telemetry"] = {"status": "not-queried"}

    # Canonical digest over the observed payload (excluding generated_at for stability)
    stable_payload = json.dumps(report["observed"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    report["observed_content_digest"] = "sha256:" + hashlib.sha256(stable_payload).hexdigest()
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MNCS Phase I Ecosystem Relational Responsibility Audit Tool")
    parser.add_argument(
        "--rp-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Path to mncs-rights-provenance checkout",
    )
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=None,
        help="Path to sibling MNCS workspace root (defaults to parent of --rp-root)",
    )
    parser.add_argument(
        "--self-only",
        action="store_true",
        help="Inspect only mncs-rights-provenance without scanning sibling repositories",
    )
    parser.add_argument(
        "--include-env-telemetry",
        action="store_true",
        help="Include read-only live Environment claims and Store generation telemetry",
    )
    parser.add_argument(
        "--session-id",
        type=str,
        default=None,
        help="Optional Environment session ID for read-only claims telemetry",
    )
    parser.add_argument(
        "--ambience-report",
        action="store_true",
        help="Include Phase VI-A automated ambience KPI contracts and self-cost measurements",
    )
    parser.add_argument(
        "--trial-ledger",
        type=Path,
        default=None,
        help="Optional Phase VI-B/C JSON trial ledger for extended ambience aggregation",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write JSON report to path instead of stdout",
    )
    args = parser.parse_args(argv)

    rp_root = args.rp_root.resolve()
    ws_root = args.workspace_root.resolve() if args.workspace_root else rp_root.parent
    report = build_report(
        rp_root,
        ws_root,
        self_only=args.self_only,
        include_env_telemetry=args.include_env_telemetry,
        session_id=args.session_id,
    )
    if args.ambience_report:
        src_str = str(rp_root / "src")
        if src_str not in sys.path:
            sys.path.insert(0, src_str)
        from mncs_rights_provenance.ambience import collect_ambience_report

        ledger = None
        if args.trial_ledger is not None and args.trial_ledger.is_file():
            ledger = json.loads(args.trial_ledger.read_text(encoding="utf-8"))
        report["ambience_report"] = collect_ambience_report(
            rp_root=rp_root,
            workspace_root=ws_root,
            session_id=args.session_id,
            trial_ledger=ledger,
        )
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
