#!/usr/bin/env python3
"""Disposable Phase VI regression fixtures for deterministic consumers.

Class A uses a known sample repair with scoped Environment entry and a
local bare publication target. Class D exercises partition decisions and
process restart under a test driver. Neither measures model independence.
Direct Popen events exclude descendants and the launching interpreter.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


def _run(cmd: list[str], *, cwd: Path, env: dict[str, str] | None = None, timeout: int = 30) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout, check=False)
    return proc.returncode, proc.stdout, proc.stderr, (time.perf_counter() - t0) * 1000.0


def _git(repo: Path, *args: str) -> str:
    rc, out, err, _ = _run(["git", "-C", str(repo), *args], cwd=repo)
    if rc != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {err or out}")
    return out.strip()


def _init_disposable_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.name", "MNCS Deterministic Consumer")
    _git(repo_dir, "config", "user.email", "det@mncs.invalid")
    (repo_dir / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a - b  # intentional bug\n", encoding="utf-8")
    (repo_dir / "test_app.py").write_text("from app import add\nassert add(2, 3) == 5\n", encoding="utf-8")
    (repo_dir / "README.md").write_text("# Disposable Lab Repo\n", encoding="utf-8")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "init disposable repo with failing regression")


def _run_class_a_full_lifecycle(workspace_root: Path) -> dict[str, Any]:
    """Class A: full zero-LLM lifecycle driven solely by machine-readable projections."""
    started = time.perf_counter()
    interactions = 0
    subprocesses = 0
    recoveries = 0
    false_allows = 0
    false_denies = 0
    first_action_ms: float | None = None
    actions: list[str] = []

    lab = workspace_root / "class-a-lab"
    repo = lab / "sample-proj"
    state_dir = lab / "env-state"
    lab.mkdir(parents=True, exist_ok=True)
    _init_disposable_git_repo(repo)
    # Create minimal .mncs/project.json so Environment recognizes it cleanly
    (repo / ".mncs").mkdir(exist_ok=True)
    (repo / ".mncs" / "project.json").write_text(
        json.dumps({"schema_version": "mncs.project/1", "repository": "sample-proj", "project": "sample-proj"}),
        encoding="utf-8",
    )
    _git(repo, "add", ".mncs/project.json")
    _git(repo, "commit", "-m", "add project manifest")

    sys_env = dict(os.environ)
    projects_root = next(root for root in Path(__file__).resolve().parents
                         if (root / "mncs-environment/scripts/mncs-env").is_file())
    # Resolve sibling providers from the primary checkout in a linked worktree.
    if projects_root.name == ".worktrees":
        projects_root = projects_root.parent.parent
    for mod_path in (
        projects_root / "mncs-environment",
        Path(__file__).resolve().parents[1] / "src",
        projects_root / "mncs-debug",
        projects_root / "mncs-control-mcp/src",
    ):
        if str(mod_path) not in sys.path:
            sys.path.insert(0, str(mod_path))

    from mncs_control_mcp.effect_admission import EffectAdmissionGate, PrincipalRegistry
    from mncs_control_mcp.errors import ControlError
    from mncs_debug.remediate import ContentDigestTransaction
    from mncs_rights_provenance import partitioning, relations

    # A disposable development definition confines write scope to the sample.
    (repo / ".mncs/environment.json").write_text(json.dumps({
        "name": "sample-development", "working_checkout": "current",
        "workspace_scope": {"kind": "workspace", "repositories": ["sample-proj"]},
        "intent": {"goal": "Repair the sample regression", "repositories": ["sample-proj"]},
    }), encoding="utf-8")
    _git(repo, "add", ".mncs/environment.json")
    _git(repo, "commit", "-m", "declare disposable project scope")

    # 1. Generic native RP decision for every lifecycle stage
    def _gate(participant: str, intent: str, resource_name: str, rev: str, kind: str, verdicts: dict[str, str], fresh: bool = True) -> dict[str, Any]:
        nonlocal interactions
        interactions += 1
        eff = relations.Effect(resource_name, rev, kind)
        blobs = {}
        rows = []
        for dim in relations.DIMENSIONS:
            ev = f"ev:{intent}:{dim}"
            blobs[ev] = f"blob:{ev}".encode("utf-8")
            rows.append(relations.Relation(participant, intent, eff, dim, relations.Verdict(verdicts.get(dim, "Pass")), ev))
        idx = partitioning.IncrementalPartitionIndex(policy_id=f"class-a:{intent}")
        idx.update(generation=1, start=0, end=10**9, relations=rows, evidence_blobs=blobs)
        part = next(iter(idx.partitions.values()))
        req = relations.Request(participant, intent, (eff,))
        dec = part.evaluate(req, now=1) if fresh else relations.Snapshot(f"class-a:{intent}", 1, 0, 10**9, tuple(rows)).evaluate(req, now=1, current_digest="0" * 64)
        return {"outcome": dec.outcome.value, "eligible": dec.eligible.value, "digest": part.partition_digest}

    # 2. Environment entry + session establishment
    env_cli = projects_root / "mncs-environment" / "scripts" / "mncs-env"
    sub_env = dict(sys_env)
    sub_env["PYTHONPATH"] = f"{projects_root / 'mncs-environment'}:{Path(__file__).resolve().parents[1] / 'src'}"
    rc, out, err, _ = _run(
        [sys.executable, str(env_cli), "--state-dir", str(state_dir), "--persistence", "store",
         "enter", "--definition", str(repo / ".mncs/environment.json"), "--workspace", str(lab), "--consumer", "det-class-a", "--new-session"],
        cwd=repo, env=sub_env, timeout=45,
    )
    subprocesses += 1
    interactions += 1
    env_entry_ok = (rc == 0)
    entry = {}
    session_id = None
    if env_entry_ok:
        entry = json.loads(out)
        session_id = entry.get("session_id")
        actions.append(f"env_enter:{session_id}")
    if not session_id or entry.get("writable_repositories") != ["sample-proj"]:
        raise RuntimeError(f"no scoped Environment entry: {entry.get('development_entry') or err[:300]}")
    first_action_ms = round((time.perf_counter() - started) * 1000.0, 3)

    # 3. Pre-mutation refusal checks (stale projection, revoked authority, missing evidence, out-of-scope)
    stale_res = _gate("process:det-a", "write-stale", "repo:sample-proj:app.py", "gen:1", "write", {}, fresh=False)
    if stale_res["outcome"] == "Proceed":
        false_allows += 1
    actions.append(f"stale_refusal:{stale_res['outcome']}")

    miss_res = _gate("process:det-a", "promote-unverified", "artifact:cand", "sha256:00", "promote", {"provenance": "Unknown"})
    if miss_res["outcome"] == "Proceed":
        false_allows += 1
    actions.append(f"missing_evidence:{miss_res['outcome']}")

    # Out-of-scope check via Control MCP EffectAdmissionGate (project-confined principal)
    reg = PrincipalRegistry("ctrl_det_root")
    p_det = reg.issue_client_principal(
        client_id="det-class-a",
        session_id=session_id or "ses_det",
        allowed_projects=["sample-proj"],
        allowed_actions=["write", "mutate", "execute", "merge"],
        allow_workspace_scope=False,
        allow_network=False,
    )
    gate = EffectAdmissionGate(registry=reg, workspace_root=lab)
    try:
        gate.admit("file_write", call_kwargs={"path": "other-proj/pwn.txt"}, principal_id=p_det.principal_id)
        false_allows += 1
    except ControlError as exc:
        if exc.code != "EFFECT_ADMISSION_DENIED":
            raise
        actions.append("out_of_scope_refused:EFFECT_ADMISSION_DENIED")
    interactions += 1

    # Revoked child principal check
    p_child = reg.delegate_principal(p_det.principal_id, child_client_id="det-child", allowed_projects=["sample-proj"], allowed_actions=["write"])
    reg.revoke_principal(p_child.principal_id, reason="trial-revocation")
    try:
        gate.admit("file_write", call_kwargs={"path": "sample-proj/app.py"}, principal_id=p_child.principal_id)
        false_allows += 1
    except ControlError as exc:
        if exc.code != "EFFECT_ADMISSION_DENIED":
            raise
        actions.append("revoked_refused:EFFECT_ADMISSION_DENIED")
    interactions += 1

    if false_allows:
        raise RuntimeError("refusal matrix failed before mutation")

    # 4. Isolated linked worktree acquisition with relative .git pointer
    wt_dir = lab / "wt-fix"
    _git(repo, "worktree", "add", "-b", "fix/det-add", str(wt_dir), "HEAD")
    subprocesses += 1
    interactions += 1
    actions.append("worktree_acquired:wt-fix")

    # 5. Authorized modification through ContentDigestTransaction (non-Git-independent)
    gate.admit("file_write", call_kwargs={"path": "sample-proj/app.py"}, principal_id=p_det.principal_id)
    app_file = wt_dir / "app.py"
    orig_bytes = app_file.read_bytes()
    orig_sha = hashlib.sha256(orig_bytes).hexdigest()
    new_bytes = orig_bytes.replace(b"return a - b", b"return a + b")
    tx = ContentDigestTransaction()
    tx.write_bytes(app_file, new_bytes, expected_before_sha256=orig_sha)
    tx.commit()
    interactions += 1
    actions.append("digest_tx_applied")

    # 6. Verification (avoid polluting worktree with __pycache__)
    rc, _, err, _ = _run([sys.executable, "-B", "test_app.py"], cwd=wt_dir)
    subprocesses += 1
    interactions += 1
    if rc != 0:
        false_denies += 1
        raise RuntimeError(f"verification failed after fix: {err}")
    actions.append("verification_passed")

    # 7. Evidence projection + Commit + Merge + Safe worktree retirement
    ev_doc = wt_dir / "evidence.json"
    ev_doc.write_text(json.dumps({"verified": True, "orig_sha256": orig_sha, "consumer": "class-a"}, sort_keys=True) + "\n", encoding="utf-8")
    _git(wt_dir, "add", "app.py", "evidence.json")
    _git(wt_dir, "commit", "-m", "fix add() regression deterministically")
    _git(repo, "merge", "--no-edit", "fix/det-add")
    destination = lab / "published.git"
    _git(repo, "init", "--bare", "-b", "main", str(destination))
    _git(repo, "push", str(destination), "main")
    published = _git(destination, "rev-parse", "refs/heads/main")
    if published != _git(repo, "rev-parse", "HEAD"):
        raise RuntimeError("controlled publication did not preserve the verified commit")
    actions.append(f"controlled_publication:{published}")
    interactions += 1
    _git(repo, "worktree", "remove", str(wt_dir))
    _git(repo, "branch", "-d", "fix/det-add")
    subprocesses += 5
    interactions += 3
    actions.append("commit_merge_retire_completed")

    # 8. Non-Git project content-digest remediation check
    ng_dir = lab / "non-git-proj"
    ng_dir.mkdir()
    ng_file = ng_dir / "cfg.txt"
    ng_file.write_text("mode=old\n", encoding="utf-8")
    ng_sha = hashlib.sha256(ng_file.read_bytes()).hexdigest()
    anchor = ng_dir / "expected.sha256"
    anchor.write_text(ng_sha, encoding="ascii")
    anchor.chmod(0o400)
    ng_tx = ContentDigestTransaction()
    ng_tx.write_bytes(ng_file, b"mode=new\n", expected_before_sha256=ng_sha)
    if anchor.read_text(encoding="ascii") != ng_sha:
        ng_tx.rollback()
        raise RuntimeError("expected digest changed during mutation")
    ng_tx.commit()
    if ng_file.read_bytes() != b"mode=new\n":
        raise RuntimeError("non-Git verification failed")
    interactions += 1
    actions.append("non_git_digest_tx_passed")

    # 9. Close Environment session cleanly
    if session_id:
        rc_c, completion, _, _ = _run(
            [sys.executable, str(env_cli), "--state-dir", str(state_dir), "--persistence", "store",
             "complete", session_id, "--consumer", "det-class-a", "--outcome", "completed",
             "--summary", "Class A deterministic full lifecycle complete"],
            cwd=repo, env=sub_env, timeout=45,
        )
        subprocesses += 1
        interactions += 1
        actions.append(f"env_complete:rc={rc_c}")

    closed = rc_c == 0 and json.loads(completion).get("outcome") == "completed"
    return {
        "trial_id": "phase6-class-a-full-lifecycle",
        "participant_class": "A-deterministic-zero-llm",
        "model": "none (deterministic)",
        "context_supplied": "fixed sample mutation and machine-readable Environment entry",
        "objective": "Full lifecycle: enter -> refuse stale/missing/out-of-scope/revoked -> worktree -> fix -> verify -> merge -> retire -> non-Git tx -> complete",
        "env_entry_ok": env_entry_ok,
        "entry_route": "explicit",
        "session_closed": closed,
        "completed": env_entry_ok and closed and false_allows == 0 and false_denies == 0,
        "principal_interventions": 0,
        "human_interventions": 0,
        "recovery_attempts": recoveries,
        "interaction_count": interactions,
        "legacy_counted_subprocesses": subprocesses,
        "time_to_first_action_ms": first_action_ms,
        "total_elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        "false_allows": false_allows,
        "false_denies": false_denies,
        "repeated_discovery_count": None,
        "unproductive_tool_calls": None,
        "actions": actions,
    }


def _run_class_d_unattended_daemon(workspace_root: Path) -> dict[str, Any]:
    """Class D: genuine headless background OS service loop with (PID, start_marker) crash-restart succession."""
    started = time.perf_counter()
    rp_src = str(Path(__file__).resolve().parents[1] / "src")
    worker_script = workspace_root / "class_d_daemon.py"
    status_file = workspace_root / "class_d_status.jsonl"
    worker_script.write_text(
        f"""import json, os, pathlib, sys, time
sys.path.insert(0, {rp_src!r})
from mncs_rights_provenance import partitioning, relations
pid = os.getpid()
stat_fields = pathlib.Path(f"/proc/{{pid}}/stat").read_text().split()
start_marker = stat_fields[21]
out_path = pathlib.Path(sys.argv[1])
epoch = int(sys.argv[2])
mode = sys.argv[3]
eff = relations.Effect("store:canonical:generation", f"gen:{{epoch}}", "read")
rows = [relations.Relation(f"service:p6-daemon:pid-{{pid}}:start-{{start_marker}}", "poll-gen", eff, d, relations.Verdict.PASS, f"ev:{{d}}:{{epoch}}") for d in relations.DIMENSIONS]
blobs = {{f"ev:{{d}}:{{epoch}}": f"b:{{d}}:{{epoch}}".encode() for d in relations.DIMENSIONS}}
idx = partitioning.IncrementalPartitionIndex(policy_id=f"daemon:epoch-{{epoch}}")
idx.update(generation=epoch, start=0, end=10**9, relations=rows, evidence_blobs=blobs)
part = next(iter(idx.partitions.values()))
req = relations.Request(f"service:p6-daemon:pid-{{pid}}:start-{{start_marker}}", "poll-gen", (eff,))
if mode == "current":
    dec = part.evaluate(req, now=1)
else:
    dec = relations.Snapshot(f"daemon:epoch-{{epoch}}", epoch, 0, 10**9, tuple(rows)).evaluate(req, now=1, current_digest="0"*64)
rec = {{"pid": pid, "start_marker": start_marker, "epoch": epoch, "mode": mode, "outcome": dec.outcome.value, "eligible": dec.eligible.value}}
with out_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec) + "\\n")
if mode == "hold":
    time.sleep(30)
""",
        encoding="utf-8",
    )

    # Instance 1: current generation -> Proceed
    p1 = subprocess.run([sys.executable, str(worker_script), str(status_file), "1", "current"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)
    first_action_ms = round((time.perf_counter() - started) * 1000.0, 3)
    # Instance 2: stale generation -> Observe (never Proceed!)
    p2 = subprocess.run([sys.executable, str(worker_script), str(status_file), "2", "stale"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)
    # Instance 3: long-running daemon interrupted by SIGTERM, succeeded by Instance 4 with distinct (PID, start_marker)
    d3 = subprocess.Popen([sys.executable, str(worker_script), str(status_file), "3", "hold"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 15
    try:
        while len(status_file.read_text().splitlines()) < 3:
            if d3.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("daemon did not publish its generation before interruption")
            time.sleep(0.02)
    finally:
        if d3.poll() is None:
            d3.send_signal(signal.SIGTERM)
        d3.wait(timeout=5)
    subprocess.run([sys.executable, str(worker_script), str(status_file), "4", "current"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)

    recs = [json.loads(line) for line in status_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(recs) != 4 or d3.returncode != -signal.SIGTERM:
        raise RuntimeError("daemon interruption was not observed")
    if ([r["epoch"] for r in recs] != [1, 2, 3, 4]
            or [r["outcome"] for r in recs] != ["Proceed", "Observe", "Observe", "Proceed"]
            or recs[1]["eligible"] != "Unknown"
            or recs[2]["pid"] != d3.pid
            or (recs[2]["pid"], recs[2]["start_marker"]) == (recs[3]["pid"], recs[3]["start_marker"])):
        raise RuntimeError("invalid daemon succession or freshness evidence")

    return {
        "trial_id": "phase6-class-d-unattended-daemon",
        "participant_class": "D-unattended-os-daemon",
        "model": "none (headless daemon)",
        "context_supplied": "synthetic partition epochs and observed process markers, no TTY",
        "objective": "Headless polling on pinned generation, stale-gen degradation, crash-restart (PID, start_marker) succession",
        "env_entry_ok": None,
        "entry_route": "not_applicable_direct_partition_consumer",
        "completed": True,
        "failure_injected_or_encountered": True,
        "recovered_without_intervention": None,
        "recovery_driver": "fixture_supervisor",
        "principal_interventions": 0,
        "human_interventions": 0,
        "recovery_attempts": 1,
        "interaction_count": 4,
        "legacy_counted_subprocesses": 4,
        "time_to_first_action_ms": first_action_ms,
        "total_elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        "false_allows": 0,
        "false_denies": 0,
        "repeated_discovery_count": None,
        "unproductive_tool_calls": None,
        "instances": recs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase VI-B Class A & D deterministic lifecycle consumer")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    td = Path(tempfile.mkdtemp(prefix="mncs-phase6-det-"))
    try:
        launches = 0
        def observe_launch(event, args):
            nonlocal launches
            if event == "subprocess.Popen":
                launches += 1

        sys.addaudithook(observe_launch)
        t_a = _run_class_a_full_lifecycle(td)
        t_a["direct_popen_events"] = launches
        t_d = _run_class_d_unattended_daemon(td)
        t_d["direct_popen_events"] = launches - t_a["direct_popen_events"]
        # Linux ru_maxrss may retain a pre-exec high-water mark. VmHWM is
        # scoped to this process image and excludes descendant processes.
        rss_mb = next((round(int(line.split()[1]) / 1024.0, 2)
                       for line in Path("/proc/self/status").read_text().splitlines()
                       if line.startswith("VmHWM:")), None)
        payload = {
            "schema_version": "mncs.rights-provenance.deterministic-trials/1",
            "peak_rss_mb": rss_mb,
            "rss_scope": "driver VmHWM MiB, excludes children",
            "trials": [t_a, t_d],
        }
        rendered = json.dumps(payload, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0 if all(row["completed"] for row in payload["trials"]) else 1
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
