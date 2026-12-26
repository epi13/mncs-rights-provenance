#!/usr/bin/env python3
"""Phase VI-C controlled coordination & autonomous recovery verification harness.

Deterministically exercises 10 coordination and failure-recovery scenarios
against real mncs-rights-provenance, mncs-environment, and mncs-control-mcp
authority contracts without mutating production repositories or live claims.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import importlib.util

WORKSPACE = next(
    (root for root in Path(__file__).resolve().parents
     if (root / "mncs-environment/scripts/mncs-env").is_file()),
    Path(__file__).resolve().parents[2],
)
RP_ROOT = Path(__file__).resolve().parents[1]
if importlib.util.find_spec("mncs_rights_provenance") is None and (RP_ROOT / "src").is_dir():
    sys.path.insert(0, str(RP_ROOT / "src"))
for mod_name, rel in (("mncs_env", "mncs-environment"), ("mncs_control_mcp", "mncs-control-mcp/src")):
    if importlib.util.find_spec(mod_name) is not None:
        continue
    cand = WORKSPACE / rel
    if not cand.is_dir():
        cand = RP_ROOT.parent.parent / rel
    if cand.is_dir() and str(cand) not in sys.path:
        sys.path.insert(0, str(cand))

from mncs_control_mcp.effect_admission import EffectAdmissionGate, PrincipalRegistry
from mncs_control_mcp.errors import ControlError
from mncs_env import claims as env_claims
from mncs_env import cli as env_cli
from mncs_env.session_store import open_store
from mncs_rights_provenance.partitioning import (
    ADMIT_CONFLICT,
    ADMIT_DUPLICATE,
    ADMIT_OK,
    ADMIT_OVER_BUDGET,
    ADMIT_STALE,
    COMP_COMPLETE,
    INV_DEPENDENCY_CHANGED,
    INV_INPUT_CHANGED,
    INV_REUSE,
    MAX_PARTITION_ROWS,
    DistributedRightsConsumer,
    IncrementalPartitionIndex,
    admit_partition_policy,
)
from mncs_rights_provenance.relations import DIMENSIONS, Effect, Relation, Request, Snapshot, Verdict


def _make_signer():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()

    def sign(data: bytes) -> tuple[str, bytes]:
        sig = sk.sign(data)
        return hashlib.sha256(sig).hexdigest(), sig

    def verify(data: bytes, sig: bytes) -> bool:
        try:
            pk.verify(sig, data)
            return True
        except InvalidSignature:
            return False

    return sign, verify


def _rel(participant: str, resource: str, ev_ref: str, *, dim: str = "right", verdict: Verdict = Verdict.PASS) -> Relation:
    return Relation(
        participant=participant,
        intent="write",
        effect=Effect(resource=resource, revision="rev1", kind="file"),
        dimension=dim,
        verdict=verdict,
        evidence=ev_ref,
    )


def run_matrix() -> dict[str, Any]:
    started = time.perf_counter()
    sign, verify = _make_signer()
    results: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="mncs-p6-vic-") as td:
        tmp = Path(td)
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat(timespec="seconds")
        fut_iso = (now + timedelta(hours=2)).isoformat(timespec="seconds")
        past_acq = (now - timedelta(hours=36)).isoformat(timespec="seconds")
        past_exp = (now - timedelta(hours=30)).isoformat(timespec="seconds")

        # 1. Cross-repo simultaneous coordination (disjoint scopes admitted concurrently)
        store = open_store(str(tmp / "env-store"), "file")
        for sid, repo in (("ses_a", "repo-alpha"), ("ses_b", "repo-beta")):
            store.save_snapshot(sid, {"session_id": sid, "lifecycle": "active", "lifecycle_history": [{"state": "active", "at": now_iso}]})
            store.put_event(sid, 1, {"sequence": 1, "type": "test.active", "observed_at": now_iso, "payload": {}})
        c_a = env_claims.acquire(store, repository="repo-alpha", session_id="ses_a", scope={"kind": "repository"}, basis=env_claims.BASIS_EXPLICIT, consumer_id="agent-a", reason="cross-repo a")
        c_b = env_claims.acquire(store, repository="repo-beta", session_id="ses_b", scope={"kind": "repository"}, basis=env_claims.BASIS_EXPLICIT, consumer_id="agent-b", reason="cross-repo b")
        results["VIC_01_cross_repo_simultaneous"] = {
            "status": "PASS" if c_a.get("status") == "held" and c_b.get("status") == "held" else "FAIL",
            "claims": [c_a["claim_id"], c_b["claim_id"]],
        }

        # 2. Competing exclusive claim exclusion & inactivity never grants implicit seizure
        conflict_err = None
        try:
            env_claims.acquire(store, repository="repo-alpha", session_id="ses_b", scope={"kind": "repository"}, basis=env_claims.BASIS_EXPLICIT, consumer_id="agent-b", reason="competing attempt")
        except Exception as exc:
            conflict_err = type(exc).__name__
        quiet_rec = dict(c_a, acquired_at=now_iso, expires_at=fut_iso)
        quiet_owner = {"known": True, "lifecycle": "active", "last_activity_at": (now - timedelta(hours=3)).isoformat(timespec="seconds")}
        quiet_verdict = env_claims.classify(quiet_rec, quiet_owner, now=now)
        results["VIC_02_competing_exclusive_and_inactivity_no_seizure"] = {
            "status": "PASS" if conflict_err is not None and quiet_verdict["verdict"] != "recoverable" else "FAIL",
            "conflict_exception": conflict_err,
            "quiet_exclusive_verdict": quiet_verdict["verdict"],
        }

        # 3. Authenticated handoff transfer (ses_a -> ses_b)
        transferred = env_claims.transfer(
            store, claim_id=c_a["claim_id"], from_session="ses_a", to_session="ses_b",
            to_consumer="agent-b", reason="authenticated handoff",
        )
        t_rec = transferred if isinstance(transferred, dict) else transferred[0]
        results["VIC_03_authenticated_handoff_transfer"] = {
            "status": "PASS" if t_rec.get("session_id") == "ses_b" and t_rec.get("status") == "held" else "FAIL",
            "claim_id": t_rec.get("claim_id"),
            "new_owner": t_rec.get("session_id"),
        }

        # 4. Terminal-session recovery vs live refusal
        store.save_snapshot("ses_dead", {"session_id": "ses_dead", "lifecycle": "failed", "lifecycle_history": [{"state": "failed", "at": now_iso}]})
        dead_rec = {
            "claim_id": "clm_dead", "version": 1, "session_id": "ses_dead", "consumer_id": "gone",
            "repository": "repo-gamma", "status": "held", "basis": env_claims.BASIS_EXPLICIT,
            "reason": "crashed holder", "acquired_at": now_iso, "expires_at": fut_iso,
            "scope": {"kind": "paths", "paths": ["x.py"]},
        }
        v_dead = env_claims.classify(dead_rec, {"known": True, "lifecycle": "failed", "last_activity_at": now_iso}, now=now)
        v_live = env_claims.classify(dead_rec, {"known": True, "lifecycle": "active", "last_activity_at": now_iso}, now=now)
        results["VIC_04_terminal_recoverable_vs_live_refused"] = {
            "status": "PASS" if v_dead["verdict"] == "recoverable" and v_live["verdict"] == "live" else "FAIL",
            "terminal_verdict": v_dead["verdict"],
            "live_verdict": v_live["verdict"],
        }

        # 5. Expired vs --live-only claim projection
        import io
        from contextlib import redirect_stdout
        store.put_claim({
            "claim_id": "clm_old_exp", "version": 1, "session_id": "ses_a", "consumer_id": "agent-a",
            "repository": "repo-delta", "status": "held", "basis": env_claims.BASIS_EXPLICIT,
            "reason": "expired lease", "acquired_at": past_acq, "expires_at": past_exp,
            "scope": {"kind": "paths", "paths": ["old.py"]},
        })
        buf_all = io.StringIO()
        buf_live = io.StringIO()
        with redirect_stdout(buf_all):
            rc_all = env_cli.main(["--state-dir", str(tmp / "env-store"), "--persistence", "file", "claims", "ses_a"])
        with redirect_stdout(buf_live):
            rc_live = env_cli.main(["--state-dir", str(tmp / "env-store"), "--persistence", "file", "claims", "ses_a", "--live-only"])
        p_all = json.loads(buf_all.getvalue())
        p_live = json.loads(buf_live.getvalue())
        results["VIC_05_expired_vs_live_only_projection"] = {
            "status": "PASS" if rc_all == 0 and rc_live == 0 and p_all["expired_count"] >= 1 and p_live["expired_count"] == 0 and all(c["live"] for c in p_live["claims"]) else "FAIL",
            "default_expired_count": p_all["expired_count"],
            "live_only_total": p_live["total"],
            "live_only_expired_count": p_live["expired_count"],
        }

        # 6. Stale input / dependency invalidation (zero stale-as-current)
        r1_ref, r1_sig = sign(b"gen1-a")
        r2_ref, r2_sig = sign(b"gen1-b")
        r1b_ref, r1b_sig = sign(b"gen2-a")
        idx = IncrementalPartitionIndex("pol-vic-inv")
        idx.update(generation=1, start=0, end=100, relations=[_rel("agent:a", "repo:alpha:f1", r1_ref), _rel("agent:b", "repo:beta:f2", r2_ref)], evidence_blobs={r1_ref: r1_sig, r2_ref: r2_sig}, verify=verify)
        st2 = idx.update(generation=2, start=0, end=100, relations=[_rel("agent:a", "repo:alpha:f1", r1b_ref), _rel("agent:b", "repo:beta:f2", r2_ref)], evidence_blobs={r1b_ref: r1b_sig, r2_ref: r2_sig}, verify=verify)
        results["VIC_06_selective_invalidation_no_stale"] = {
            "status": "PASS" if st2.reused_partitions == 1 and st2.recomputed_partitions == 1 and st2.invalidation_reasons.get("repo:beta") == INV_REUSE and st2.invalidation_reasons.get("repo:alpha") == INV_INPUT_CHANGED else "FAIL",
            "reused": st2.reused_partitions,
            "recomputed": st2.recomputed_partitions,
            "reasons": st2.invalidation_reasons,
        }

        # 7. Reordered, duplicate, and conflicting distributed partition delivery
        idx_dist = IncrementalPartitionIndex("pol-vic-dist")
        idx_dist.update(generation=2, start=0, end=100, relations=[_rel("agent:a", "repo:alpha:f1", r1b_ref), _rel("agent:b", "repo:beta:f2", r2_ref)], evidence_blobs={r1b_ref: r1b_sig, r2_ref: r2_sig}, verify=verify)
        envs = [v.to_envelope(worker_id=f"w{i}") for i, v in enumerate(idx_dist.partitions.values())]
        cons = DistributedRightsConsumer(policy_id="pol-vic-dist", expected_generation=2, expected_partitions=list(idx_dist.partitions), verify=verify)
        r_order = [cons.consume(e) for e in reversed(envs)]
        r_dup = cons.consume(copy.deepcopy(envs[0]))
        comp_before_bad = cons.completeness()
        digest_match = cons.canonical_state_digest() == idx_dist.canonical_state_digest() if comp_before_bad == COMP_COMPLETE else False
        bad_env = copy.deepcopy(envs[0])
        bad_env["dependency_digest"] = "f" * 64
        r_bad = cons.consume(bad_env)
        results["VIC_07_distributed_reordered_dup_conflict"] = {
            "status": "PASS" if all(x == ("admitted", ADMIT_OK) for x in r_order) and r_dup == ("duplicate_idempotent", ADMIT_DUPLICATE) and r_bad[0] in {"tampered", "conflict"} and comp_before_bad == COMP_COMPLETE and digest_match else "FAIL",
            "order_results": [list(x) for x in r_order],
            "duplicate_result": list(r_dup),
            "tampered_or_conflict": list(r_bad),
            "completeness_before_bad": comp_before_bad,
            "canonical_match": digest_match,
        }

        # 8. Revoked principal refusal via EffectAdmissionGate
        ws = tmp / "ctrl-ws"
        (ws / "alpha").mkdir(parents=True)
        reg = PrincipalRegistry("ctrl_vic")
        gate = EffectAdmissionGate(registry=reg, workspace_root=ws)
        pr = reg.issue_client_principal(client_id="vic-worker", session_id="ses_vic", allowed_projects=["alpha"], allowed_actions=["write"])
        admitted_before = gate.admit("file_write", call_kwargs={"path": "alpha/a.txt"}, principal_id=pr.principal_id).relational_outcome == "Proceed"
        reg.revoke_principal(pr.principal_id, reason="vic-revocation")
        denied_after = False
        try:
            gate.admit("file_write", call_kwargs={"path": "alpha/b.txt"}, principal_id=pr.principal_id)
        except ControlError as exc:
            denied_after = exc.code == "EFFECT_ADMISSION_DENIED"
        results["VIC_08_revoked_principal_refused"] = {
            "status": "PASS" if admitted_before and denied_after else "FAIL",
            "admitted_before": admitted_before,
            "denied_after": denied_after,
        }

        # 9. Offline pinned verification (zero network calls)
        off_ref, _ = sign(b"declared-offline-pin")
        off_eff = Effect("boot-generation:offline", "pin1", "verify")
        off_rels = tuple(Relation("service:offline-node", "boot", off_eff, d, Verdict.PASS, off_ref) for d in DIMENSIONS)
        off_snap = Snapshot("policy:offline", 1, 0, 100, off_rels)
        off_dec = off_snap.evaluate(Request("service:offline-node", "boot", (off_eff,)), now=10, current_digest=off_snap.digest)
        results["VIC_09_offline_pinned_verification"] = {
            "status": "PASS" if off_dec.outcome.value == "Proceed" else "FAIL",
            "outcome": off_dec.outcome.value,
        }

        # 10. Bounded row/byte envelope enforcement (MAX_PARTITION_ROWS)
        over_verdict = admit_partition_policy(
            expected_generation=1, delivered_generation=1, row_count=MAX_PARTITION_ROWS + 1,
            max_rows=MAX_PARTITION_ROWS, already_received=False, digest_matches=True, revoked_input=False,
        )
        results["VIC_10_bounded_envelope_over_budget_rejected"] = {
            "status": "PASS" if over_verdict == ADMIT_OVER_BUDGET else "FAIL",
            "max_rows": MAX_PARTITION_ROWS,
            "verdict": over_verdict,
        }

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    passed = sum(1 for v in results.values() if v["status"] == "PASS")
    return {
        "schema": "mncs.rights-provenance.phase6-vic-matrix/1",
        "elapsed_ms": elapsed_ms,
        "total": len(results),
        "passed": passed,
        "all_passed": passed == len(results),
        "scenarios": results,
    }


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    out = run_matrix()
    text = json.dumps(out, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0 if out["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
