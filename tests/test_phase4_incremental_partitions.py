"""Phase IV-B / IV-D / V-0 tests:
- V-0.2: Native MNCS semantic ownership (`language/rights_partition.mncs` via retained `libmncs_embed.so`)
  with differential parity against independent reference Python oracles and `mncs execute`.
- V-0.1: Authentic cryptographic delegation verification continuity (Ed25519 signatures over
  canonical `Delegation.statement(snap.digest)`), rejecting invalid signatures, substituted
  evidence, mismatched principals, altered statements, revoked ancestors, replayed receipts,
  stale generations, invalid scope expansion, fabricated evidence, and missing verifiers
  consistently across local, incremental, reconstructed, and distributed evaluation.
- Bounded working-set partitioning, PJ v1 / MR v2 Store-Index interop, retained NativeIndex serve.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mncs_rights_provenance import continuity as cont
from mncs_rights_provenance.hierarchy import Delegation, Hierarchy
from mncs_rights_provenance.native_index import NativeIndex
from mncs_rights_provenance.partitioning import (
    ADMIT_CONFLICT,
    ADMIT_DUPLICATE,
    ADMIT_FUTURE,
    ADMIT_OK,
    ADMIT_OVER_BUDGET,
    ADMIT_REVOKED,
    ADMIT_STALE,
    COMP_COMPLETE,
    COMP_CONFLICT,
    COMP_INCOMPLETE,
    COMP_MISSING_EVIDENCE,
    INV_DEPENDENCY_CHANGED,
    INV_GENERATION_DISCONTINUITY,
    INV_INPUT_CHANGED,
    INV_MISSING_EVIDENCE,
    INV_REUSE,
    INV_REVOKED,
    INV_SUPERSEDED,
    MAX_PARTITION_ROWS,
    MR_V2_MAGIC,
    MR_V2_SIZE,
    PJ_V1_MAGIC,
    PJ_V1_SIZE,
    DistributedRightsConsumer,
    IncrementalPartitionIndex,
    _compute_partition_digest,
    _delegation_from_wire,
    _relation_from_wire,
    admit_partition_policy,
    invalidation_verdict_policy,
    native_runtime_stats,
    partition_completeness_policy,
    partition_snapshot_for_signing,
    reference_admit_partition_policy,
    reference_invalidation_verdict_policy,
    reference_partition_completeness_policy,
)
from mncs_rights_provenance.relations import DIMENSIONS, Effect, Relation, Request, Response, Verdict

ROOT = Path(__file__).resolve().parents[1]


def _u64(v: int) -> dict:
    return {"integer": {"value": v, "type": {"bits": 64, "signed": False}}}


def _bool(v: bool) -> dict:
    return {"boolean": {"value": bool(v)}}


def _mncs_bin() -> Path | None:
    env = os.environ.get("MNCS_BIN")
    if env and Path(env).is_file():
        return Path(env)
    for base in (ROOT.parent, ROOT.parent.parent):
        for profile in ("release", "debug"):
            cand = base / "mncs-language" / "target" / profile / "mncs"
            if cand.is_file():
                return cand
    return None


def _vm_bin() -> Path | None:
    env = os.environ.get("MNCS_VM_BIN")
    if env and Path(env).is_file():
        return Path(env)
    for base in (ROOT.parent, ROOT.parent.parent):
        cand = base / "mncs-vm" / "target" / "release" / "mncs-vm"
        if cand.is_file():
            return cand
    return None


def _make_ed25519_signer():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()

    def sign(statement: bytes) -> tuple[str, bytes]:
        sig = sk.sign(statement)
        ref = hashlib.sha256(sig).hexdigest()
        return ref, sig

    def verify(statement: bytes, signature: bytes) -> bool:
        try:
            pk.verify(signature, statement)
            return True
        except InvalidSignature:
            return False

    return sign, verify


def _signed_delegation(
    *,
    sign,
    policy_id: str,
    generation: int,
    start: int,
    end: int,
    relations: list[Relation],
    ancestor_relations: list[Relation],
    participant: str,
    intent: str,
    parent: Effect,
    child: Effect,
    verdict: Verdict = Verdict.PASS,
    boot_epoch: str | None = None,
) -> tuple[Delegation, str, bytes]:
    snap = partition_snapshot_for_signing(
        policy_id=policy_id,
        generation=generation,
        start=start,
        end=end,
        relations=relations,
        ancestor_relations=ancestor_relations,
    )
    placeholder = Delegation(participant, intent, parent, child, verdict, "0" * 64)
    stmt = placeholder.statement(snap.digest)
    if boot_epoch is not None:
        stmt = cont.local_statement(boot_epoch, stmt)
    ref, sig = sign(stmt)
    return Delegation(participant, intent, parent, child, verdict, ref), ref, sig


def _rel(scope: str, name: str, verdict: Verdict, ev: str) -> Relation:
    return Relation(
        participant="agent:worker",
        intent="edit",
        effect=Effect(f"repo:{scope}:{name}", "r1", "write"),
        dimension="right",
        verdict=verdict,
        evidence=ev,
    )


def _all_dims(
    effect: Effect,
    *,
    prefix: str,
    verdict: Verdict = Verdict.PASS,
    skip: set[str] = frozenset(),
    participant: str = "agent:worker",
    intent: str = "edit",
) -> tuple[list[Relation], dict[str, bytes]]:
    rels = []
    blobs = {}
    for dim in DIMENSIONS:
        if dim in skip:
            continue
        ev = f"{prefix}-{dim}"
        rels.append(Relation(participant, intent, effect, dim, verdict, ev))
        blobs[ev] = f"obs-{ev}".encode("utf-8")
    return rels, blobs


def test_native_rights_partition_mncs_owns_production_semantics_and_matches_reference():
    mncs = _mncs_bin()
    if mncs is None:
        pytest.skip("mncs compiler binary unavailable")
    src = ROOT / "language" / "rights_partition.mncs"
    assert src.is_file()

    def run_native_cli(fn: str, args: list[dict]) -> int:
        req = {
            "schema_version": "0.1",
            "target": {"module": "mncs.rights.partition.v01", "function": fn},
            "arguments": args,
            "step_budget": 100000,
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=True) as fh:
            json.dump(req, fh)
            fh.flush()
            proc = subprocess.run(
                [str(mncs), "execute", str(src), fh.name],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
        out = json.loads(proc.stdout)
        assert out["status"] == "returned"
        return int(out["returned"][0]["integer"]["value"])

    before_calls = native_runtime_stats()["native_calls"]
    assert native_runtime_stats()["authority_engine"] == "native-mncs-embed"

    # Verify admit_partition differential parity across all 7 outcomes
    admit_cases = [
        (5, 5, 10, 65536, False, False, False, ADMIT_OK),
        (5, 5, 10, 65536, True, True, False, ADMIT_DUPLICATE),
        (5, 5, 10, 65536, True, False, False, ADMIT_CONFLICT),
        (5, 4, 10, 65536, False, False, False, ADMIT_STALE),
        (5, 6, 10, 65536, False, False, False, ADMIT_FUTURE),
        (5, 5, 65537, 65536, False, False, False, ADMIT_OVER_BUDGET),
        (5, 5, 10, 65536, False, False, True, ADMIT_REVOKED),
    ]
    for eg, dg, rc, mr, ar, dm, ri, expected in admit_cases:
        cli = run_native_cli(
            "admit_partition",
            [_u64(eg), _u64(dg), _u64(rc), _u64(mr), _bool(ar), _bool(dm), _bool(ri)],
        )
        prod = admit_partition_policy(
            expected_generation=eg,
            delivered_generation=dg,
            row_count=rc,
            max_rows=mr,
            already_received=ar,
            digest_matches=dm,
            revoked_input=ri,
        )
        ref = reference_admit_partition_policy(
            expected_generation=eg,
            delivered_generation=dg,
            row_count=rc,
            max_rows=mr,
            already_received=ar,
            digest_matches=dm,
            revoked_input=ri,
        )
        assert cli == prod == ref == expected

    # Verify invalidation_verdict differential parity across all 7 outcomes
    inv_cases = [
        (True, True, True, True, False, False, INV_REUSE),
        (False, True, True, True, False, False, INV_INPUT_CHANGED),
        (True, False, True, True, False, False, INV_DEPENDENCY_CHANGED),
        (True, True, False, True, False, False, INV_GENERATION_DISCONTINUITY),
        (True, True, True, False, False, False, INV_MISSING_EVIDENCE),
        (True, True, True, True, True, False, INV_REVOKED),
        (True, True, True, True, False, True, INV_SUPERSEDED),
    ]
    for idm, ddm, gm, evp, rev, sup, expected in inv_cases:
        cli = run_native_cli(
            "invalidation_verdict",
            [_bool(idm), _bool(ddm), _bool(gm), _bool(evp), _bool(rev), _bool(sup)],
        )
        prod = invalidation_verdict_policy(
            input_digest_matches=idm,
            dependency_digest_matches=ddm,
            generation_matches=gm,
            evidence_present=evp,
            revoked=rev,
            superseded=sup,
        )
        ref = reference_invalidation_verdict_policy(
            input_digest_matches=idm,
            dependency_digest_matches=ddm,
            generation_matches=gm,
            evidence_present=evp,
            revoked=rev,
            superseded=sup,
        )
        assert cli == prod == ref == expected

    # Verify partition_completeness differential parity
    comp_cases = [
        (4, 4, 0, 0, COMP_COMPLETE),
        (4, 3, 0, 0, COMP_INCOMPLETE),
        (4, 4, 1, 0, COMP_CONFLICT),
        (4, 3, 0, 1, COMP_MISSING_EVIDENCE),
    ]
    for ep, vp, cc, me, expected in comp_cases:
        cli = run_native_cli(
            "partition_completeness", [_u64(ep), _u64(vp), _u64(cc), _u64(me)]
        )
        prod = partition_completeness_policy(
            expected_partitions=ep,
            valid_partitions=vp,
            conflict_count=cc,
            missing_evidence_count=me,
        )
        ref = reference_partition_completeness_policy(
            expected_partitions=ep,
            valid_partitions=vp,
            conflict_count=cc,
            missing_evidence_count=me,
        )
        assert cli == prod == ref == expected

    after_calls = native_runtime_stats()["native_calls"]
    assert after_calls - before_calls >= len(admit_cases) + len(inv_cases) + len(comp_cases)


def test_selective_invalidation_hierarchy_revocation_deletion_supersession_missing_and_discontinuity():
    sign, verify = _make_ed25519_signer()
    policy = "policy:phase5"
    idx = IncrementalPartitionIndex(policy)
    e_root = Effect("repo:root:base", "r1", "write")
    e_child = Effect("repo:child:mod", "r1", "write")
    e_other = Effect("repo:unrelated:file", "r1", "write")

    r_root, b_root = _all_dims(e_root, prefix="ev-root")
    r_child, b_child = _all_dims(e_child, prefix="ev-child")
    r_other = Relation("agent:worker", "edit", e_other, "right", Verdict.PASS, "ev-other")
    rels = [*r_root, *r_child, r_other]

    def build_for_gen(gen: int, base_blobs: dict[str, bytes]):
        d_edge, d_ref, d_sig = _signed_delegation(
            sign=sign,
            policy_id=policy,
            generation=gen,
            start=0,
            end=100,
            relations=r_child,
            ancestor_relations=r_root,
            participant="agent:worker",
            intent="edit",
            parent=e_root,
            child=e_child,
        )
        return [d_edge], {**base_blobs, d_ref: d_sig}

    base_blobs = {
        **b_root,
        **b_child,
        "ev-other": b"obs-other-v1",
    }

    # Gen 1: initial full compute with cryptographic delegation verification
    dels_1, blobs_1 = build_for_gen(1, base_blobs)
    s1 = idx.update(
        generation=1, start=0, end=100, relations=rels, delegations=dels_1,
        evidence_blobs=blobs_1, verify=verify,
    )
    assert s1.total_partitions == 3
    assert s1.recomputed_partitions == 3
    assert s1.reused_partitions == 0
    for view in idx.partitions.values():
        assert len(view.projection_state_bytes) == PJ_V1_SIZE
        assert view.projection_state_bytes[:4] == PJ_V1_MAGIC
        assert all(len(mr) == MR_V2_SIZE and mr[:4] == MR_V2_MAGIC for mr in view.mr_v2_records)
        assert view.row_count <= MAX_PARTITION_ROWS
        assert view.authority_engine == "native-mncs-embed"
    assert idx.partitions["repo:child"].delegations_verified is True
    assert idx.partitions["repo:child"].evaluate(
        Request("agent:worker", "edit", (e_child,)), now=10, verify=verify
    ).outcome == Response.PROCEED

    # Gen 2: non-delegation partitions reuse cleanly; replaying gen-1 delegation into gen-2 fails closed!
    with pytest.raises(ValueError):
        idx.update(
            generation=2, start=0, end=100, relations=rels, delegations=dels_1,
            evidence_blobs=blobs_1, verify=verify,
        )

    # Gen 2 with properly signed gen-2 delegation succeeds and reuses unchanged non-delegation partitions!
    dels_2, blobs_2 = build_for_gen(2, base_blobs)
    s2 = idx.update(
        generation=2, start=0, end=100, relations=rels, delegations=dels_2,
        evidence_blobs=blobs_2, verify=verify,
    )
    assert s2.reused_partitions == 2  # repo:root and repo:unrelated reused!
    assert s2.recomputed_partitions == 1  # repo:child re-verified for gen-2
    assert s2.invalidation_reasons["repo:root"] == INV_REUSE
    assert s2.invalidation_reasons["repo:unrelated"] == INV_REUSE
    assert idx.verify_against_full_reconstruction(
        generation=2, start=0, end=100, relations=rels, delegations=dels_2,
        evidence_blobs=blobs_2, verify=verify,
    )

    # Gen 3: localized edit in repo:unrelated -> repo:root reused, repo:unrelated recomputes
    base_blobs_3 = dict(base_blobs, **{"ev-other": b"obs-other-v2"})
    dels_3, blobs_3 = build_for_gen(3, base_blobs_3)
    s3 = idx.update(
        generation=3, start=0, end=100, relations=rels, delegations=dels_3,
        evidence_blobs=blobs_3, verify=verify,
    )
    assert s3.invalidation_reasons["repo:unrelated"] == INV_INPUT_CHANGED
    assert s3.invalidation_reasons["repo:root"] == INV_REUSE

    # Gen 4: upstream root change -> invalidates BOTH repo:root AND transitive dependent repo:child,
    # while STILL reusing repo:unrelated!
    base_blobs_4 = dict(base_blobs_3, **{"ev-root-right": b"obs-root-v2"})
    dels_4, blobs_4 = build_for_gen(4, base_blobs_4)
    s4 = idx.update(
        generation=4, start=0, end=100, relations=rels, delegations=dels_4,
        evidence_blobs=blobs_4, verify=verify,
    )
    assert s4.invalidation_reasons["repo:unrelated"] == INV_REUSE
    assert s4.invalidation_reasons["repo:root"] == INV_INPUT_CHANGED
    assert s4.invalidation_reasons["repo:child"] in (INV_INPUT_CHANGED, INV_DEPENDENCY_CHANGED, INV_GENERATION_DISCONTINUITY)
    assert idx.verify_against_full_reconstruction(
        generation=4, start=0, end=100, relations=rels, delegations=dels_4,
        evidence_blobs=blobs_4, verify=verify,
    )

    # Gen 5: upstream revocation propagates to repo:child and fails closed on evaluate()
    dels_5, blobs_5 = build_for_gen(5, base_blobs_4)
    s5 = idx.update(
        generation=5, start=0, end=100, relations=rels, delegations=dels_5,
        evidence_blobs=blobs_5, revoked_refs=["ev-root-right"], verify=verify,
    )
    assert idx.partitions["repo:root"].revoked is True
    assert idx.partitions["repo:child"].revoked is True
    assert idx.partitions["repo:unrelated"].revoked is False
    assert s5.invalidation_reasons["repo:unrelated"] == INV_REUSE
    with pytest.raises(ValueError, match="revoked"):
        idx.partitions["repo:child"].evaluate(
            Request("agent:worker", "edit", (e_child,)), now=10, verify=verify
        )

    # Gen 6: missing evidence fails closed and marks PJ v1 incomplete
    dels_6, blobs_6 = build_for_gen(6, {k: v for k, v in base_blobs_4.items() if k != "ev-other"})
    s6 = idx.update(
        generation=6, start=0, end=100, relations=rels, delegations=dels_6,
        evidence_blobs=blobs_6, verify=verify,
    )
    assert s6.missing_evidence_partitions == 1
    assert idx.partitions["repo:unrelated"].evidence_complete is False
    with pytest.raises(ValueError, match="missing evidence"):
        idx.partitions["repo:unrelated"].evaluate(
            Request("agent:worker", "edit", (e_other,)), now=10
        )

    # Gen 7: supersession updates supersedes pointer & marks superseded
    dels_7, blobs_7 = build_for_gen(7, base_blobs_4)
    s7 = idx.update(
        generation=7, start=0, end=100, relations=rels, delegations=dels_7,
        evidence_blobs=blobs_7, superseded_refs=["ev-other"], verify=verify,
    )
    assert s7.superseded_partitions == 1
    assert idx.partitions["repo:unrelated"].superseded is True
    assert any(idx.partitions["repo:unrelated"].supersedes)

    # Gen 8: deletion removes partition cleanly
    rels_8 = [r for r in rels if r.effect != e_other]
    dels_8, blobs_8 = build_for_gen(8, base_blobs_4)
    s8 = idx.update(
        generation=8, start=0, end=100, relations=rels_8, delegations=dels_8,
        evidence_blobs=blobs_8, verify=verify,
    )
    assert s8.removed_partitions == 1
    assert "repo:unrelated" not in idx.partitions

    # Gen 20: generation discontinuity (> +1 jump) forces full recomputation
    dels_20, blobs_20 = build_for_gen(20, base_blobs_4)
    s_jump = idx.update(
        generation=20, start=0, end=100, relations=rels_8, delegations=dels_20,
        evidence_blobs=blobs_20, verify=verify,
    )
    assert s_jump.reused_partitions == 0
    assert s_jump.recomputed_partitions == 2
    assert all(r == INV_GENERATION_DISCONTINUITY for r in s_jump.invalidation_reasons.values())


def test_v0_1_delegation_verification_continuity_and_adversarial_rejections():
    """Exhaustive Phase V-0.1 adversarial qualification of cryptographic delegation continuity
    across local, incremental, reconstructed, and distributed evaluation paths."""
    sign_good, verify_good = _make_ed25519_signer()
    sign_attacker, verify_attacker = _make_ed25519_signer()
    policy = "policy:v01-crypto"

    e_root = Effect("repo:root:base", "r1", "write")
    e_child = Effect("repo:child:leaf", "r1", "write")
    r_root, b_root = _all_dims(e_root, prefix="ev-root")
    # Note: child has NO direct right relation — its authority depends purely on verified delegation!
    r_child_other, b_child_other = _all_dims(e_child, prefix="ev-child", skip={"right"})
    base_blobs = {**b_root, **b_child_other}

    d_valid, d_ref, d_sig = _signed_delegation(
        sign=sign_good,
        policy_id=policy,
        generation=10,
        start=0,
        end=100,
        relations=r_child_other,
        ancestor_relations=r_root,
        participant="agent:worker",
        intent="edit",
        parent=e_root,
        child=e_child,
    )
    blobs = {**base_blobs, d_ref: d_sig}

    # 1. Valid path: local Hierarchy, IncrementalPartitionIndex, full reconstruction, and DistributedRightsConsumer
    # MUST all agree on Response.PROCEED and identical hierarchy_digest.
    snap_canon = partition_snapshot_for_signing(
        policy_id=policy, generation=10, start=0, end=100,
        relations=r_child_other, ancestor_relations=r_root,
    )
    hier_canon = Hierarchy(
        snap_canon, (d_valid,), fetch=lambda ref: blobs[ref], verify=verify_good,
    )
    req_worker = Request("agent:worker", "edit", (e_child,))
    dec_canon = hier_canon.evaluate(req_worker, now=50, current_digest=hier_canon.digest).decision
    assert dec_canon.outcome == Response.PROCEED

    idx = IncrementalPartitionIndex(policy)
    idx.update(
        generation=10, start=0, end=100,
        relations=[*r_root, *r_child_other], delegations=[d_valid],
        evidence_blobs=blobs, verify=verify_good,
    )
    child_view = idx.partitions["repo:child"]
    assert child_view.hierarchy_digest == hier_canon.digest
    dec_local = child_view.evaluate(req_worker, now=50, verify=verify_good)
    assert dec_local == dec_canon

    fresh = IncrementalPartitionIndex(policy)
    fresh.update(
        generation=10, start=0, end=100,
        relations=[*r_root, *r_child_other], delegations=[d_valid],
        evidence_blobs=blobs, verify=verify_good, force_full_recompute=True,
    )
    dec_reconstructed = fresh.partitions["repo:child"].evaluate(req_worker, now=50, verify=verify_good)
    assert dec_reconstructed == dec_canon

    consumer = DistributedRightsConsumer(
        policy_id=policy,
        expected_generation=10,
        expected_partitions=list(idx.partitions.keys()),
        verify=verify_good,
    )
    for view in idx.partitions.values():
        assert consumer.consume(view.to_envelope(worker_id="w-1")) == ("admitted", ADMIT_OK)
    assert consumer.canonical_state_digest() == idx.canonical_state_digest()
    dist_child_view = consumer.reconstruct_view("repo:child")
    dec_dist = dist_child_view.evaluate(req_worker, now=50, verify=verify_good)
    assert dec_dist == dec_canon

    # 2. Missing verifier fails closed everywhere (admission, evaluation, distributed consumption)
    with pytest.raises(ValueError, match="verify callback"):
        IncrementalPartitionIndex(policy).update(
            generation=10, start=0, end=100,
            relations=[*r_root, *r_child_other], delegations=[d_valid],
            evidence_blobs=blobs, verify=None,
        )
    with pytest.raises(ValueError, match="verify callback"):
        child_view.evaluate(req_worker, now=50, verify=None)
    c_nover = DistributedRightsConsumer(
        policy_id=policy, expected_generation=10, expected_partitions=["repo:child"], verify=None
    )
    assert c_nover.consume(child_view.to_envelope()) == ("invalid_delegation_signature", -1)

    # 3. Invalid signature (wrong signing key or corrupted byte) fails closed
    d_bad_key, d_bad_ref, d_bad_sig = _signed_delegation(
        sign=sign_attacker,
        policy_id=policy, generation=10, start=0, end=100,
        relations=r_child_other, ancestor_relations=r_root,
        participant="agent:worker", intent="edit", parent=e_root, child=e_child,
    )
    with pytest.raises(ValueError):
        IncrementalPartitionIndex(policy).update(
            generation=10, start=0, end=100,
            relations=[*r_root, *r_child_other], delegations=[d_bad_key],
            evidence_blobs={**base_blobs, d_bad_ref: d_bad_sig}, verify=verify_good,
        )
    with pytest.raises(ValueError):
        child_view.evaluate(req_worker, now=50, verify=verify_attacker)

    # 4. Substituted evidence (blob bytes do not hash to edge.evidence) fails closed
    with pytest.raises(ValueError):
        IncrementalPartitionIndex(policy).update(
            generation=10, start=0, end=100,
            relations=[*r_root, *r_child_other], delegations=[d_valid],
            evidence_blobs={**base_blobs, d_ref: b"substituted-bytes"}, verify=verify_good,
        )

    # 5. Fabricated evidence (old `b"bound:" + ref` synthetic stub) fails closed!
    fabricated = b"bound:" + d_ref.encode("utf-8")
    fab_ref = hashlib.sha256(fabricated).hexdigest()
    d_fab = Delegation("agent:worker", "edit", e_root, e_child, Verdict.PASS, fab_ref)
    with pytest.raises(ValueError):
        IncrementalPartitionIndex(policy).update(
            generation=10, start=0, end=100,
            relations=[*r_root, *r_child_other], delegations=[d_fab],
            evidence_blobs={**base_blobs, fab_ref: fabricated}, verify=verify_good,
        )

    # 6. Mismatched principal does NOT gain authority
    req_intruder = Request("agent:intruder", "edit", (e_child,))
    dec_intruder = child_view.evaluate(req_intruder, now=50, verify=verify_good)
    assert dec_intruder.outcome != Response.PROCEED

    # 7. Altered delegation statement (changing intent/verdict/child after signing) fails closed
    d_altered = Delegation("agent:worker", "publish", e_root, e_child, Verdict.PASS, d_ref)
    with pytest.raises(ValueError):
        IncrementalPartitionIndex(policy).update(
            generation=10, start=0, end=100,
            relations=[*r_root, *r_child_other], delegations=[d_altered],
            evidence_blobs=blobs, verify=verify_good,
        )

    # 8. Revoked ancestor fails closed on both local and distributed paths
    idx_rev = IncrementalPartitionIndex(policy)
    idx_rev.update(
        generation=10, start=0, end=100,
        relations=[*r_root, *r_child_other], delegations=[d_valid],
        evidence_blobs=blobs, revoked_refs=["ev-root-right"], verify=verify_good,
    )
    assert idx_rev.partitions["repo:child"].revoked is True
    with pytest.raises(ValueError, match="revoked"):
        idx_rev.partitions["repo:child"].evaluate(req_worker, now=50, verify=verify_good)
    c_rev = DistributedRightsConsumer(
        policy_id=policy, expected_generation=10, expected_partitions=["repo:child"], verify=verify_good
    )
    assert c_rev.consume(idx_rev.partitions["repo:child"].to_envelope()) == ("revoked_rejected", ADMIT_REVOKED)

    # 9. Replayed receipt across generations (gen-10 signature replayed into gen-11) fails closed!
    with pytest.raises(ValueError):
        IncrementalPartitionIndex(policy).update(
            generation=11, start=0, end=100,
            relations=[*r_root, *r_child_other], delegations=[d_valid],
            evidence_blobs=blobs, verify=verify_good,
        )

    # 10. Replayed receipt across boot epochs fails closed!
    d_boot_a, d_ba_ref, d_ba_sig = _signed_delegation(
        sign=sign_good,
        policy_id=policy, generation=10, start=0, end=100,
        relations=r_child_other, ancestor_relations=r_root,
        participant="agent:worker", intent="edit", parent=e_root, child=e_child,
        boot_epoch="boot-A",
    )
    idx_boot = IncrementalPartitionIndex(policy)
    idx_boot.update(
        generation=10, start=0, end=100,
        relations=[*r_root, *r_child_other], delegations=[d_boot_a],
        evidence_blobs={**base_blobs, d_ba_ref: d_ba_sig}, verify=verify_good,
        boot_epoch="boot-A",
    )
    assert idx_boot.partitions["repo:child"].evaluate(
        req_worker, now=50, verify=verify_good, boot_epoch="boot-A"
    ).outcome == Response.PROCEED
    with pytest.raises(ValueError):
        idx_boot.partitions["repo:child"].evaluate(
            req_worker, now=50, verify=verify_good, boot_epoch="boot-B"
        )

    # 11. Invalid scope expansion:
    # (a) changing operation kind (read -> write) rejected structurally by Delegation
    with pytest.raises(ValueError, match="changed operation"):
        Delegation(
            "agent:worker", "edit",
            Effect("repo:root:base", "r1", "read"),
            Effect("repo:child:leaf", "r1", "write"),
            Verdict.PASS, d_ref,
        )
    # (b) delegating from a parent whose right is FAIL cannot grant child PROCEED
    r_root_fail = [
        Relation("agent:worker", "edit", e_root, "right", Verdict.FAIL, "ev-root-fail")
        if r.dimension == "right" else r
        for r in r_root
    ]
    d_from_fail, df_ref, df_sig = _signed_delegation(
        sign=sign_good,
        policy_id=policy, generation=10, start=0, end=100,
        relations=r_child_other, ancestor_relations=r_root_fail,
        participant="agent:worker", intent="edit", parent=e_root, child=e_child,
    )
    idx_exp = IncrementalPartitionIndex(policy)
    idx_exp.update(
        generation=10, start=0, end=100,
        relations=[*r_root_fail, *r_child_other], delegations=[d_from_fail],
        evidence_blobs={**base_blobs, "ev-root-fail": b"f", df_ref: df_sig},
        verify=verify_good,
    )
    assert idx_exp.partitions["repo:child"].evaluate(
        req_worker, now=50, verify=verify_good
    ).outcome == Response.DECLINE

    # 12. Distributed tamper of delegation signature blob fails closed even if producer flags claim verified!
    forged_env = child_view.to_envelope(worker_id="malicious")
    forged_env["evidence_blobs_b64"][d_ref] = base64.b64encode(b"forged" + d_sig[6:]).decode("ascii")
    c_tamper = DistributedRightsConsumer(
        policy_id=policy, expected_generation=10, expected_partitions=["repo:child"], verify=verify_good
    )
    assert c_tamper.consume(forged_env) == ("invalid_delegation_signature", -1)


def test_randomized_incremental_mutations_match_full_reconstruction():
    rng = random.Random(20261224)
    idx = IncrementalPartitionIndex("policy:fuzz", max_rows=8)
    scopes = [f"ws{i}" for i in range(6)]
    rels_map: dict[tuple[str, str], Relation] = {}
    blobs: dict[str, bytes] = {}
    for s in scopes:
        for j in range(3):
            ev = f"ev:{s}:{j}"
            blobs[ev] = f"blob-{s}-{j}-0".encode()
            rels_map[(s, f"f{j}")] = _rel(s, f"f{j}", Verdict.PASS, ev)

    gen = 1
    idx.update(generation=gen, start=0, end=1000, relations=list(rels_map.values()), evidence_blobs=blobs)
    assert idx.verify_against_full_reconstruction(
        generation=gen, start=0, end=1000, relations=list(rels_map.values()), evidence_blobs=blobs
    )

    for step in range(25):
        gen += 1
        op = rng.choice(["edit", "add", "delete", "noop"])
        s = rng.choice(scopes)
        if op == "edit":
            keys = [k for k in rels_map if k[0] == s]
            if keys:
                k = rng.choice(keys)
                ev = rels_map[k].evidence
                blobs[ev] = f"blob-mut-{step}".encode()
        elif op == "add":
            name = f"new{step}"
            ev = f"ev:{s}:{name}"
            blobs[ev] = f"blob-add-{step}".encode()
            rels_map[(s, name)] = _rel(s, name, Verdict.PASS, ev)
        elif op == "delete":
            keys = [k for k in rels_map if k[0] == s]
            if len(keys) > 1:
                del rels_map[rng.choice(keys)]
        stats = idx.update(
            generation=gen, start=0, end=1000, relations=list(rels_map.values()), evidence_blobs=blobs
        )
        if op == "noop":
            assert stats.recomputed_partitions == 0
            assert stats.reused_partitions == stats.total_partitions
        assert all(v.row_count <= 8 for v in idx.partitions.values())
        assert idx.verify_against_full_reconstruction(
            generation=gen, start=0, end=1000, relations=list(rels_map.values()), evidence_blobs=blobs
        )


def test_distributed_rights_consumer_adversarial_and_canonical_parity():
    idx = IncrementalPartitionIndex("policy:dist")
    rels = [_rel(f"svc{i}", "main", Verdict.PASS, f"ev-{i}") for i in range(4)]
    blobs = {f"ev-{i}": f"sig-{i}".encode() for i in range(4)}
    idx.update(generation=5, start=0, end=100, relations=rels, evidence_blobs=blobs)

    envelopes = [v.to_envelope(worker_id=f"w-{i}") for i, v in enumerate(idx.partitions.values())]
    consumer = DistributedRightsConsumer(
        policy_id="policy:dist",
        expected_generation=5,
        expected_partitions=list(idx.partitions.keys()),
    )

    # Reordered + duplicate deliveries converge identically to local canonical digest
    for env in reversed(envelopes):
        assert consumer.consume(env) == ("admitted", ADMIT_OK)
        assert consumer.consume(copy.deepcopy(env)) == ("duplicate_idempotent", ADMIT_DUPLICATE)
    assert consumer.duplicates_ignored == len(envelopes)
    assert consumer.completeness() == COMP_COMPLETE
    assert consumer.canonical_state_digest() == idx.canonical_state_digest()

    # Adversarial rejections: stale, future, tampered, revoked
    c_adv = DistributedRightsConsumer(
        policy_id="policy:dist",
        expected_generation=5,
        expected_partitions=list(idx.partitions.keys()),
    )
    stale = copy.deepcopy(envelopes[0])
    stale["generation"] = 4
    stale["partition_digest"] = _compute_partition_digest(
        partition_id=stale["partition_id"],
        policy_id=stale["policy_id"],
        generation=4,
        start=int(stale["start"]),
        end=int(stale["end"]),
        boot_epoch=stale.get("boot_epoch"),
        snapshot_digest=stale.get("snapshot_digest"),
        supersedes_hex=str(stale.get("supersedes_hex", "00" * 32)),
        authority_engine=str(stale.get("authority_engine", "native-mncs-embed")),
        input_digest=stale["input_digest"],
        dependency_digest=stale["dependency_digest"],
        relations=tuple(_relation_from_wire(r) for r in stale["relations"]),
        ancestor_relations=tuple(_relation_from_wire(r) for r in stale["ancestor_relations"]),
        delegations=tuple(_delegation_from_wire(d) for d in stale["delegations"]),
        evidence_complete=True,
        delegations_verified=True,
        revoked=False,
        superseded=False,
        hierarchy_digest=stale.get("hierarchy_digest"),
    )
    assert c_adv.consume(stale) == ("stale", ADMIT_STALE)

    tampered = copy.deepcopy(envelopes[0])
    tampered["partition_digest"] = "sha256:" + "0" * 64
    assert c_adv.consume(tampered) == ("tampered", -1)

    revoked_env = copy.deepcopy(envelopes[1])
    revoked_env["revoked"] = True
    revoked_env["partition_digest"] = _compute_partition_digest(
        partition_id=revoked_env["partition_id"],
        policy_id=revoked_env["policy_id"],
        generation=5,
        start=int(revoked_env["start"]),
        end=int(revoked_env["end"]),
        boot_epoch=revoked_env.get("boot_epoch"),
        snapshot_digest=revoked_env.get("snapshot_digest"),
        supersedes_hex=str(revoked_env.get("supersedes_hex", "00" * 32)),
        authority_engine=str(revoked_env.get("authority_engine", "native-mncs-embed")),
        input_digest=revoked_env["input_digest"],
        dependency_digest=revoked_env["dependency_digest"],
        relations=tuple(_relation_from_wire(r) for r in revoked_env["relations"]),
        ancestor_relations=tuple(_relation_from_wire(r) for r in revoked_env["ancestor_relations"]),
        delegations=tuple(_delegation_from_wire(d) for d in revoked_env["delegations"]),
        evidence_complete=True,
        delegations_verified=True,
        revoked=True,
        superseded=False,
        hierarchy_digest=revoked_env.get("hierarchy_digest"),
    )
    assert c_adv.consume(revoked_env) == ("revoked_rejected", ADMIT_REVOKED)


def test_store_and_index_live_wire_interop_from_partition_views(tmp_path):
    store_py = Path("/home/epi13/Documents/Projects/mncs-store/python")
    index_py = Path("/home/epi13/Documents/Projects/mncs-index/runner")
    if not (store_py.is_dir() and index_py.is_dir()):
        pytest.skip("mncs-store or mncs-index checkout unavailable")
    for p in (str(store_py), str(index_py)):
        if p not in sys.path:
            sys.path.insert(0, p)

    from mncs_index.store_feed import DerivedStoreIndex
    from mncs_store import EmbeddedStore

    idx = IncrementalPartitionIndex("policy:interop")
    rels = [_rel("alpha", "a", Verdict.PASS, "ev-a"), _rel("beta", "b", Verdict.PASS, "ev-b")]
    blobs = {"ev-a": b"sig-a", "ev-b": b"sig-b"}
    idx.update(generation=1, start=0, end=100, relations=rels, evidence_blobs=blobs)

    store = EmbeddedStore(tmp_path / "store")
    derived = DerivedStoreIndex()
    try:
        for pid, view in sorted(idx.partitions.items()):
            gen = store.current_generation
            target_gen = gen + 1
            store_rels = []
            for raw in view.mr_v2_records:
                stamped = raw[:60] + target_gen.to_bytes(8, "big") + raw[68:]
                store_rels.append(stamped)
            store.put_bound_object(
                domain_schema=b"mncs.rights.partition/1",
                domain_identity=pid.encode("utf-8"),
                descriptor=b"partition",
                payload=json.dumps(view.to_envelope()).encode("utf-8"),
                relations=store_rels,
                expected_generation=gen,
            )
            store.put_projection_state(
                projection=view.projection_id,
                canonical_generation=target_gen,
                observed_generation=target_gen,
                verification=1,
                status=0,
                evidence=hashlib.sha256(view.partition_digest.encode()).digest(),
                expected_generation=target_gen,
            )
        applied = derived.sync_from_embedded_store(store)
        assert applied == store.current_generation
        pq = derived.query_projections()
        assert pq.complete is True
        assert len(pq.projections) == 2
        assert all(p.is_current for p in pq.projections)
        rq = derived.query_relations()
        assert rq.complete is True
        assert len(rq.relations) == 2
    finally:
        store.close()


def test_retained_native_index_serve_avoids_subprocess_storm():
    vm_path = _vm_bin()
    if vm_path is None:
        pytest.skip("mncs-vm release binary unavailable")
    ni = NativeIndex(vm_path)
    try:
        t0 = time.perf_counter()
        for i in range(10):
            r = _rel("perf", f"item-{i}", Verdict.PASS, f"ev-{i}")
            assert ni.intern((r,)) == (1,)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert ni.process_spawns == 1
        assert ni.serve_calls == 10
        assert elapsed_ms < 500.0, f"retained serve took {elapsed_ms:.2f} ms for 10 uncached calls"
    finally:
        ni.close()
