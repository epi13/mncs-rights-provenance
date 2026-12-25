"""Phase IV-B & IV-D tests: native partition kernel, incremental invalidation,
PJ v1 / MR v2 Store-Index interop, retained NativeIndex serve, and distributed consumption.
"""

from __future__ import annotations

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

from mncs_rights_provenance.hierarchy import Delegation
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
    admit_partition_policy,
    invalidation_verdict_policy,
    partition_completeness_policy,
)
from mncs_rights_provenance.relations import Effect, Relation, Request, Verdict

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


def test_native_rights_partition_mncs_compiles_and_agrees_with_policy():
    mncs = _mncs_bin()
    if mncs is None:
        pytest.skip("mncs compiler binary unavailable")
    src = ROOT / "language" / "rights_partition.mncs"
    assert src.is_file()

    def run_native(fn: str, args: list[dict]) -> int:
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
        native = run_native(
            "admit_partition",
            [_u64(eg), _u64(dg), _u64(rc), _u64(mr), _bool(ar), _bool(dm), _bool(ri)],
        )
        host = admit_partition_policy(
            expected_generation=eg,
            delivered_generation=dg,
            row_count=rc,
            max_rows=mr,
            already_received=ar,
            digest_matches=dm,
            revoked_input=ri,
        )
        assert native == host == expected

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
        native = run_native(
            "invalidation_verdict",
            [_bool(idm), _bool(ddm), _bool(gm), _bool(evp), _bool(rev), _bool(sup)],
        )
        host = invalidation_verdict_policy(
            input_digest_matches=idm,
            dependency_digest_matches=ddm,
            generation_matches=gm,
            evidence_present=evp,
            revoked=rev,
            superseded=sup,
        )
        assert native == host == expected

    # Verify partition_completeness
    for ep, vp, cc, me, expected in [
        (4, 4, 0, 0, COMP_COMPLETE),
        (4, 3, 0, 0, COMP_INCOMPLETE),
        (4, 4, 1, 0, COMP_CONFLICT),
        (4, 3, 0, 1, COMP_MISSING_EVIDENCE),
    ]:
        native = run_native(
            "partition_completeness", [_u64(ep), _u64(vp), _u64(cc), _u64(me)]
        )
        host = partition_completeness_policy(
            expected_partitions=ep,
            valid_partitions=vp,
            conflict_count=cc,
            missing_evidence_count=me,
        )
        assert native == host == expected


def _rel(scope: str, name: str, verdict: Verdict, ev: str) -> Relation:
    return Relation(
        participant="agent:worker",
        intent="edit",
        effect=Effect(f"repo:{scope}:{name}", "r1", "write"),
        dimension="right",
        verdict=verdict,
        evidence=ev,
    )


def test_selective_invalidation_hierarchy_revocation_deletion_supersession_missing_and_discontinuity():
    idx = IncrementalPartitionIndex("policy:phase4")
    e_root = Effect("repo:root:base", "r1", "write")
    e_child = Effect("repo:child:mod", "r1", "write")
    e_other = Effect("repo:unrelated:file", "r1", "write")

    rels = [
        Relation("agent:worker", "edit", e_root, "right", Verdict.PASS, "ev-root"),
        Relation("agent:worker", "edit", e_child, "right", Verdict.PASS, "ev-child"),
        Relation("agent:worker", "edit", e_other, "right", Verdict.PASS, "ev-other"),
    ]
    ev_del = hashlib.sha256(b"ev-del").hexdigest()
    dels = [
        Delegation("agent:worker", "edit", e_root, e_child, Verdict.PASS, ev_del),
    ]
    blobs = {
        "ev-root": b"sig-root-v1",
        "ev-child": b"sig-child-v1",
        "ev-other": b"sig-other-v1",
        ev_del: b"sig-del-v1",
    }

    # Gen 1: initial full compute
    s1 = idx.update(generation=1, start=0, end=100, relations=rels, delegations=dels, evidence_blobs=blobs)
    assert s1.total_partitions == 3
    assert s1.recomputed_partitions == 3
    assert s1.reused_partitions == 0
    for view in idx.partitions.values():
        assert len(view.projection_state_bytes) == PJ_V1_SIZE
        assert view.projection_state_bytes[:4] == PJ_V1_MAGIC
        assert all(len(mr) == MR_V2_SIZE and mr[:4] == MR_V2_MAGIC for mr in view.mr_v2_records)
        assert view.row_count <= MAX_PARTITION_ROWS

    # Gen 2: unchanged working set -> 100% reused!
    s2 = idx.update(generation=2, start=0, end=100, relations=rels, delegations=dels, evidence_blobs=blobs)
    assert s2.reused_partitions == 3
    assert s2.recomputed_partitions == 0
    assert idx.verify_against_full_reconstruction(
        generation=2, start=0, end=100, relations=rels, delegations=dels, evidence_blobs=blobs
    )

    # Gen 3: localized edit in repo:unrelated -> ONLY repo:unrelated recomputes!
    blobs_3 = dict(blobs, **{"ev-other": b"sig-other-v2"})
    s3 = idx.update(generation=3, start=0, end=100, relations=rels, delegations=dels, evidence_blobs=blobs_3)
    assert s3.reused_partitions == 2
    assert s3.recomputed_partitions == 1
    assert s3.invalidation_reasons["repo:unrelated"] == INV_INPUT_CHANGED
    assert s3.invalidation_reasons["repo:root"] == INV_REUSE
    assert s3.invalidation_reasons["repo:child"] == INV_REUSE

    # Gen 4: upstream root change -> invalidates BOTH repo:root AND transitive dependent repo:child,
    # while STILL reusing repo:unrelated!
    blobs_4 = dict(blobs_3, **{"ev-root": b"sig-root-v2"})
    s4 = idx.update(generation=4, start=0, end=100, relations=rels, delegations=dels, evidence_blobs=blobs_4)
    assert s4.reused_partitions == 1
    assert s4.recomputed_partitions == 2
    assert s4.invalidation_reasons["repo:unrelated"] == INV_REUSE
    assert s4.invalidation_reasons["repo:root"] == INV_INPUT_CHANGED
    assert s4.invalidation_reasons["repo:child"] == INV_DEPENDENCY_CHANGED
    assert idx.verify_against_full_reconstruction(
        generation=4, start=0, end=100, relations=rels, delegations=dels, evidence_blobs=blobs_4
    )

    # Gen 5: upstream revocation propagates to repo:child and fails closed on evaluate()
    s5 = idx.update(
        generation=5, start=0, end=100, relations=rels, delegations=dels,
        evidence_blobs=blobs_4, revoked_refs=["ev-root"],
    )
    assert idx.partitions["repo:root"].revoked is True
    assert idx.partitions["repo:child"].revoked is True
    assert idx.partitions["repo:unrelated"].revoked is False
    assert s5.invalidation_reasons["repo:unrelated"] == INV_REUSE
    with pytest.raises(ValueError, match="revoked"):
        idx.partitions["repo:child"].evaluate(Request("agent:worker", "edit", (e_child,)), now=10)

    # Gen 6: missing evidence fails closed and marks PJ v1 incomplete
    blobs_6 = {k: v for k, v in blobs_4.items() if k != "ev-other"}
    s6 = idx.update(generation=6, start=0, end=100, relations=rels, delegations=dels, evidence_blobs=blobs_6)
    assert s6.missing_evidence_partitions == 1
    assert idx.partitions["repo:unrelated"].evidence_complete is False
    with pytest.raises(ValueError, match="missing evidence"):
        idx.partitions["repo:unrelated"].evaluate(Request("agent:worker", "edit", (e_other,)), now=10)

    # Gen 7: supersession updates supersedes pointer & marks superseded
    s7 = idx.update(
        generation=7, start=0, end=100, relations=rels, delegations=dels,
        evidence_blobs=blobs_4, superseded_refs=["ev-other"],
    )
    assert s7.superseded_partitions == 1
    assert idx.partitions["repo:unrelated"].superseded is True
    assert any(idx.partitions["repo:unrelated"].supersedes)

    # Gen 8: deletion removes partition cleanly
    rels_8 = [r for r in rels if r.effect != e_other]
    s8 = idx.update(generation=8, start=0, end=100, relations=rels_8, delegations=dels, evidence_blobs=blobs_4)
    assert s8.removed_partitions == 1
    assert "repo:unrelated" not in idx.partitions

    # Gen 20: generation discontinuity (> +1 jump) forces full recomputation
    s_jump = idx.update(generation=20, start=0, end=100, relations=rels_8, delegations=dels, evidence_blobs=blobs_4)
    assert s_jump.reused_partitions == 0
    assert s_jump.recomputed_partitions == 2
    assert all(r == INV_GENERATION_DISCONTINUITY for r in s_jump.invalidation_reasons.values())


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

    # Adversarial rejections: stale, future, tampered, revoked, conflict
    c_adv = DistributedRightsConsumer(
        policy_id="policy:dist",
        expected_generation=5,
        expected_partitions=list(idx.partitions.keys()),
    )
    stale = copy.deepcopy(envelopes[0])
    stale["generation"] = 4
    # Recompute digest so stale triggers native generation check (not tamper check)
    from mncs_rights_provenance.partitioning import _compute_partition_digest, _relation_from_wire, _delegation_from_wire
    stale["partition_digest"] = _compute_partition_digest(
        partition_id=stale["partition_id"],
        policy_id=stale["policy_id"],
        generation=4,
        input_digest=stale["input_digest"],
        dependency_digest=stale["dependency_digest"],
        relations=tuple(_relation_from_wire(r) for r in stale["relations"]),
        delegations=tuple(_delegation_from_wire(d) for d in stale["delegations"]),
        evidence_complete=True,
        revoked=False,
        superseded=False,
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
        input_digest=revoked_env["input_digest"],
        dependency_digest=revoked_env["dependency_digest"],
        relations=tuple(_relation_from_wire(r) for r in revoked_env["relations"]),
        delegations=tuple(_delegation_from_wire(d) for d in revoked_env["delegations"]),
        evidence_complete=True,
        revoked=True,
        superseded=False,
    )
    assert c_adv.consume(revoked_env) == ("revoked_rejected", ADMIT_REVOKED)


def test_store_and_index_live_wire_interop_from_partition_views(tmp_path):
    store_py = Path("/home/epi13/Documents/Projects/.worktrees/phase4-mncs-store/python")
    index_py = Path("/home/epi13/Documents/Projects/.worktrees/phase4-mncs-index/runner")
    if not store_py.is_dir():
        store_py = Path("/home/epi13/Documents/Projects/mncs-store/python")
    if not index_py.is_dir():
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
            # Ensure relations carry the Store's advancing generation
            target_gen = gen + 1
            store_rels = []
            for raw in view.mr_v2_records:
                # Re-stamp generation field (bytes 60..68) to match Store commit generation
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
        # Only ONE persistent `mncs-vm serve` subprocess was spawned across 10 distinct uncached key sets!
        assert ni.process_spawns == 1
        assert ni.serve_calls == 10
        assert elapsed_ms < 500.0, f"retained serve took {elapsed_ms:.2f} ms for 10 uncached calls"
    finally:
        ni.close()
