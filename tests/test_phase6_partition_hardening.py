"""Phase VI-0 / VI-E hardening tests for partitioning & zero-config native resolution."""

from __future__ import annotations

import base64
import copy
import hashlib
import os
from pathlib import Path
from unittest import mock

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mncs_rights_provenance import license_action_runtime
from mncs_rights_provenance.hierarchy import Delegation
from mncs_rights_provenance.partitioning import (
    DistributedRightsConsumer,
    IncrementalPartitionIndex,
    PJ_V1_MAGIC,
    _compute_partition_digest,
    _delegation_from_wire,
    _relation_from_wire,
    partition_snapshot_for_signing,
)
from mncs_rights_provenance.relations import Effect, Relation, Verdict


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


def _rel(participant: str, resource: str, ev_ref: str, *, intent: str = "write") -> Relation:
    return Relation(
        participant=participant,
        intent=intent,
        effect=Effect(resource=resource, revision="rev1", kind="file"),
        dimension="right",
        verdict=Verdict.PASS,
        evidence=ev_ref,
    )


def _signed_delegation(
    sign,
    policy_id: str,
    generation: int,
    start: int,
    end: int,
    parent_rel: Relation,
    child_resource: str,
    *,
    ancestor_relations=None,
) -> tuple[Delegation, str, bytes]:
    placeholder = Delegation(
        participant=parent_rel.participant,
        intent=parent_rel.intent,
        parent=parent_rel.effect,
        child=Effect(resource=child_resource, revision="rev1", kind="file"),
        verdict=Verdict.PASS,
        evidence="0" * 64,
    )
    snap = partition_snapshot_for_signing(
        policy_id=policy_id,
        generation=generation,
        start=start,
        end=end,
        relations=(),
        ancestor_relations=tuple(ancestor_relations) if ancestor_relations is not None else (parent_rel,),
    )
    ref, sig = sign(placeholder.statement(snap.digest))
    d = Delegation(
        participant=parent_rel.participant,
        intent=parent_rel.intent,
        parent=parent_rel.effect,
        child=Effect(resource=child_resource, revision="rev1", kind="file"),
        verdict=Verdict.PASS,
        evidence=ref,
    )
    return d, ref, sig


def _recompute_env_digest(env: dict) -> str:
    rels = [_relation_from_wire(r) for r in env["relations"]]
    anc = [_relation_from_wire(r) for r in env["ancestor_relations"]]
    dels = [_delegation_from_wire(d) for d in env["delegations"]]
    return _compute_partition_digest(
        partition_id=env["partition_id"],
        policy_id=env["policy_id"],
        generation=int(env["generation"]),
        start=int(env["start"]),
        end=int(env["end"]),
        boot_epoch=env.get("boot_epoch"),
        snapshot_digest=env.get("snapshot_digest"),
        supersedes_hex=str(env.get("supersedes_hex", "00" * 32)),
        authority_engine=str(env.get("authority_engine", "native-mncs-embed")),
        input_digest=env["input_digest"],
        dependency_digest=env["dependency_digest"],
        relations=rels,
        ancestor_relations=anc,
        delegations=dels,
        evidence_complete=bool(env["evidence_complete"]),
        delegations_verified=bool(env["delegations_verified"]),
        revoked=bool(env["revoked"]),
        superseded=bool(env["superseded"]),
        hierarchy_digest=env.get("hierarchy_digest"),
    )


def test_boot_epoch_mismatch_and_digest_binds_all_header_fields() -> None:
    sign, verify = _make_ed25519_signer()
    ev_ref, ev_sig = sign(b"root-evidence")
    parent_rel = _rel("agent:p1", "repo/root/a", ev_ref)
    idx = IncrementalPartitionIndex("pol-p6")
    idx.update(
        generation=1,
        start=0,
        end=100,
        relations=[parent_rel],
        evidence_blobs={ev_ref: ev_sig},
        verify=verify,
        boot_epoch="boot-alpha",
    )
    pid = next(iter(idx.partitions))
    env = idx.partitions[pid].to_envelope(worker_id="w1")

    # Wire boot_epoch mismatch rejected by consumer
    consumer = DistributedRightsConsumer(
        policy_id="pol-p6",
        expected_generation=1,
        expected_partitions=[pid],
        verify=verify,
        boot_epoch="boot-beta",
    )
    reason, code = consumer.consume(env)
    assert reason == "boot_epoch_mismatch"
    assert code == -1

    # Tampering any header field invalidates partition_digest even without recomputing
    ok_consumer = DistributedRightsConsumer(
        policy_id="pol-p6",
        expected_generation=1,
        expected_partitions=[pid],
        verify=verify,
        boot_epoch="boot-alpha",
    )
    for field, bad_val in [
        ("start", 1),
        ("end", 99),
        ("boot_epoch", "boot-evil"),
        ("snapshot_digest", "0" * 64),
        ("supersedes_hex", "ff" * 32),
        ("authority_engine", "spoofed-python"),
    ]:
        tampered = copy.deepcopy(env)
        tampered[field] = bad_val
        r, _ = ok_consumer.consume(tampered)
        assert r == "tampered", f"tampering {field} was not caught: {r}"


def test_reconstruct_view_re_verifies_hierarchy_digest() -> None:
    sign, verify = _make_ed25519_signer()
    root_ref, root_sig = sign(b"root-ok")
    parent_rel = _rel("agent:alice", "repo:wsA:root", root_ref)
    child_del, del_ref, del_sig = _signed_delegation(
        sign, "pol-reconstruct", 1, 0, 50, parent_rel, "repo:wsB:child"
    )
    idx = IncrementalPartitionIndex("pol-reconstruct")
    idx.update(
        generation=1,
        start=0,
        end=50,
        relations=[parent_rel],
        delegations=[child_del],
        evidence_blobs={root_ref: root_sig, del_ref: del_sig},
        verify=verify,
    )
    child_pid = next(pid for pid in idx.partitions if idx.partitions[pid].delegations)
    env = idx.partitions[child_pid].to_envelope(worker_id="w1")

    consumer = DistributedRightsConsumer(
        policy_id="pol-reconstruct",
        expected_generation=1,
        expected_partitions=[child_pid],
        verify=verify,
    )
    assert consumer.consume(env) == ("admitted", 0)
    rebuilt = consumer.reconstruct_view(child_pid)
    assert rebuilt.delegations_verified is True

    # Corrupt stored hierarchy_digest post-admission and confirm reconstruct_view rejects it
    consumer._admitted[child_pid]["hierarchy_digest"] = "deadbeef" * 8
    with pytest.raises(ValueError, match="hierarchy digest mismatch"):
        consumer.reconstruct_view(child_pid)

    # Corrupt signature bytes post-admission and confirm reconstruct_view rejects it
    consumer._admitted[child_pid]["hierarchy_digest"] = env["hierarchy_digest"]
    bad_sig = bytearray(del_sig)
    bad_sig[0] ^= 0xFF
    consumer._admitted[child_pid]["evidence_blobs_b64"][del_ref] = base64.b64encode(
        bytes(bad_sig)
    ).decode("ascii")
    with pytest.raises(ValueError):
        consumer.reconstruct_view(child_pid)


def test_sharded_upstream_revocation_and_non_self_referential_supersedes() -> None:
    sign, verify = _make_ed25519_signer()
    ev_ref, ev_sig = sign(b"parent-shard")
    parent_rels = [
        _rel("agent:alice", f"repo:wsParent:item{i}", ev_ref)
        for i in range(4)
    ]
    child_del, del_ref, del_sig = _signed_delegation(
        sign,
        "pol-shard",
        1,
        0,
        100,
        parent_rels[0],
        "repo:wsChild:leaf",
        ancestor_relations=parent_rels,
    )

    idx = IncrementalPartitionIndex("pol-shard", max_rows=2)
    idx.update(
        generation=1,
        start=0,
        end=100,
        relations=parent_rels,
        delegations=[child_del],
        evidence_blobs={ev_ref: ev_sig, del_ref: del_sig},
        verify=verify,
    )
    # Upstream wsParent is sharded into repo:wsParent#0000 and repo:wsParent#0001
    assert any(pid.startswith("repo:wsParent#") for pid in idx.partitions)
    child_pid = next(pid for pid in idx.partitions if "wsChild" in pid)
    assert any(d.startswith("repo:wsParent#") for d in idx.partitions[child_pid].dependency_identities)

    # Now revoke parent evidence at gen 2 and ensure child partition is revoked too
    stats = idx.update(
        generation=2,
        start=0,
        end=100,
        relations=parent_rels,
        delegations=[child_del],
        evidence_blobs={ev_ref: ev_sig, del_ref: del_sig},
        revoked_refs=[ev_ref],
        verify=verify,
    )
    assert stats.revoked_partitions >= 2
    assert idx.partitions[child_pid].revoked is True

    # Verify PJ v1 supersedes is never self-referential across updates
    pv = idx.partitions[child_pid]
    assert pv.projection_state_bytes.startswith(PJ_V1_MAGIC)
    assert pv.supersedes != pv.projection_id


def test_verify_observations_toggle_forces_recompute() -> None:
    sign, verify = _make_ed25519_signer()
    ev_ref, ev_sig = sign(b"not-a-valid-observation-sig")
    rel = _rel("agent:alice", "wsObs/file1", ev_ref)
    idx = IncrementalPartitionIndex("pol-obs")
    idx.update(
        generation=1,
        start=0,
        end=100,
        relations=[rel],
        evidence_blobs={ev_ref: ev_sig},
        verify=verify,
        verify_observations=False,
    )
    # Switching verify_observations False -> True on identical inputs MUST NOT silently reuse!
    with pytest.raises(ValueError):
        idx.update(
            generation=2,
            start=0,
            end=100,
            relations=[rel],
            evidence_blobs={ev_ref: ev_sig},
            verify=verify,
            verify_observations=True,
        )


def test_zero_config_license_action_runtime_resolves_sibling_mncs() -> None:
    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("MNCS_BIN", None)
        os.environ.pop("MNCS", None)
        exe, identity = license_action_runtime._selected_binary()
    assert exe is not None
    assert identity is not None
    assert Path(exe).is_file()
    assert Path(exe).name == "mncs"
