import json
import runpy
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from mncs_rights_provenance import _gen8_hierarchy
from mncs_rights_provenance.authority import actor_ref_from_dict
from mncs_rights_provenance.hierarchy import Delegation, Hierarchy, identity, process_identity
from mncs_rights_provenance.relations import DIMENSIONS, Effect, Relation, Request, Response, Snapshot, Verdict

ROOT = Path(__file__).resolve().parents[1]
P, F, U = Verdict
ACTOR = process_identity(42, "boot1-901")
A, B, C = [Effect(name, "v1", "inspect") for name in ("repo:r", "image:i", "service:s")]
Q = Request(ACTOR, "audit", (C,))


def rows(effect, **changes):
    return tuple(Relation(ACTOR, "audit", effect, dim, changes.get(dim, P), effect.resource + dim)
                 for dim in DIMENSIONS if changes.get(dim, P) is not None)


def base(*extra):
    return Snapshot("provider", 5, 10, 20, rows(A) + rows(B, right=None) + rows(C, right=None) + extra)


def signed(s, parent, child, verdict=P):
    edge = Delegation(ACTOR, "audit", parent, child, verdict, "0"*64)
    return replace(edge, evidence=sha256(edge.statement(s.digest)).hexdigest())


def graph(s, links=((A, B), (B, C))):
    edges = tuple(signed(s, *link) for link in links)
    # Test fixture only. Production providers independently authorize the statement.
    store = {edge.evidence: edge.statement(s.digest) for edge in edges}
    return Hierarchy(s, edges, fetch=store.__getitem__, verify=lambda msg, data: msg == data)


def query(h, q=Q, now=10):
    return h.evaluate(q, now=now, current_digest=h.digest)


def test_binding_and_corpus():
    c = ROOT / "language/corpora/hierarchy-corpus.json"
    assert runpy.run_path(str(ROOT / "language/tools/gen_hierarchy_corpus.py"))["build"]() == json.loads(c.read_text())
    receipt = json.loads((ROOT / "evidence/gen8-hierarchy-qualification.json").read_text())
    module = receipt["modules"]["hierarchy"]
    assert sha256(c.read_bytes()).hexdigest() == module["corpus_sha256"]
    assert sha256((ROOT / "language/rights_hierarchy.mncs").read_bytes()).hexdigest() == module["source_sha256"]
    assert sha256(Path(_gen8_hierarchy.__file__).read_bytes()).hexdigest() == receipt["tables_sha256"]
    assert module["functions"]["delegated_right"]["cases"] == 36


def test_explicit_chain_only():
    s = base()
    assert s.evaluate(Q, now=10, current_digest=s.digest).eligible == U
    assert query(graph(s, ())).decision.eligible == U
    h = graph(s)
    assert graph(s, ((B, C), (A, B))).digest == h.digest
    result = query(h)
    assert result.decision.outcome == Response.PROCEED
    assert [e.parent for e in result.traces[0].edges] == [B, A]
    assert all(e.evidence in result.decision.findings[0].evidence for e in result.traces[0].edges)
    assert result.traces[0].observations[0].verdict == U
    assert query(graph(s, ((B, C),))).traces[0].problems == ("missing-root-right",)


@pytest.mark.parametrize("effect", [A, B, C])
@pytest.mark.parametrize("dim", DIMENSIONS[:-1])
@pytest.mark.parametrize("verdict", [U, F])
def test_every_restriction_survives(effect, dim, verdict):
    h = graph(base(Relation(ACTOR, "audit", effect, dim, verdict, "restriction")))
    assert query(h).decision.eligible == verdict


def test_atomic_and_independent_coordination():
    s = base(Relation(ACTOR, "audit", A, "coordination", F, "busy"))
    h = graph(s)
    assert query(h).decision.outcome == Response.PROCEED
    both = query(h, replace(Q, effects=(C, A))).decision
    assert both.eligible == P and both.outcome == Response.COORDINATE
    assert len(both.findings) == 14
    assert query(h, replace(Q, effects=(C, replace(A, revision="v2")))).decision.eligible == U


def test_scope_and_freshness():
    h = graph(base())
    for req in (replace(Q, participant=process_identity(42, "boot2-901")),
                replace(Q, intent="alter"), replace(Q, effects=(replace(C, revision="v2"),)),
                replace(Q, effects=(replace(C, resource="service:s:child"),))):
        assert query(h, req).decision.eligible == U
    for now in (9, 20):
        assert query(h, now=now).decision.eligible == U
    assert h.evaluate(Q, now=11, current_digest=h.base.digest).decision.eligible == U
    for value in ("process:42", "process:0:x", "process:042:x", "process:42:*"):
        with pytest.raises(ValueError):
            query(h, replace(Q, participant=value))


def test_ambiguous_cycle_and_edge_conflict():
    s = base()
    for links, problem in [(((A, C), (B, C)), "ambiguous-parent"),
                           (((C, B), (B, C)), "cycle")]:
        result = query(graph(s, links))
        assert result.decision.eligible == U and problem in result.traces[0].problems
    assert query(graph(s, ((A, C), (A, C, F)))).decision.eligible == F
    assert query(graph(s, ((A, C, U),))).decision.eligible == U


def test_verification_binds_complete_edge_and_snapshot():
    s = base()
    e = signed(s, A, C)
    data = e.statement(s.digest)
    for bad in (replace(e, child=B), replace(e, verdict=F), replace(e, evidence="0"*64)):
        with pytest.raises(ValueError):
            Hierarchy(s, (bad,), fetch=lambda _: data, verify=lambda msg, raw: msg == raw)
    with pytest.raises(ValueError):
        Hierarchy(base(Relation(ACTOR, "audit", A, "right", U, "new")), (e,),
                  fetch=lambda _: data, verify=lambda msg, raw: msg == raw)
    with pytest.raises(ValueError):
        replace(e, child=replace(C, kind="delete"))


def test_depth_bound():
    nodes = [A] + [replace(C, resource=identity("service", str(i))) for i in range(65)]
    s = Snapshot("p", 1, 10, 20, rows(A) + tuple(r for n in nodes[1:] for r in rows(n, right=None)))
    h = graph(s, zip(nodes, nodes[1:]))
    assert query(h, replace(Q, effects=(nodes[64],))).decision.eligible == P
    last = query(h, replace(Q, effects=(nodes[65],)))
    assert last.decision.eligible == U and last.traces[0].problems == ("depth-limit",)


def test_os_lineage_vocabulary():
    defs = json.loads((ROOT / "schemas/v0.4/lineage-record.schema.json").read_text())["$defs"]
    for name in ("daemon", "process", "init", "machine", "package_manager"):
        ref = actor_ref_from_dict({"type": name, "participant_ref": ACTOR})
        assert ref.actor_type == name
        Draft202012Validator(defs["actor_ref"]).validate(ref.to_dict())
    for name in ("image", "boot-generation", "package"):
        Draft202012Validator(defs["artifact_ref"]).validate({"id": identity(name, "r1"), "class": name})


@pytest.mark.parametrize("case", json.loads(
    (ROOT / "conformance/phase-1-operational-scenarios.json").read_text()
)["scenarios"], ids=lambda case: case["id"])
def test_exact_scenario_without_delegation(case):
    effects = tuple(Effect(**e) for e in case["effects"])
    request = Request(case["participant"], case["intent"], effects)
    facts = tuple(Relation(request.participant, request.intent, e, dim,
                           Verdict(case["dimensions"][dim]), "ev:" + dim)
                  for e in effects for dim in DIMENSIONS)
    h = graph(Snapshot("p", 1, 10, 20, facts), ())
    if request.participant == "process:alpine-installer":
        # The legacy label does not identify a process incarnation.
        with pytest.raises(ValueError):
            query(h, request)
        request = replace(request, participant=process_identity(701, "boot1-installer"))
        rebound = tuple(replace(row, participant=request.participant) for row in facts)
        h = graph(Snapshot("p", 1, 10, 20, rebound), ())
    digest = h.digest if case["snapshot_fresh"] else "0"*64
    actual = h.evaluate(request, now=11, current_digest=digest).decision
    assert actual.eligible.value == case["expected_eligibility"]
    assert actual.outcome.value == case["expected_outcome"]


def test_native_route_equivalence():
    import os
    from mncs_rights_provenance.native_index import NativeIndex

    path = Path(os.getenv("MNCS_VM_BIN", ROOT.parent / "mncs-vm/target/release/mncs-vm"))
    if not path.is_file():
        pytest.skip("native VM not installed")
    vm = NativeIndex(path)

    def compare(h, req, now=10):
        actual = h.evaluate(req, now=now, current_digest=h.digest, native_index=vm)
        assert actual == query(h, req, now)

    s = base()
    for links in ((), ((A, B), (B, C)), ((A, C), (B, C)), ((B, C), (C, B)),
                  ((B, C),), ((C, C),), ((A, C), (A, C, F)), ((A, B), (B, C, U))):
        compare(graph(s, links), replace(Q, effects=(A, B, C)))
    compare(graph(s), Q, 20)
    compare(graph(s), replace(Q, participant=process_identity(42, "other-boot")))
    compare(graph(s), replace(Q, intent="other-intent"))
    nodes = [A] + [replace(C, resource=identity("service", str(i))) for i in range(65)]
    s = Snapshot("p", 1, 10, 20, rows(A) + tuple(r for n in nodes[1:] for r in rows(n, right=None)))
    h = graph(s, zip(nodes, nodes[1:]))
    compare(h, replace(Q, effects=tuple(nodes[-5:])))
    many = graph(s, ((A, replace(C, revision=str(i))) for i in range(129)))
    with pytest.raises(ValueError, match="128 edges"):
        many.evaluate(Q, now=10, current_digest=many.digest, native_index=vm)


def test_native_route_reuse_never_caches_authority(monkeypatch):
    import os
    from mncs_rights_provenance.native_index import NativeIndex

    path = Path(os.getenv("MNCS_VM_BIN", ROOT.parent / "mncs-vm/target/release/mncs-vm"))
    if not path.is_file():
        pytest.skip("native VM not installed")
    vm = NativeIndex(path)
    run = vm._run
    calls = []

    def counted(fn, inputs):
        calls.append(fn)
        return run(fn, inputs)

    monkeypatch.setattr(vm, "_run", counted)
    h = graph(base())
    assert h.evaluate(Q, now=10, current_digest=h.digest, native_index=vm).decision.eligible == P
    assert h.evaluate(Q, now=20, current_digest=h.digest, native_index=vm).decision.eligible == U
    assert h.evaluate(Q, now=11, current_digest="0"*64, native_index=vm).decision.eligible == U
    assert calls == ["walk"]
    revoked = graph(base(), ((A, B), (B, C, F)))
    assert revoked.evaluate(Q, now=11, current_digest=revoked.digest, native_index=vm).decision.eligible == F
    assert calls == ["walk", "walk"]
