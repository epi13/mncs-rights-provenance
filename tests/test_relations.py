import json
import runpy
from dataclasses import replace
from itertools import product
from pathlib import Path

import pytest

from mncs_rights_provenance import relations as r

ROOT = Path(__file__).resolve().parents[1]
P, F, U = r.Verdict
E = r.Effect("compiler", "r1", "transform")
Q = r.Request("a", "repair", (E,))
ROWS = tuple(r.Relation("a", "repair", E, d, P, "evidence-" + d) for d in r.DIMENSIONS)


def snapshot(rows=ROWS):
    return r.Snapshot("policy", 1, 10, 20, rows)


def decide(rows=ROWS, request=Q, now=12):
    s = snapshot(rows)
    return s.evaluate(request, now=now, current_digest=s.digest)


def test_corpus():
    generator = runpy.run_path(str(ROOT / "language/tools/gen_relations_corpus.py"))
    assert generator["build"]() == json.loads(
        (ROOT / "language/corpora/relations-corpus.json").read_text()
    )
    for fn, args, expected in generator["vectors"]():
        assert (
            getattr(r, fn)(
                *map(r.Phase if fn in ("transition", "replacement") else r.Verdict, args)
            ).value
            == expected
        )
    for values in product(r.Verdict, repeat=6):
        assert r.eligibility(*values) == (F if F in values else U if U in values else P)


@pytest.mark.parametrize("i", range(7))
def test_independent(i):
    missing = decide(ROWS[:i] + ROWS[i + 1 :])
    assert missing.outcome == r.Response.OBSERVE
    assert missing.findings[i].evidence == ()
    conflict = decide(ROWS + (replace(ROWS[i], verdict=F, evidence="negative"),))
    assert conflict.outcome == (r.Response.COORDINATE if i == 6 else r.Response.DECLINE)
    assert conflict.eligible == (P if i == 6 else F)


def test_exact():
    assert decide().outcome == r.Response.PROCEED
    for req in (
        replace(Q, participant="b"),
        replace(Q, intent="release"),
        *(
            replace(Q, effects=(e,))
            for e in (
                replace(E, resource="compiler/sub"),
                replace(E, revision="r2"),
                replace(E, kind="publish"),
            )
        ),
    ):
        assert decide(request=req).outcome == r.Response.OBSERVE
    for name in ("*", "compiler/*", "", " x"):
        with pytest.raises(ValueError):
            replace(E, resource=name)


def test_continuation():
    b = replace(Q, participant="b")
    facts = tuple(
        replace(row, participant="b", evidence="b-" + row.dimension)
        if row.dimension != "provenance"
        else replace(row, participant="b")
        for row in ROWS
    )
    assert decide(facts, b).outcome == decide().outcome
    assert (
        decide(tuple(x for x in facts if x.dimension != "responsibility"), b).outcome
        == r.Response.OBSERVE
    )
    assert decide(facts, Q).outcome == r.Response.OBSERVE
    assert decide(facts, b).findings[4].evidence == decide().findings[4].evidence


def test_atomic_effects():
    publish = replace(E, kind="publish")
    both = replace(Q, effects=(E, publish))
    assert decide(ROWS, both).outcome == r.Response.OBSERVE
    facts = ROWS + tuple(replace(row, effect=publish) for row in ROWS)
    assert decide(facts, both).outcome == r.Response.PROCEED
    assert (
        decide(facts + (replace(ROWS[0], effect=publish, verdict=F),), both).outcome
        == r.Response.DECLINE
    )


def test_revoke_and_replay():
    old = snapshot()
    assert old.digest == snapshot(ROWS[::-1]).digest
    revoked = r.Snapshot(
        "policy", 2, 12, 20, (replace(ROWS[0], verdict=F, evidence="revoked"),) + ROWS[1:]
    )
    assert old.evaluate(Q, now=13, current_digest=revoked.digest).outcome == r.Response.OBSERVE
    assert revoked.evaluate(Q, now=13, current_digest=revoked.digest).outcome == r.Response.DECLINE
    for t in (9, 20):
        assert decide(now=t).outcome == r.Response.OBSERVE
    assert decide(now=10).outcome == r.Response.PROCEED


def test_bounds():
    for effects in ((), (E, E), tuple(replace(E, resource=str(i)) for i in range(65))):
        with pytest.raises(ValueError):
            replace(Q, effects=effects)
    with pytest.raises(ValueError):
        snapshot((ROWS[0],) * 33)
    with pytest.raises(ValueError):
        decide(now=True)
    with pytest.raises(ValueError):
        replace(ROWS[0], dimension="rank")
