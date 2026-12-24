import json
import runpy
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from mncs_rights_provenance import _gen8_attenuation, attenuation as a, relations as r

ROOT = Path(__file__).resolve().parents[1]
E = r.Effect("service:reader", "rev1", "read")
Q = r.Request("peer:a", "inspect", (E,))


def test_matrix():
    receipt = json.loads((ROOT / "evidence/gen8-attenuation-qualification.json").read_text())
    info = receipt["modules"]["attenuation"]
    assert sha256(Path(_gen8_attenuation.__file__).read_bytes()).hexdigest() == receipt["tables_sha256"]
    path = ROOT / "language/corpora/attenuation-corpus.json"
    assert sha256(path.read_bytes()).hexdigest() == info["corpus_sha256"]
    assert sha256((ROOT / "language/rights_attenuation.mncs").read_bytes()).hexdigest() == info["source_sha256"]
    corpus = runpy.run_path(str(ROOT / "language/tools/gen_attenuation_corpus.py"))["build"]()
    assert json.loads(path.read_text()) == corpus
    assert len(corpus["cases"]) == 32
    for case in corpus["cases"]:
        args = case["id"].split("-")
        expected = case["expected"][0]["finite"]["variant_identity"].split("::")[-1]
        assert a.lookup("attenuation.attenuate", *args) == expected


@pytest.fixture
def state(monkeypatch):
    rows = tuple(r.Relation(Q.participant, Q.intent, E, d, r.Verdict.PASS, d) for d in r.DIMENSIONS)
    snap = r.Snapshot("policy", 1, 1, 20, rows)
    state = SimpleNamespace(now=10, decision=snap.evaluate(Q, now=2, current_digest=snap.digest))
    monkeypatch.setattr(a, "time", SimpleNamespace(monotonic_ns=lambda: state.now))
    monkeypatch.setattr(a.provider, "evaluate", lambda *_: state.decision)
    return state


def connect():
    return a.Connection(Path("/provider"), peer=Q.participant, ceiling=Q, lifetime_ns=100)


@pytest.mark.parametrize("other", [
    replace(Q, participant="peer:b"), replace(Q, intent="change"),
    replace(Q, effects=(replace(E, revision="rev2"),)),
    replace(Q, effects=(replace(E, kind="write"),)),
    replace(Q, effects=(replace(E, resource="service:reader:sub"),)),
    replace(Q, effects=(E, replace(E, kind="write"))),
])
def test_no_widening(state, other):
    conn = connect()
    with pytest.raises(a.Refused):
        conn.issue("x", other, lifetime_ns=10)
    token = conn.issue("x", Q, lifetime_ns=10)
    with pytest.raises(a.Refused):
        conn.redeem(token, "x", other)


def test_binding_replay_and_close(state):
    conn = connect()
    token = conn.issue("x", Q, lifetime_ns=20)
    for target, name in [(connect(), "x"), (conn, "y")]:
        with pytest.raises(a.Refused):
            target.redeem(token, name, Q)
    assert conn.redeem(token, "x", Q).outcome == r.Response.PROCEED
    with pytest.raises(a.Refused):
        conn.redeem(token, "x", Q)
    conn.close()
    with pytest.raises(a.Refused):
        conn.issue("y", Q, lifetime_ns=20)


@pytest.mark.parametrize("change", [
    {"snapshot": "a"*64}, {"boot_epoch": "different"}, {"freshness_basis": "peer-quorum"},
    {"freshness": r.Verdict.UNKNOWN}, {"observed_at": 1},
])
def test_freshness_change(state, change):
    conn = connect()
    token = conn.issue("x", Q, lifetime_ns=20)
    state.decision = replace(state.decision, **change)
    with pytest.raises(a.Refused) as error:
        conn.redeem(token, "x", Q)
    assert error.value.outcome == r.Response.OBSERVE


@pytest.mark.parametrize("lifetime,now", [(10, 20), (1000, 110), (10, 9)])
def test_lifetime(state, lifetime, now):
    conn = connect()
    token = conn.issue("x", Q, lifetime_ns=lifetime)
    state.now = now
    with pytest.raises(a.Refused):
        conn.redeem(token, "x", Q)


@pytest.mark.parametrize("event", ["close", "revoke", "expire", "race"])
def test_concurrent_redemption(state, monkeypatch, event):
    conn = connect()
    handle = conn.issue("x", Q, lifetime_ns=20)
    started, proceed = Event(), Event()

    def verify(*args):
        started.set()
        assert proceed.wait(5)
        return state.decision

    monkeypatch.setattr(a.provider, "evaluate", verify)
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(conn.redeem, handle, "x", Q)
        assert started.wait(5)
        try:
            if event == "close":
                conn.close()
            elif event == "revoke":
                conn.revoke(handle)
            elif event == "expire":
                state.now = 30
            else:
                with pytest.raises(a.Refused):
                    conn.redeem(handle, "x", Q)
        finally:
            proceed.set()
        if event == "race":
            assert first.result().outcome == r.Response.PROCEED
        else:
            with pytest.raises(a.Refused):
                first.result()


def test_pending_limit_and_context_close(state):
    with connect() as conn:
        handles = [conn.issue(str(i), Q, lifetime_ns=10) for i in range(64)]
        with pytest.raises(a.Refused):
            conn.issue("overflow", Q, lifetime_ns=10)
        conn.revoke(handles[0])
        with pytest.raises(a.Refused):
            conn.issue("1", Q, lifetime_ns=10)
        state.now = 20
        handle = conn.issue("next", Q, lifetime_ns=10)
    with pytest.raises(a.Refused):
        conn.redeem(handle, "next", Q)


def test_process_change(state, monkeypatch):
    conn = connect()
    token = conn.issue("x", Q, lifetime_ns=10)
    monkeypatch.setattr(a, "os", SimpleNamespace(getpid=lambda: -1))
    with pytest.raises(a.Refused, match="another process"):
        conn.redeem(token, "x", Q)


def test_coordination_is_preserved(state):
    conn = connect()
    token = conn.issue("x", Q, lifetime_ns=10)
    state.decision = replace(state.decision, coordination=r.Verdict.FAIL, outcome=r.Response.COORDINATE)
    with pytest.raises(a.Refused) as error:
        conn.redeem(token, "x", Q)
    assert error.value.outcome == r.Response.COORDINATE
