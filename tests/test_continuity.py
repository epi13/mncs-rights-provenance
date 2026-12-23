from dataclasses import replace
from hashlib import sha256

import pytest

import mncs_rights_provenance as package
from mncs_rights_provenance import continuity as c
from mncs_rights_provenance import relations as r

E = r.Effect("compiler", "r1", "transform")
PEERS = ("one", "two")
D = "0" * 64
P = r.Phase


class Store:
    def __init__(self):
        self.blobs = {}
        self.checked = {}

    def record(self, statement):
        data = b"fixture:" + statement
        key = sha256(data).hexdigest()
        self.blobs[key] = data
        self.checked[statement] = data
        return key

    def fetch(self, key):
        return self.blobs[key]

    def verify(self, statement, data):
        return self.checked.get(statement) == data


def history(store, states=None):
    events = []
    for i, (actor, state) in enumerate(
        states
        or [
            ("a", P.PROPOSED),
            ("a", P.ACCEPTED),
            ("a", P.RELEASED),
            ("b", P.PROPOSED),
            ("b", P.ACCEPTED),
        ]
    ):
        e = c.Event(actor, "repair", E, state, i, events[-1].digest if events else None, D, D)
        events.append(replace(e, evidence=store.record(e.statement())))
    return tuple(events)


def reports(store, head, at=10):
    report = c.Report(head, at, D)
    return {p: replace(report, evidence=store.record(c.report_statement(p, report))) for p in PEERS}


def setup(store, tip, actor="b", missing=None):
    rows = []
    for dim in r.DIMENSIONS:
        if dim == missing:
            continue
        row = r.Relation(actor, "repair", E, dim, r.Verdict.PASS, D)
        ref = store.record(c.observation(row, "policy", 2, 9, 20, tip))
        rows.append(replace(row, evidence=ref))
    snap = r.Snapshot("policy", 2, 9, 20, tuple(rows))
    head = c.Head("policy", 2, snap.digest, D)
    return {
        "candidate": head,
        "checkpoint": c.Head("policy", 1, D, None),
        "peers": PEERS,
        "reports": reports(store, head),
        "rows": tuple(rows),
        "start": 9,
        "end": 20,
        "now": 11,
        "max_age": 3,
        "fetch": store.fetch,
        "verify": store.verify,
        "tip": tip,
    }


def test_replacement():
    s = Store()
    events = history(s)
    tip = events[-1].digest
    a = c.acquire(**setup(s, tip))

    def run(acq, now=11):
        return c.resume(events, tip, acq, acq.snapshot.digest, now, s.fetch, s.verify)

    assert run(a).request.participant == "b"
    assert events[1].participant == "a"
    with pytest.raises(ValueError, match="stale"):
        run(a, 14)
    for kwargs in (
        {"actor": "a"},
        {"missing": "right"},
        {"missing": "responsibility"},
        {"missing": "coordination"},
    ):
        with pytest.raises(ValueError, match="continuation"):
            run(c.acquire(**setup(s, tip, **kwargs)))
    with pytest.raises(ValueError, match="unbound"):
        run(c.acquire(**setup(s, D)))
    with pytest.raises(ValueError, match="broken"):
        c.replay(events[1:], tip, 11, s.fetch, s.verify)
    with pytest.raises(ValueError, match="tip"):
        c.replay(events[:-1], tip, 11, s.fetch, s.verify)


@pytest.mark.parametrize(
    "states",
    [
        [("a", P.ACCEPTED)],
        [("a", P.PROPOSED), ("b", P.ACCEPTED)],
        [("a", P.PROPOSED), ("a", P.REVOKED), ("a", P.ACCEPTED)],
        [("a", P.PROPOSED), ("a", P.ACCEPTED), ("b", P.PROPOSED)],
        [("a", P.PROPOSED), ("a", P.ACCEPTED), ("a", P.COMPLETED), ("b", P.PROPOSED)],
    ],
)
def test_invalid_history(states):
    s = Store()
    e = history(s, states)
    with pytest.raises(ValueError):
        c.replay(e, e[-1].digest, 11, s.fetch, s.verify)


def test_partition_fork_and_rollback():
    s = Store()
    params = setup(s, D)
    h = params["candidate"]
    for updates in (
        {"checkpoint": replace(h, generation=3)},
        {"checkpoint": replace(h, digest="a" * 64)},
        {"reports": {}},
        {"reports": reports(s, h, 7)},
        {"reports": reports(s, h, 12)},
        {"reports": reports(s, replace(h, digest="b" * 64))},
        {"rows": params["rows"][:-1]},
        {"now": 20},
    ):
        with pytest.raises(ValueError):
            c.acquire(**(params | updates))
    assert c.acquire(**(params | {"checkpoint": h})).snapshot.digest == h.digest


def test_evidence():
    s = Store()
    params = setup(s, D)
    with pytest.raises(ValueError, match="verification"):
        c.acquire(**(params | {"tip": "e" * 64}))
    with pytest.raises(ValueError, match="verification"):
        c.acquire(**(params | {"verify": lambda a, b: False}))
    s.blobs[params["rows"][0].evidence] = b"altered"
    with pytest.raises(ValueError, match="altered"):
        c.acquire(**params)


def test_legacy_boundary():
    assert "evaluate_authority" not in package.__all__
    with pytest.warns(DeprecationWarning):
        assert package.evaluate_authority is package.governance.evaluate_authority


def test_pinned_acquisition_and_continuation():
    s = Store()
    events = history(s)
    tip = events[-1].digest
    params = setup(s, tip)
    pins = {sha256(k).hexdigest(): sha256(v).hexdigest() for k, v in s.checked.items()}
    verify = c.pinned_verifier(pins)
    pins.clear()
    a = c.acquire(**(params | {"verify": verify}))
    assert (
        c.resume(events, tip, a, a.snapshot.digest, 12, s.fetch, verify).outcome
        == r.Response.PROCEED
    )
    with pytest.raises(ValueError, match="verification"):
        c.acquire(**(params | {"verify": c.pinned_verifier(pins)}))
    with pytest.raises(ValueError, match="verification"):
        c.resume(events, tip, a, a.snapshot.digest, 12, s.fetch, c.pinned_verifier(pins))
