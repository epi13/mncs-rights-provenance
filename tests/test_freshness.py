import json
import runpy
import sqlite3
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mncs_rights_provenance import _gen8_freshness, continuity as c, provider, relations as r
from mncs_rights_provenance._finite import lookup

ROOT = Path(__file__).resolve().parents[1]
Q = r.Request("process:42:boot-a", "inspect", (r.Effect("image:alpine", "v1", "read"),))
ZERO = "0"*64


def test_native_matrix():
    report = json.loads((ROOT / "evidence/gen8-freshness-qualification.json").read_text())
    info = report["modules"]["freshness"]
    assert sha256(Path(_gen8_freshness.__file__).read_bytes()).hexdigest() == report["tables_sha256"]
    path = ROOT / "language/corpora/freshness-corpus.json"
    assert sha256(path.read_bytes()).hexdigest() == info["corpus_sha256"]
    assert sha256((ROOT / "language/rights_freshness.mncs").read_bytes()).hexdigest() == info["source_sha256"]
    corpus = runpy.run_path(str(ROOT / "language/tools/gen_freshness_corpus.py"))["build"]()
    assert json.loads(path.read_text()) == corpus
    assert len(corpus["cases"]) == 162
    for case in corpus["cases"]:
        expected = case["expected"][0]["finite"]["variant_identity"].split("::")[-1]
        assert lookup("freshness.freshness", *case["id"].split("-")) == expected


class Local:
    def __init__(self, path, epoch="boot-a", start=10, end=50):
        self.root = Ed25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        self.epoch, self.start, self.end = epoch, start, end
        self.config = path / "config"
        self.bundle = path / "bundle"
        self.db = path / "checkpoint"
        anchor = self.publish(1, None)
        self.cfg = dict(basis=c.LOCAL_ROOT, boot_epoch=epoch, anchor=asdict(anchor),
                        database=str(self.db), bundle=str(self.bundle),
                        root_key=self.root.public_key().public_bytes_raw().hex(),
                        evidence_key=self.signer.public_key().public_bytes_raw().hex())
        self.save()
        provider.initialize(self.config)

    def save(self):
        self.config.write_text(json.dumps(self.cfg))

    def publish(self, generation, previous, deny=False, history=None, wall=False):
        signatures = {}

        def sign(signer, data):
            sig = signer.sign(data)
            ref = sha256(sig).hexdigest()
            signatures[ref] = sig.hex()
            return ref

        events = []
        tip = None
        for phase in history or ():
            event = c.Event(Q.participant, Q.intent, Q.effects[0], phase, self.start,
                            tip, ZERO, ZERO)
            event = replace(event, evidence=sign(self.signer, c.local_statement(self.epoch, event.statement())))
            events.append(asdict(event))
            tip = event.digest
        rows = []
        for dim in r.DIMENSIONS:
            verdict = r.Verdict.FAIL if deny and dim == "right" else r.Verdict.PASS
            row = r.Relation(Q.participant, Q.intent, Q.effects[0], dim, verdict, ZERO)
            msg = c.observation(row, "policy", generation, self.start, self.end, tip)
            ref = sign(self.signer, msg if wall else c.local_statement(self.epoch, msg))
            rows.append(replace(row, evidence=ref))
        snap = r.Snapshot("policy", generation, self.start, self.end, tuple(rows))
        head = c.Head("policy", generation, snap.digest, previous)
        root_ref = sign(self.root, c.local_head_statement(self.epoch, head, tip))
        self.bundle.write_text(json.dumps(dict(head=asdict(head), rows=[asdict(row) for row in rows],
            start=self.start, end=self.end, root_evidence=root_ref, evidence=signatures, tip=tip, events=events)))
        return head

    def run(self):
        return provider.evaluate(self.config, Q)


@pytest.fixture
def local(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("wall clock or network used")
    monkeypatch.setattr(provider, "build_opener", forbidden)
    monkeypatch.setattr(provider, "time", None)
    monkeypatch.setattr(provider.boot_clock, "sample", lambda: c.BootSample("boot-a", 10))
    return Local(tmp_path)


def test_local_linux_clock(tmp_path):
    if not Path("/proc/sys/kernel/random/boot_id").is_file():
        pytest.skip("Linux boot clock unavailable")
    sample = provider.boot_clock.sample()
    local = Local(tmp_path, sample.epoch, sample.ticks, sample.ticks + 60_000_000_000)
    assert local.run().outcome == r.Response.PROCEED


def test_local_successor_and_rollback(local):
    result = local.run()
    assert result.outcome == r.Response.PROCEED
    assert (result.freshness_basis, result.boot_epoch, result.observed_at) == (c.LOCAL_ROOT, "boot-a", 10)
    prior = local.bundle.read_bytes()
    head = local.publish(2, local.cfg["anchor"]["digest"], deny=True)
    assert local.run().outcome == r.Response.DECLINE
    local.bundle.write_bytes(prior)
    with pytest.raises(ValueError):
        local.run()
    for generation, prev in [(2, head.previous), (3, ZERO), (4, head.digest)]:
        local.publish(generation, prev)
        with pytest.raises(ValueError):
            local.run()


def test_expiry_epoch_and_reversal(local, monkeypatch):
    for epoch, ticks in [("boot-a", 9), ("boot-b", 11), ("boot-a", 50)]:
        monkeypatch.setattr(provider.boot_clock, "sample", lambda: c.BootSample(epoch, ticks))
        with pytest.raises(ValueError):
            local.run()
    monkeypatch.setattr(provider.boot_clock, "sample", lambda: c.BootSample("boot-a", 11))
    with pytest.raises(ValueError, match="rollback"):
        local.run()


def test_expiry_during_evaluation(local, monkeypatch):
    samples = iter([11, 12, 50])
    monkeypatch.setattr(provider.boot_clock, "sample", lambda: c.BootSample("boot-a", next(samples)))
    with pytest.raises(ValueError, match="during evaluation"):
        local.run()


def test_local_continuation(local):
    head = local.publish(2, local.cfg["anchor"]["digest"],
                         history=(r.Phase.PROPOSED, r.Phase.ACCEPTED))
    assert local.run().outcome == r.Response.PROCEED
    previous = local.bundle.read_bytes()
    local.publish(3, head.digest, history=(r.Phase.PROPOSED,))
    with pytest.raises(ValueError, match="continuation"):
        local.run()
    local.bundle.write_bytes(previous)
    with pytest.raises(ValueError):
        local.run()


def test_no_basis_substitution(local):
    local.publish(2, local.cfg["anchor"]["digest"], wall=True)
    with pytest.raises(ValueError, match="verification"):
        local.run()
    for updates in [dict(basis="unknown"), dict(peers={}), dict(basis=c.PEER_QUORUM),
                    dict(bundle="https://invalid.example/bundle"), dict(root_key=local.cfg["evidence_key"]),
                    dict(boot_epoch="boot-b")]:
        local.config.write_text(json.dumps(local.cfg | updates))
        with pytest.raises(ValueError):
            local.run()


def test_missing_or_tampered_proof(local):
    doc = json.loads(local.bundle.read_text())
    local.bundle.write_text(json.dumps(doc | {"rows": doc["rows"][:-1]}))
    with pytest.raises(ValueError, match="snapshot mismatch"):
        local.run()
    doc["evidence"][doc["root_evidence"]] = "00"
    local.bundle.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="altered"):
        local.run()
    local.db.unlink()
    with pytest.raises(sqlite3.OperationalError):
        local.run()


def test_expiry_during_verification(local, monkeypatch):
    samples = iter([11, 50, 12])
    monkeypatch.setattr(provider.boot_clock, "sample", lambda: c.BootSample("boot-a", next(samples)))
    with pytest.raises(ValueError, match="during verification"):
        local.run()
    with pytest.raises(ValueError, match="rollback"):
        local.run()


def test_signed_local_head_cannot_drop_tip(local):
    local.publish(2, local.cfg["anchor"]["digest"], history=(r.Phase.PROPOSED,))
    doc = json.loads(local.bundle.read_text())
    local.bundle.write_text(json.dumps(doc | {"tip": None}))
    with pytest.raises(ValueError, match="verification"):
        local.run()


def test_local_signers_cannot_be_replaced(local):
    local.cfg["root_key"] = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    local.save()
    with pytest.raises(ValueError, match="root"):
        local.run()


def test_peer_boundary():
    head = c.Head("p", 1, ZERO, None)
    peers = tuple(f"p{i}" for i in range(64))
    blob = b"verified fixture"
    report = c.Report(head, 10, sha256(blob).hexdigest())
    reports = dict.fromkeys(peers, report)

    def agreement(peers, reports):
        return c.agreement(head, head, peers, reports, 12, 2, lambda _: blob, lambda *_: True)

    assert agreement(peers, reports) == r.Verdict.PASS
    assert agreement(peers, {}) == r.Verdict.UNKNOWN
    assert agreement(peers, reports | {"p0": replace(report, observed=13)}) == r.Verdict.UNKNOWN
    assert agreement(peers, reports | {"p0": replace(report, head=replace(head, generation=2))}) == r.Verdict.FAIL
    with pytest.raises(ValueError):
        agreement(peers + ("p64",), reports)


def test_local_connection(local, monkeypatch):
    from mncs_rights_provenance.attenuation import Connection, Refused

    conn = Connection(local.config, peer=Q.participant, ceiling=Q, lifetime_ns=10**10)
    handle = conn.issue("one", Q, lifetime_ns=10**9)
    assert conn.redeem(handle, "one", Q).boot_epoch == "boot-a"
    handle = conn.issue("two", Q, lifetime_ns=10**9)
    monkeypatch.setattr(provider.boot_clock, "sample", lambda: c.BootSample("boot-b", 10))
    with pytest.raises(ValueError, match="boot"):
        conn.redeem(handle, "two", Q)
    with pytest.raises(Refused):
        conn.redeem(handle, "two", Q)
