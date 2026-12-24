import json
import time
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mncs_rights_provenance import continuity as c
from mncs_rights_provenance import provider
from mncs_rights_provenance import relations as r


def fixture(root, request):
    now = int(time.time())
    start, end = now - 10, now + 300
    signing = Ed25519PrivateKey.generate()
    peers = {p: Ed25519PrivateKey.generate() for p in ("north", "south")}

    def save(name, data):
        path = root / name
        path.write_text(json.dumps(data))
        return str(path)

    def public(k):
        return k.public_key().public_bytes_raw().hex()

    def publish(gen, prev, fail=None):
        evidence = {}
        rows = []
        for dim in r.DIMENSIONS:
            row = r.Relation(
                request.participant,
                request.intent,
                request.effects[0],
                dim,
                r.Verdict.FAIL if dim == fail else r.Verdict.PASS,
                "pending",
            )
            signature = signing.sign(c.observation(row, "test", gen, start, end))
            digest = sha256(signature).hexdigest()
            evidence[digest] = signature.hex()
            rows.append(replace(row, evidence=digest))
        snap = r.Snapshot("test", gen, start, end, tuple(rows))
        head = c.Head("test", gen, snap.digest, prev)
        save(
            "bundle",
            {
                "head": asdict(head),
                "start": start,
                "end": end,
                "rows": [asdict(row) for row in rows],
                "evidence": evidence,
            },
        )
        for p, k in peers.items():
            report = c.Report(head, now, "pending")
            sig = k.sign(c.report_statement(p, report))
            save(p, {**asdict(report), "signature": sig.hex(), "evidence": sha256(sig).hexdigest()})
        return head

    anchor = publish(1, None)
    config = Path(
        save(
            "config",
            {
                "anchor": asdict(anchor),
                "peers": {
                    p: {"endpoint": str(root / p), "key": public(k)} for p, k in peers.items()
                },
                "max_age": 120,
                "database": str(root / "state.db"),
                "bundle": str(root / "bundle"),
                "evidence_key": public(signing),
            },
        )
    )
    provider.initialize(config)
    return config, publish, anchor


def test_provider(tmp_path):
    import pytest

    request = r.Request("agent", "task", (r.Effect("repo", "r1", "write"),))
    config, publish, anchor = fixture(tmp_path, request)
    result = provider.evaluate(config, request)
    assert result.outcome == r.Response.PROCEED
    assert (result.freshness_basis, result.boot_epoch) == (c.PEER_QUORUM, None)
    publish(2, anchor.digest, "right")
    assert provider.evaluate(config, request).outcome == r.Response.DECLINE
    publish(1, None)
    with pytest.raises(ValueError, match="reconciliation"):
        provider.evaluate(config, request)
    publish(2, anchor.digest, "right")
    peer = tmp_path / "north"
    doc = json.loads(peer.read_text())
    doc["observed"] += 1
    peer.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="verification"):
        provider.evaluate(config, request)
    publish(2, anchor.digest, "right")
    path = tmp_path / "bundle"
    doc = json.loads(path.read_text())
    doc["evidence"][next(iter(doc["evidence"]))] = "00"
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="altered"):
        provider.evaluate(config, request)


def test_no_implicit_reset(tmp_path):
    import sqlite3

    import pytest

    req = r.Request("a", "task", (r.Effect("x", "r", "write"),))
    config, _, _ = fixture(tmp_path, req)
    with pytest.raises(FileExistsError):
        provider.initialize(config)
    (tmp_path / "state.db").unlink()
    with pytest.raises(sqlite3.OperationalError):
        provider.evaluate(config, req)
