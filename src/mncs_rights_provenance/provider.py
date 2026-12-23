"""Authenticated replica reads and durable local checkpoints for exact relations."""

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener
from urllib.request import Request as URLRequest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import continuity as c
from .relations import Decision, Effect, Phase, Relation, Request, Verdict, _time

LIMIT = 8 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def read(location: str) -> dict[str, Any]:
    if Path(location).is_absolute():
        with Path(location).open("rb") as stream:
            data = stream.read(LIMIT + 1)
    elif urlsplit(location).scheme == "https":
        with build_opener(NoRedirect()).open(URLRequest(location), timeout=5) as response:
            data = response.read(LIMIT + 1)
    else:
        raise ValueError("expected an absolute file or HTTPS endpoint")
    if len(data) > LIMIT:
        raise ValueError("oversized document")
    doc = json.loads(data)
    if type(doc) is not dict:
        raise ValueError("expected object")
    return doc


def key(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))


def initialize(config: Path) -> None:
    """One-time provisioning from the independently verified operator checkpoint."""
    cfg = read(str(config))
    anchor = c.Head(**cfg["anchor"])
    db = Path(cfg["database"])
    if not db.is_absolute():
        raise ValueError("absolute checkpoint path required")
    db.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute(
            "CREATE TABLE checkpoint(policy TEXT PRIMARY KEY, head TEXT, observed INTEGER)"
        )
        conn.execute(
            "INSERT INTO checkpoint VALUES (?,?,?)",
            (anchor.policy, json.dumps(cfg["anchor"], sort_keys=True), 0),
        )


def evaluate(config: Path, request: Request) -> Decision:
    """Only the operator supplies config, including bootstrap head and public keys."""
    cfg = read(str(config))
    peers = cfg["peers"]
    if not 1 <= len(peers) <= 64:
        raise ValueError("invalid replica count")
    keys = {name: key(peer["key"]) for name, peer in peers.items()}
    evidence_key = key(cfg["evidence_key"])
    if len({k.public_bytes_raw() for k in [*keys.values(), evidence_key]}) != len(keys) + 1:
        raise ValueError("independent keys required")
    anchor = c.Head(**cfg["anchor"])
    db = Path(cfg["database"])
    if not db.is_absolute():
        raise ValueError("absolute checkpoint path required")
    bundle = read(cfg["bundle"])
    candidate = c.Head(**bundle["head"])
    rows = tuple(
        Relation(
            r["participant"],
            r["intent"],
            Effect(**r["effect"]),
            r["dimension"],
            Verdict(r["verdict"]),
            r["evidence"],
        )
        for r in bundle["rows"]
    )
    reports = {}
    blobs = {ref: bytes.fromhex(sig) for ref, sig in bundle["evidence"].items()}
    for peer, settings in peers.items():
        doc = read(settings["endpoint"])
        report = c.Report(c.Head(**doc["head"]), doc["observed"], doc["evidence"])
        reports[peer] = report
        blobs[report.evidence] = bytes.fromhex(doc["signature"])

    def verify(statement: bytes, signature: bytes) -> bool:
        kind, fields = json.loads(statement)
        signer = keys[fields[0]] if kind == "mncs.rights.replica/1" else evidence_key
        try:
            signer.verify(signature, statement)
            return True
        except InvalidSignature:
            return False

    now = int(time.time())
    _time(now)
    with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True, timeout=5)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        record = conn.execute(
            "SELECT head,observed FROM checkpoint WHERE policy=?", (anchor.policy,)
        ).fetchone()
        if not record:
            raise ValueError("unprovisioned policy")
        if now < record[1]:
            raise ValueError("clock rollback")
        checkpoint = c.Head(**json.loads(record[0]))
        if checkpoint.generation < anchor.generation or (
            checkpoint.generation == anchor.generation and checkpoint != anchor
        ):
            raise ValueError("checkpoint predates configured anchor")
        acquired = c.acquire(
            candidate,
            checkpoint,
            tuple(peers),
            reports,
            rows,
            start=bundle["start"],
            end=bundle["end"],
            now=now,
            max_age=cfg["max_age"],
            fetch=blobs.__getitem__,
            verify=verify,
            tip=bundle.get("tip"),
        )
        checked = int(time.time())
        if checked < now or checked >= acquired.until:
            raise ValueError("observations expired during verification")
        conn.execute(
            "INSERT OR REPLACE INTO checkpoint VALUES (?,?,?)",
            (anchor.policy, json.dumps(bundle["head"], sort_keys=True), checked),
        )
        # A rejected continuation cannot restore superseded rights.
        conn.commit()
        if acquired.tip is not None:
            history = tuple(
                c.Event(
                    e["participant"],
                    e["intent"],
                    Effect(**e["effect"]),
                    Phase(e["phase"]),
                    e["at"],
                    e["previous"],
                    e["contribution"],
                    e["evidence"],
                )
                for e in bundle["events"]
            )
            if not history or request != Request(
                history[-1].participant, history[-1].intent, (history[-1].effect,)
            ):
                raise ValueError("history does not match operation")
            return c.resume(
                history,
                acquired.tip,
                acquired,
                candidate.digest,
                checked,
                blobs.__getitem__,
                verify,
            )
        return acquired.evaluate(request, checked, candidate.digest)
