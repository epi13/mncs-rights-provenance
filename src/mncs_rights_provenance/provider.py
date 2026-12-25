"""Authenticated replica reads and durable local checkpoints for exact relations."""

import hashlib
import json
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener
from urllib.request import Request as URLRequest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import boot_clock, continuity as c
from .hierarchy import Delegation, Hierarchy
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


def _basis(cfg):
    basis = cfg.get("basis", c.PEER_QUORUM)
    if basis not in (c.LOCAL_ROOT, c.PEER_QUORUM):
        raise ValueError("unknown freshness basis")
    if basis == c.LOCAL_ROOT:
        if "peers" in cfg or "max_age" in cfg or not Path(cfg["bundle"]).is_absolute():
            raise ValueError("local basis requires a local bundle and no peer settings")
        root, evidence = key(cfg["root_key"]), key(cfg["evidence_key"])
        if root.public_bytes_raw() == evidence.public_bytes_raw():
            raise ValueError("independent local keys required")
    elif "root_key" in cfg or "boot_epoch" in cfg:
        raise ValueError("mixed freshness settings")
    return basis


def initialize(config: Path) -> None:
    """One-time provisioning from the independently verified operator checkpoint."""
    if not Path(config).is_absolute():
        raise ValueError("absolute local config path required")
    cfg = read(str(config))
    anchor = c.Head(**cfg["anchor"])
    db = Path(cfg["database"])
    if not db.is_absolute():
        raise ValueError("absolute checkpoint path required")
    local = _basis(cfg) == c.LOCAL_ROOT
    if local:
        initial = boot_clock.sample()
        if initial.epoch != cfg["boot_epoch"]:
            raise ValueError("boot epoch mismatch")
    db.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(db)) as conn, conn:
        if local:
            conn.execute("CREATE TABLE local_checkpoint(policy TEXT PRIMARY KEY, head TEXT, "
                         "epoch TEXT, ticks INTEGER, root TEXT, signer TEXT)")
            conn.execute("INSERT INTO local_checkpoint VALUES (?,?,?,?,?,?)",
                         (anchor.policy, json.dumps(cfg["anchor"], sort_keys=True), initial.epoch,
                          initial.ticks, cfg["root_key"], cfg["evidence_key"]))
            return
        conn.execute(
            "CREATE TABLE checkpoint(policy TEXT PRIMARY KEY, head TEXT, observed INTEGER)"
        )
        conn.execute(
            "INSERT INTO checkpoint VALUES (?,?,?)",
            (anchor.policy, json.dumps(cfg["anchor"], sort_keys=True), 0),
        )


def evaluate(config: Path, request: Request, *, native_index=None) -> Decision:
    """Only the operator supplies config, including bootstrap head and public keys."""
    if not Path(config).is_absolute():
        raise ValueError("absolute local config path required")
    cfg = read(str(config))
    if _basis(cfg) == c.LOCAL_ROOT:
        return _evaluate_local(config, cfg, request, native_index)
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
    rows = _rows(bundle)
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
            tip=bundle.get("tip"), native_index=native_index,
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
        decision = _decide(cfg, bundle, request, acquired, candidate, checked, blobs, verify, native_index)
        if "hierarchy_digest" in cfg and read(str(config)) != cfg:
            raise ValueError("provider configuration changed during evaluation")
        # A provider may advance while the VM is resolving a delegation.
        conn.execute("BEGIN IMMEDIATE")
        head, observed = conn.execute("SELECT head,observed FROM checkpoint WHERE policy=?",
                                      (anchor.policy,)).fetchone()
        final = int(time.time())
        if c.Head(**json.loads(head)) != candidate or not max(checked, observed) <= final < acquired.until:
            raise ValueError("peer checkpoint or clock changed during evaluation")
        conn.execute("UPDATE checkpoint SET observed=? WHERE policy=?", (final, anchor.policy))
        return decision


_PARSED_ROWS_LOCK = threading.Lock()
_PARSED_ROWS_CACHE: OrderedDict[str, tuple[Relation, ...]] = OrderedDict()
_PARSED_ROWS_MAX = 32


def _rows(bundle):
    raw_rows = bundle["rows"]
    key = hashlib.sha256(
        json.dumps(raw_rows, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    with _PARSED_ROWS_LOCK:
        hit = _PARSED_ROWS_CACHE.get(key)
        if hit is not None:
            _PARSED_ROWS_CACHE.move_to_end(key)
            return hit
    parsed = tuple(
        Relation(
            r["participant"],
            r["intent"],
            Effect(**r["effect"]),
            r["dimension"],
            Verdict(r["verdict"]),
            r["evidence"],
        )
        for r in raw_rows
    )
    with _PARSED_ROWS_LOCK:
        _PARSED_ROWS_CACHE[key] = parsed
        _PARSED_ROWS_CACHE.move_to_end(key)
        while len(_PARSED_ROWS_CACHE) > _PARSED_ROWS_MAX:
            _PARSED_ROWS_CACHE.popitem(last=False)
    return parsed


def _decide(cfg, bundle, request, acquired, candidate, checked, blobs, verify, native_index):
    # Replay-bound continuations still require independent exact acceptance and rights.
    exact = _exact(bundle, request, acquired, candidate, checked, blobs, verify)
    if "hierarchy_digest" not in cfg and "delegations" not in bundle:
        return exact
    pin = cfg.get("hierarchy_digest")
    c._digest(pin)
    rows = bundle.get("delegations")
    if type(rows) is not list or len(rows) > 65536:
        raise ValueError("missing or oversized delegation set")
    edges = tuple(Delegation(e["participant"], e["intent"], Effect(**e["parent"]),
                             Effect(**e["child"]), Verdict(e["verdict"]), e["evidence"])
                  for e in rows)

    def verify_edge(statement, signature):
        if exact.boot_epoch is not None:
            statement = c.local_statement(exact.boot_epoch, statement)
        return verify(statement, signature)

    view = Hierarchy(acquired.snapshot, edges, fetch=blobs.__getitem__, verify=verify_edge)
    projected = view.evaluate(request, now=exact.observed_at, current_digest=pin,
                              native_index=native_index).decision
    return replace(projected, freshness_basis=exact.freshness_basis, boot_epoch=exact.boot_epoch)


def _exact(bundle, request, acquired, candidate, checked, blobs, verify):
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


def _signature_verifier(signer):
    def verify(statement, signature):
        try:
            signer.verify(signature, statement)
            return True
        except InvalidSignature:
            return False
    return verify


def _evaluate_local(config: Path, cfg: dict, request: Request, native_index) -> Decision:
    anchor = c.Head(**cfg["anchor"])
    db = Path(cfg["database"])
    if not db.is_absolute():
        raise ValueError("absolute checkpoint path required")
    bundle = read(cfg["bundle"])
    candidate = c.Head(**bundle["head"])
    rows = _rows(bundle)
    blobs = {ref: bytes.fromhex(sig) for ref, sig in bundle["evidence"].items()}
    verify_root = _signature_verifier(key(cfg["root_key"]))
    verify = _signature_verifier(key(cfg["evidence_key"]))
    with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True, timeout=5)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        record = conn.execute(
            "SELECT head,epoch,ticks,root,signer FROM local_checkpoint WHERE policy=?",
            (anchor.policy,),
        ).fetchone()
        if not record or record[3:] != (cfg["root_key"], cfg["evidence_key"]):
            raise ValueError("unprovisioned local root or changed evidence signer")
        checkpoint = c.Head(**json.loads(record[0]))
        if checkpoint.generation < anchor.generation or (
            checkpoint.generation == anchor.generation and checkpoint != anchor
        ):
            raise ValueError("local checkpoint predates configured anchor")
        floor = c.BootSample(record[1], record[2])
        if floor.epoch != cfg["boot_epoch"]:
            raise ValueError("configured boot epoch mismatch")
        sample = boot_clock.sample()
        if sample.epoch != floor.epoch or sample.ticks < floor.ticks:
            raise ValueError("boot changed or monotonic clock rollback")
        if sample.ticks >= bundle["end"]:
            # Observe expiry durably even when no acquisition can be returned.
            conn.execute("UPDATE local_checkpoint SET ticks=? WHERE policy=?", (sample.ticks, anchor.policy))
            conn.commit()
            raise ValueError("expired local observation")
        acquired = c.acquire_local(
            candidate, checkpoint, rows, floor=floor, sample=sample,
            start=bundle["start"], end=bundle["end"], tip=bundle.get("tip"),
            native_index=native_index, root_evidence=bundle["root_evidence"], fetch=blobs.__getitem__,
            verify_root=verify_root, verify=verify,
        )
        checked = boot_clock.sample()
        if c.local_freshness(candidate, checkpoint, sample, checked,
                             bundle["start"], bundle["end"]) != c.P:
            if checked.epoch == sample.epoch and checked.ticks >= sample.ticks:
                conn.execute("UPDATE local_checkpoint SET ticks=? WHERE policy=?", (checked.ticks, anchor.policy))
                conn.commit()
            raise ValueError("local observation expired or clock changed during verification")
        conn.execute("UPDATE local_checkpoint SET head=?, ticks=? WHERE policy=?",
                     (json.dumps(bundle["head"], sort_keys=True), checked.ticks, anchor.policy))
        # Commit a verified successor even when the requested continuation is rejected.
        conn.commit()

        decision = _decide(cfg, bundle, request, acquired, candidate, checked, blobs, verify, native_index)
        if "hierarchy_digest" in cfg and read(str(config)) != cfg:
            raise ValueError("provider configuration changed during evaluation")
        conn.execute("BEGIN IMMEDIATE")
        head, ticks = conn.execute("SELECT head,ticks FROM local_checkpoint WHERE policy=?",
                                   (anchor.policy,)).fetchone()
        final = boot_clock.sample()
        if (c.Head(**json.loads(head)) != candidate or final.ticks < ticks
                or c.local_freshness(candidate, candidate, checked, final,
                                     bundle["start"], bundle["end"]) != c.P):
            if final.epoch == floor.epoch and final.ticks >= ticks:
                conn.execute("UPDATE local_checkpoint SET ticks=? WHERE policy=?", (final.ticks, anchor.policy))
                conn.commit()
            raise ValueError("local checkpoint or clock changed during evaluation")
        conn.execute("UPDATE local_checkpoint SET ticks=? WHERE policy=?", (final.ticks, anchor.policy))
        return decision
