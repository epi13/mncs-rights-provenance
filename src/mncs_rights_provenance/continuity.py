"""Verified observations, replica checkpoints and append-only contribution history."""

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, replace
from hashlib import sha256

from ._finite import lookup
from .relations import (
    Decision,
    Effect,
    Phase,
    Relation,
    Request,
    Response,
    Snapshot,
    Verdict,
    _ids,
    _time,
    continuation,
    replacement,
    transition,
)

P, F, U = Verdict
Fetch = Callable[[str], bytes]
Verify = Callable[[bytes, bytes], bool]


def _encode(kind: str, value: object) -> bytes:
    return json.dumps(
        ["mncs.rights." + kind + "/1", value],
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


def _digest(value: str) -> None:
    if type(value) is not str or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("expected sha256 content identity")


def _check(ref: str, statement: bytes, fetch: Fetch, verify: Verify) -> None:
    _digest(ref)
    data = fetch(ref)
    if type(data) is not bytes or not 0 < len(data) <= 1048576 or sha256(data).hexdigest() != ref:
        raise ValueError("missing or altered evidence")
    if verify(statement, data) is not True:
        raise ValueError("independent verification failed")


def observation(
    row: Relation, policy: str, generation: int, start: int, end: int, tip: str | None = None
) -> bytes:
    fields = asdict(row)
    del fields["evidence"]
    return _encode("observation", [policy, generation, start, end, fields, tip])


@dataclass(frozen=True, slots=True)
class Head:
    policy: str
    generation: int
    digest: str
    previous: str | None

    def __post_init__(self) -> None:
        _ids(self.policy)
        _time(self.generation)
        _digest(self.digest)
        if self.previous is not None:
            _digest(self.previous)


@dataclass(frozen=True, slots=True)
class Report:
    head: Head
    observed: int
    evidence: str


def report_statement(peer: str, report: Report) -> bytes:
    return _encode("replica", [peer, asdict(report.head), report.observed])


PEER_QUORUM = "peer-quorum"
LOCAL_ROOT = "local-root-monotonic"


def _freshness(basis, candidate, checkpoint, epoch, window, evidence):
    if candidate == checkpoint:
        link = "Pinned"
    elif (candidate.policy == checkpoint.policy
          and candidate.generation == checkpoint.generation + 1
          and candidate.previous == checkpoint.digest):
        link = "Successor"
    else:
        link = "Broken"
    return Verdict(lookup("freshness.freshness", basis, link, epoch, window, evidence.value))


def agreement(
    candidate: Head,
    checkpoint: Head,
    peers: tuple[str, ...],
    reports: Mapping[str, Report],
    now: int,
    max_age: int,
    fetch: Fetch,
    verify: Verify,
) -> Verdict:
    """One pinned generation or its direct successor. No majority or clock tie-break."""
    _time(now)
    _time(max_age)
    if type(peers) is not tuple or not 1 <= len(peers) <= 64 or len(set(peers)) != len(peers):
        raise ValueError("expected distinct configured peers")
    _ids(*peers)
    if set(reports) - set(peers):
        raise ValueError("unexpected replica")
    same = P
    fresh = P
    for peer in peers:
        report = reports.get(peer)
        if report is None:
            fresh = U
            continue
        _time(report.observed)
        _check(report.evidence, report_statement(peer, report), fetch, verify)
        if report.head != candidate:
            same = F
        if not 0 <= now - report.observed <= max_age:
            fresh = U
    window = "Current" if fresh == P else "Outside"
    return _freshness("PeerQuorum", candidate, checkpoint, "Wall", window, same)


@dataclass(frozen=True, slots=True)
class Acquisition:
    snapshot: Snapshot
    tip: str | None
    since: int
    until: int

    def evaluate(self, request: Request, now: int, current_digest: str) -> Decision:
        if not self.since <= now < self.until:
            raise ValueError("replica observations stale")
        result = self.snapshot.evaluate(request, now=now, current_digest=current_digest)
        return replace(result, freshness_basis=PEER_QUORUM)


def acquire(
    candidate: Head,
    checkpoint: Head,
    peers: tuple[str, ...],
    reports: Mapping[str, Report],
    rows: tuple[Relation, ...],
    *,
    start: int,
    end: int,
    now: int,
    max_age: int,
    fetch: Fetch,
    verify: Verify,
    tip: str | None = None,
    native_index=None,
) -> Acquisition:
    if tip is not None:
        _digest(tip)
    reports = dict(reports)
    snap = Snapshot(candidate.policy, candidate.generation, start, end, rows, native_index=native_index)
    if snap.digest != candidate.digest or not start <= now < end:
        raise ValueError("snapshot mismatch or expired")
    result = agreement(candidate, checkpoint, peers, reports, now, max_age, fetch, verify)
    if result != P:
        raise ValueError("replica reconciliation: " + result.value)
    for row in rows:
        _check(
            row.evidence,
            observation(row, candidate.policy, candidate.generation, start, end, tip),
            fetch,
            verify,
        )
    return Acquisition(
        snap, tip, now, min(end, min(r.observed + max_age + 1 for r in reports.values()))
    )


@dataclass(frozen=True, slots=True)
class Event:
    participant: str
    intent: str
    effect: Effect
    phase: Phase
    at: int
    previous: str | None
    contribution: str
    evidence: str

    def __post_init__(self) -> None:
        _ids(self.participant, self.intent)
        _time(self.at)
        if type(self.phase) is not Phase or type(self.effect) is not Effect:
            raise ValueError("invalid event")
        if self.previous is not None:
            _digest(self.previous)
        _digest(self.contribution)
        _digest(self.evidence)

    def statement(self) -> bytes:
        fields = asdict(self)
        del fields["evidence"]
        return _encode("commitment", fields)

    @property
    def digest(self) -> str:
        return sha256(_encode("event", asdict(self))).hexdigest()


def replay(
    events: tuple[Event, ...], expected: str, now: int, fetch: Fetch, verify: Verify
) -> Event:
    """Rebuild one contribution's responsibility history from an independently pinned tip."""
    _time(now)
    _digest(expected)
    if type(events) is not tuple or not 1 <= len(events) <= 4096:
        raise ValueError("invalid history length")
    prior = None
    for event in events:
        if (
            type(event) is not Event
            or event.at > now
            or event.previous != (prior.digest if prior else None)
        ):
            raise ValueError("broken history")
        if prior is None:
            if event.phase != Phase.PROPOSED:
                raise ValueError("missing proposal")
        else:
            if (
                event.at < prior.at
                or event.intent != prior.intent
                or event.effect != prior.effect
                or event.contribution != prior.contribution
            ):
                raise ValueError("changed contribution or time reversal")
            if event.participant == prior.participant:
                if transition(prior.phase, event.phase) != P:
                    raise ValueError("invalid lifecycle transition")
            elif replacement(prior.phase, event.phase) != P:
                raise ValueError("replacement requires closed commitment and fresh proposal")
        _check(event.evidence, event.statement(), fetch, verify)
        prior = event
    if prior is None or prior.digest != expected:
        raise ValueError("history tip mismatch")
    return prior


def resume(
    events: tuple[Event, ...],
    expected: str,
    snapshot: Acquisition | LocalAcquisition,
    current_digest: str,
    now: int | BootSample,
    fetch: Fetch,
    verify: Verify,
) -> Decision:
    if type(snapshot) not in (Acquisition, LocalAcquisition) or snapshot.tip != expected:
        raise ValueError("unbound history")
    if type(snapshot) is LocalAcquisition:
        snapshot.check(now, current_digest)
        def check_event(statement, data):
            return verify(local_statement(now.epoch, statement), data)
        tip = replay(events, expected, now.ticks, fetch, check_event)
    else:
        tip = replay(events, expected, now, fetch, verify)
    request = Request(tip.participant, tip.intent, (tip.effect,))
    decision = snapshot.evaluate(request, now=now, current_digest=current_digest)
    accepted = P if tip.phase == Phase.ACCEPTED else U if tip.phase == Phase.PROPOSED else F
    if continuation(P, accepted, decision.eligible) != P or decision.outcome != Response.PROCEED:
        raise ValueError("continuation requires acceptance and current independent eligibility")
    return decision


def pinned_verifier(bindings: Mapping[str, str]) -> Verify:
    """Freeze independently established statement digest -> evidence digest pins."""
    if len(bindings) > 70000:
        raise ValueError("too many evidence pins")
    pins = dict(bindings)
    for key, value in pins.items():
        _digest(key)
        _digest(value)

    def verify(statement: bytes, data: bytes) -> bool:
        return pins.get(sha256(statement).hexdigest()) == sha256(data).hexdigest()

    return verify


@dataclass(frozen=True, slots=True)
class BootSample:
    """Provider-owned boot identity and elapsed nanoseconds, including suspend."""
    epoch: str
    ticks: int

    def __post_init__(self):
        _ids(self.epoch)
        _time(self.ticks)


def local_statement(epoch: str, statement: bytes) -> bytes:
    """Domain-separate observation and commitment signatures from wall time."""
    _ids(epoch)
    return _encode(LOCAL_ROOT, [epoch, json.loads(statement)])


def local_head_statement(epoch: str, head: Head, tip: str | None = None) -> bytes:
    """The root authenticates the complete snapshot, predecessor and optional history."""
    if tip is not None:
        _digest(tip)
    return local_statement(epoch, _encode("local-head", [asdict(head), tip]))


def local_freshness(candidate: Head, checkpoint: Head, floor: BootSample,
                    sample: BootSample, start: int, end: int) -> Verdict:
    """Call only for an independently authenticated candidate and pinned root."""
    _time(start)
    _time(end)
    if start >= end:
        raise ValueError("invalid monotonic interval")
    epoch = "SameBoot" if sample.epoch == floor.epoch else "ChangedBoot"
    window = "Current" if start <= sample.ticks < end else "Outside"
    if sample.ticks < floor.ticks:
        window = "Reversed"
    return _freshness("LocalRootMonotonic", candidate, checkpoint, epoch, window, P)


@dataclass(frozen=True, slots=True)
class LocalAcquisition:
    """A boot-scoped acquisition cannot be used with a wall-clock timestamp."""
    snapshot: Snapshot
    tip: str | None
    floor: BootSample

    def check(self, sample: BootSample, current_digest: str) -> None:
        if (type(sample) is not BootSample or self.floor.epoch != sample.epoch
                or not self.floor.ticks <= sample.ticks < self.snapshot.end
                or current_digest != self.snapshot.digest):
            raise ValueError("stale or unbound local acquisition")

    def evaluate(self, request: Request, now: BootSample, current_digest: str) -> Decision:
        self.check(now, current_digest)
        result = self.snapshot.evaluate(request, now=now.ticks, current_digest=current_digest)
        return replace(result, freshness_basis=LOCAL_ROOT, boot_epoch=now.epoch)


def acquire_local(
    candidate: Head, checkpoint: Head, rows: tuple[Relation, ...], *,
    floor: BootSample, sample: BootSample, start: int, end: int,
    root_evidence: str, fetch: Fetch, verify_root: Verify, verify: Verify,
    tip: str | None = None,
    native_index=None,
) -> LocalAcquisition:
    """Verify the local root and every row. The provider persists and rechecks the boot floor."""
    if local_freshness(candidate, checkpoint, floor, sample, start, end) != P:
        raise ValueError("local checkpoint, boot epoch or monotonic interval mismatch")
    snap = Snapshot(candidate.policy, candidate.generation, start, end, rows, native_index=native_index)
    if snap.digest != candidate.digest:
        raise ValueError("local snapshot mismatch")
    _check(root_evidence, local_head_statement(sample.epoch, candidate, tip), fetch, verify_root)
    for row in rows:
        statement = observation(row, candidate.policy, candidate.generation, start, end, tip)
        _check(row.evidence, local_statement(sample.epoch, statement), fetch, verify)
    return LocalAcquisition(snap, tip, sample)
