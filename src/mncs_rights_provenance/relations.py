"""Exact, non-transitive relations over verified provider observations.

Requests cannot supply policy or select required dimensions. A snapshot is a
trusted input, never a credential. Decisions describe proposed effects only.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256
from types import MappingProxyType

from ._finite import lookup


class Verdict(StrEnum):
    PASS = "Pass"
    FAIL = "Fail"
    UNKNOWN = "Unknown"


class Response(StrEnum):
    PROCEED = "Proceed"
    OBSERVE = "Observe"
    COORDINATE = "Coordinate"
    DECLINE = "Decline"


DIMENSIONS = (
    "right",
    "constraint",
    "responsibility",
    "obligation",
    "provenance",
    "integrity",
    "coordination",
)


def combine_verdict(*values: Verdict) -> Verdict:
    if not values or any(type(v) is not Verdict for v in values):
        raise ValueError("expected one or more verdicts")
    result = values[0]
    for value in values[1:]:
        result = Verdict(lookup("relations.combine_verdict", result, value))
    return result


def eligibility(
    right: Verdict,
    constraint: Verdict,
    responsibility: Verdict,
    obligation: Verdict,
    provenance: Verdict,
    integrity: Verdict,
) -> Verdict:
    values = (right, constraint, responsibility, obligation, provenance, integrity)
    if any(type(v) is not Verdict for v in values):
        raise ValueError("invalid verdict")
    return Verdict(lookup("relations.eligibility", *values))


def response(eligible: Verdict, coordination: Verdict) -> Response:
    if type(eligible) is not Verdict or type(coordination) is not Verdict:
        raise ValueError("invalid verdict")
    return Response(lookup("relations.response", eligible, coordination))


def _ids(*values: str) -> None:
    for value in values:
        if (
            type(value) is not str
            or not 1 <= len(value) <= 256
            or not value.isprintable()
            or value.strip() != value
            or "*" in value
        ):
            raise ValueError("expected bounded exact identifier")


def _time(value: int) -> None:
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError("invalid time or generation")


@dataclass(frozen=True, order=True, slots=True)
class Effect:
    resource: str
    revision: str
    kind: str

    def __post_init__(self) -> None:
        _ids(self.resource, self.revision, self.kind)


@dataclass(frozen=True, slots=True)
class Request:
    participant: str
    intent: str
    effects: tuple[Effect, ...]

    def __post_init__(self) -> None:
        _ids(self.participant, self.intent)
        if (
            type(self.effects) is not tuple
            or not 1 <= len(self.effects) <= 64
            or any(type(e) is not Effect for e in self.effects)
            or len(set(self.effects)) != len(self.effects)
        ):
            raise ValueError("expected 1..64 distinct effects")


@dataclass(frozen=True, slots=True)
class Relation:
    participant: str
    intent: str
    effect: Effect
    dimension: str
    verdict: Verdict
    evidence: str

    def __post_init__(self) -> None:
        _ids(self.participant, self.intent, self.dimension, self.evidence)
        if (
            type(self.effect) is not Effect
            or self.dimension not in DIMENSIONS
            or type(self.verdict) is not Verdict
        ):
            raise ValueError("invalid relation")


@dataclass(frozen=True, slots=True)
class Finding:
    effect: Effect
    dimension: str
    verdict: Verdict
    evidence: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Decision:
    request: Request
    snapshot: str
    observed_at: int
    eligible: Verdict
    coordination: Verdict
    outcome: Response
    findings: tuple[Finding, ...]
    freshness: Verdict
    freshness_basis: str | None = None
    boot_epoch: str | None = None


Key = tuple[str, str, Effect, str]


@dataclass(frozen=True, slots=True, init=False)
class Snapshot:
    policy: str
    generation: int
    start: int
    end: int
    digest: str
    _index: Mapping[Key, Finding]

    def __init__(
        self, policy: str, generation: int, start: int, end: int, relations: tuple[Relation, ...],
        *, native_index=None,
    ) -> None:
        _ids(policy)
        for value in (generation, start, end):
            _time(value)
        if start >= end or type(relations) is not tuple or len(relations) > 65536:
            raise ValueError("invalid snapshot interval or size")
        if any(type(r) is not Relation for r in relations):
            raise ValueError("invalid relation")
        ids = native_index.intern(relations) if native_index is not None else None
        groups = {}
        rows = []
        for i, r in enumerate(relations):
            e = r.effect
            key = (r.participant, r.intent, e, r.dimension)
            group = groups.setdefault(ids[i] if ids is not None else key, [])
            if len(group) >= 32:
                raise ValueError("too many observations per relation")
            group.append(r)
            rows.append(
                (
                    r.participant,
                    r.intent,
                    e.resource,
                    e.revision,
                    e.kind,
                    r.dimension,
                    r.verdict.value,
                    r.evidence,
                )
            )
        if ids is not None:
            by_key = {(g[0].participant, g[0].intent, g[0].effect, g[0].dimension): g
                      for g in groups.values()}
            if len(by_key) != len(groups):
                raise ValueError("native index split an exact relation")
            groups = by_key
        index = {
            k: Finding(
                k[2],
                k[3],
                combine_verdict(*(r.verdict for r in group)),
                tuple(sorted(r.evidence for r in group)),
            )
            for k, group in groups.items()
        }
        payload = json.dumps(
            ["mncs.rights.relations/1", policy, generation, start, end, sorted(rows)],
            separators=(",", ":"),
        )
        object.__setattr__(self, "digest", sha256(payload.encode()).hexdigest())
        object.__setattr__(self, "_index", MappingProxyType(index))
        object.__setattr__(self, "policy", policy)
        object.__setattr__(self, "generation", generation)
        object.__setattr__(self, "start", start)
        object.__setattr__(self, "end", end)

    def evaluate(self, request: Request, *, now: int, current_digest: str) -> Decision:
        """Caller supplies time and independently selected current snapshot digest."""
        _time(now)
        _ids(current_digest)
        if type(request) is not Request:
            raise ValueError("invalid request")
        fresh = (
            Verdict.PASS
            if self.start <= now < self.end and self.digest == current_digest
            else Verdict.UNKNOWN
        )
        groups = tuple(self._facts(request, effect) for effect in sorted(request.effects))
        return _decision(request, self.digest, now, fresh, groups)

    def _facts(self, request: Request, effect: Effect) -> tuple[Finding, ...]:
        prefix = (request.participant, request.intent, effect)
        return tuple(self._index.get((*prefix, dim), Finding(effect, dim, Verdict.UNKNOWN, ()))
                     for dim in DIMENSIONS)


def _decision(request: Request, digest: str, now: int, fresh: Verdict,
              groups: tuple[tuple[Finding, ...], ...]) -> Decision:
    """Apply the same atomic fold to exact and explicitly delegated effects."""
    eligible, coordination = fresh, Verdict.PASS
    for facts in groups:
        eligible = combine_verdict(eligible, eligibility(*(f.verdict for f in facts[:-1])))
        coordination = combine_verdict(coordination, facts[-1].verdict)
    return Decision(request, digest, now, eligible, coordination, response(eligible, coordination),
                    tuple(f for facts in groups for f in facts), fresh)


class Phase(StrEnum):
    PROPOSED = "Proposed"
    ACCEPTED = "Accepted"
    RELEASED = "Released"
    REVOKED = "Revoked"
    COMPLETED = "Completed"


def transition(before: Phase, after: Phase) -> Verdict:
    if type(before) is not Phase or type(after) is not Phase:
        raise ValueError("invalid phase")
    return Verdict(lookup("relations.transition", before, after))


def continuation(history: Verdict, acceptance: Verdict, rights: Verdict) -> Verdict:
    values = (history, acceptance, rights)
    if any(type(v) is not Verdict for v in values):
        raise ValueError("invalid verdict")
    return Verdict(lookup("relations.continuation", *values))


def reconcile(agreement: Verdict, freshness: Verdict, continuity: Verdict) -> Verdict:
    values = (agreement, freshness, continuity)
    if any(type(v) is not Verdict for v in values):
        raise ValueError("invalid verdict")
    return Verdict(lookup("relations.reconcile", *values))


def replacement(before: Phase, after: Phase) -> Verdict:
    if type(before) is not Phase or type(after) is not Phase:
        raise ValueError("invalid phase")
    return Verdict(lookup("relations.replacement", before, after))
