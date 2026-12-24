"""Verified scope delegation over an immutable exact-effect snapshot."""

from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from types import MappingProxyType
from typing import Mapping

from ._finite import lookup
from .continuity import Fetch, Verify, _check, _digest, _encode
from .relations import (Decision, Effect, Finding, Request, Snapshot, Verdict,
                        _decision, _ids, _time, combine_verdict, eligibility)

MAX_DEPTH = 64
NAMESPACES = frozenset({
    "repo", "worktree", "path", "project", "service", "device", "image", "package", "job",
    "worker", "host", "guest", "session", "capability", "store", "binary",
    "boot-generation", "artifact", "daemon", "init", "machine", "package_manager", "agent",
})


def identity(namespace: str, name: str) -> str:
    """Construct an exact identifier. Processes require a separate start marker."""
    _ids(namespace, name)
    if namespace not in NAMESPACES:
        raise ValueError("unsupported namespace")
    result = f"{namespace}:{name}"
    _ids(result)
    return result


def process_identity(pid: int, start_marker: str) -> str:
    _time(pid)
    _ids(start_marker)
    if not pid or ":" in start_marker or start_marker == "start-":
        raise ValueError("invalid process identity")
    result = f"process:{pid}:{start_marker}"
    _ids(result)
    return result


def _typed(value: str) -> None:
    _ids(value)
    namespace, _, name = value.partition(":")
    if namespace == "process":
        pid, _, marker = name.partition(":")
        # Phase I also uses pid-N:start-M. Keep the two spellings distinct.
        number = pid.removeprefix("pid-")
        if not number.isdecimal() or str(int(number)) != number:
            raise ValueError("invalid process identity")
        if pid != number and not marker.startswith("start-"):
            raise ValueError("invalid start marker")
        if not marker or marker == "start-":
            raise ValueError("invalid process identity")
        process_identity(int(number), marker)
    else:
        identity(namespace, name)


@dataclass(frozen=True, slots=True)
class Delegation:
    participant: str
    intent: str
    parent: Effect
    child: Effect
    verdict: Verdict
    evidence: str

    def __post_init__(self):
        _typed(self.participant)
        _ids(self.intent)
        _digest(self.evidence)
        if type(self.parent) is not Effect or type(self.child) is not Effect:
            raise ValueError("expected exact effects")
        _typed(self.parent.resource)
        _typed(self.child.resource)
        if self.parent.kind != self.child.kind or type(self.verdict) is not Verdict:
            raise ValueError("invalid delegation or changed operation")

    def statement(self, snapshot: str) -> bytes:
        _digest(snapshot)
        fields = asdict(self)
        del fields["evidence"]
        return _encode("scope-delegation", [snapshot, fields])


@dataclass(frozen=True, slots=True)
class Trace:
    effect: Effect
    edges: tuple[Delegation, ...]
    observations: tuple[Finding, ...]
    problems: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Projection:
    decision: Decision
    traces: tuple[Trace, ...]


@dataclass(frozen=True, slots=True, init=False)
class Hierarchy:
    base: Snapshot
    digest: str
    _parents: Mapping[tuple[str, str, Effect], tuple[Delegation, ...]]

    def __init__(self, base: Snapshot, edges: tuple[Delegation, ...], *, fetch: Fetch, verify: Verify):
        if type(base) is not Snapshot or type(edges) is not tuple or len(edges) > 65536:
            raise ValueError("invalid hierarchy input")
        groups = {}
        rows = []
        for edge in edges:
            if type(edge) is not Delegation:
                raise ValueError("invalid delegation")
            group = groups.setdefault((edge.participant, edge.intent, edge.child), [])
            if len(group) >= 32 or edge in group:
                raise ValueError("duplicate or excessive delegations")
            statement = edge.statement(base.digest)
            _check(edge.evidence, statement, fetch, verify)
            group.append(edge)
            rows.append((statement.decode(), edge.evidence))
        index = {k: tuple(sorted(v, key=lambda e: (e.parent, e.verdict, e.evidence)))
                 for k, v in groups.items()}
        digest = sha256(_encode("hierarchy", [base.digest, sorted(rows)])).hexdigest()
        object.__setattr__(self, "base", base)
        object.__setattr__(self, "digest", digest)
        object.__setattr__(self, "_parents", MappingProxyType(index))

    def _route(self, request, leaf):
        current = leaf
        seen, nodes = set(), []
        while current not in seen:
            seen.add(current)
            nodes.append(current)
            incoming = self._parents.get((request.participant, request.intent, current), ())
            if not incoming:
                return nodes, None
            if len({e.parent for e in incoming}) != 1:
                return nodes, "ambiguous-parent"
            if len(nodes) > MAX_DEPTH:
                return nodes, "depth-limit"
            current = incoming[0].parent
        return nodes, "cycle"

    def _resolve(self, request, leaf, fresh, route):
        nodes, problem = route
        steps, edges, observations, problems = [], [], [], []
        parent = Verdict.UNKNOWN
        for current in nodes:
            facts = self.base._facts(request, current)
            observations.extend(facts)
            incoming = self._parents.get((request.participant, request.intent, current), ())
            if not incoming:
                if current != nodes[-1] or problem:
                    raise ValueError("inconsistent traversal terminal")
                if not facts[0].evidence:
                    problems.append("missing-root-right")
                resolved = facts
                parent = eligibility(*(f.verdict for f in facts[:-1]))
                break
            edges.extend(incoming)
            steps.append((facts, combine_verdict(*(e.verdict for e in incoming))))
        else:
            if not problem:
                raise ValueError("incomplete native traversal")
            problems.append(problem)

        for facts, edge in reversed(steps):
            direct = facts[0]
            local = direct.verdict.value if direct.evidence else "Absent"
            right = Verdict(lookup("hierarchy.delegated_right", parent, edge, local))
            resolved = (replace(direct, verdict=right), *facts[1:])
            parent = eligibility(*(f.verdict for f in resolved[:-1]))
        if steps:
            refs = {e.evidence for e in edges}
            refs.update(ref for f in observations if f.dimension != "coordination" for ref in f.evidence)
            resolved = (replace(resolved[0], evidence=tuple(sorted(refs))), *resolved[1:])
        if fresh != Verdict.PASS:
            problems.append("stale-snapshot")
        return resolved, Trace(leaf, tuple(edges), tuple(observations), tuple(problems))

    def evaluate(self, request: Request, *, now: int, current_digest: str, native_index=None) -> Projection:
        """One all-effects decision. The caller independently selects the current hierarchy digest."""
        _time(now)
        _digest(current_digest)
        if type(request) is not Request:
            raise ValueError("expected request")
        _typed(request.participant)
        fresh = (Verdict.PASS if current_digest == self.digest and self.base.start <= now < self.base.end
                 else Verdict.UNKNOWN)
        groups, traces = [], []
        effects = sorted(request.effects)
        for effect in effects:
            _typed(effect.resource)
        routes = native_index.routes(request, effects, self._parents, self.digest) if native_index is not None else None
        for effect in effects:
            route = routes[effect] if routes is not None else self._route(request, effect)
            facts, trace = self._resolve(request, effect, fresh, route)
            traces.append(trace)
            groups.append(facts)
        return Projection(_decision(request, self.digest, now, fresh, tuple(groups)), tuple(traces))
