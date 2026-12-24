"""Connection-local, revocable request handles for authenticated services.

Only the trusted service selects the peer, ceiling, provider and lifetime.
No method performs an effect or changes process grants.
"""

import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

from . import provider
from ._finite import lookup, truth
from .relations import Decision, Request, Response, Verdict, _ids, _time


class Refused(PermissionError):
    """A request did not receive authority. Preserve the provider response."""

    def __init__(self, outcome: Response, reason: str):
        self.outcome = outcome
        super().__init__(reason)


def _require(bound: bool, live: bool, current: bool, decision: Response, reason: str):
    outcome = Response(lookup("attenuation.attenuate", truth(bound), truth(live),
                              truth(current), decision.value))
    if outcome != Response.PROCEED:
        raise Refused(outcome, reason)


@dataclass(frozen=True, slots=True)
class _Grant:
    request_id: str
    request: Request
    deadline: int


class Connection:
    """One instance per authenticated transport connection. Close on disconnect."""

    def __init__(self, config: Path, *, peer: str, ceiling: Request, lifetime_ns: int, native_index=None):
        _ids(peer)
        _time(lifetime_ns)
        if type(ceiling) is not Request or ceiling.participant != peer or not lifetime_ns:
            raise ValueError("expected a positive lifetime and the authenticated peer's ceiling")
        self._owner = os.getpid()
        self._config = Path(config)
        self._native_index = native_index
        self._ceiling = ceiling
        self._lock = Lock()
        self._pending: dict[str, _Grant] = {}
        self._checking: set[str] = set()
        self._closed = False
        self._last = time.monotonic_ns()
        self._deadline = self._last + lifetime_ns
        self._source = self._evaluate(ceiling)
        _require(self._source.request == ceiling, self._tick() < self._deadline,
                 self._source.freshness == Verdict.PASS, self._source.outcome,
                 "connection ceiling not established")

    def _evaluate(self, request: Request) -> Decision:
        if self._native_index is None:
            return provider.evaluate(self._config, request)
        return provider.evaluate(self._config, request, native_index=self._native_index)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _check_owner(self):
        if os.getpid() != self._owner:
            raise Refused(Response.DECLINE, "connection belongs to another process")

    def _tick(self):
        now = time.monotonic_ns()
        if now < self._last:
            self._closed = True
            self._pending.clear()
            raise Refused(Response.DECLINE, "connection clock reversed")
        self._last = now
        return now

    def issue(self, request_id: str, request: Request, *, lifetime_ns: int) -> str:
        """Reserve a one-use handle. It cannot authorize an effect by itself."""
        self._check_owner()
        _ids(request_id)
        _time(lifetime_ns)
        if not lifetime_ns or type(request) is not Request:
            raise ValueError("expected a positive lifetime and exact request")
        bound = (request.participant == self._ceiling.participant
                 and request.intent == self._ceiling.intent
                 and set(request.effects).issubset(self._ceiling.effects))
        with self._lock:
            now = self._tick()
            _require(bound, not self._closed and now < self._deadline, True,
                     self._source.outcome, "closed connection or request outside ceiling")
            self._pending = {k: v for k, v in self._pending.items() if now < v.deadline}
            if len(self._pending.keys() | self._checking) >= 64:
                raise Refused(Response.OBSERVE, "pending request limit")
            if any(g.request_id == request_id for g in self._pending.values()):
                raise Refused(Response.DECLINE, "request already pending")
            handle = secrets.token_urlsafe(32)
            self._pending[handle] = _Grant(request_id, request, min(self._deadline, now + lifetime_ns))
            return handle

    def revoke(self, handle: str) -> None:
        self._check_owner()
        with self._lock:
            self._pending.pop(handle, None)

    def close(self) -> None:
        self._check_owner()
        with self._lock:
            self._closed = True
            self._pending.clear()

    def redeem(self, handle: str, request_id: str, request: Request) -> Decision:
        """Recheck the signed provider outside the lock, then consume exactly once."""
        self._check_owner()
        _ids(handle, request_id)
        if type(request) is not Request:
            raise ValueError("expected an exact request")
        with self._lock:
            grant = self._pending.get(handle)
            if grant is None or handle in self._checking:
                raise Refused(Response.DECLINE, "unknown or consumed handle")
            _require((grant.request_id, grant.request) == (request_id, request),
                     not self._closed and self._tick() < grant.deadline, True,
                     self._source.outcome, "request mismatch or expired handle")
            self._checking.add(handle)
        try:
            decision = self._evaluate(request)
        except BaseException:
            with self._lock:
                self._checking.discard(handle)
                self._pending.pop(handle, None)
            raise
        with self._lock:
            self._checking.discard(handle)
            live = (self._pending.pop(handle, None) is grant and not self._closed
                    and self._tick() < grant.deadline)
            source = self._source
            current = (decision.snapshot == source.snapshot
                       and decision.freshness_basis == source.freshness_basis
                       and decision.boot_epoch == source.boot_epoch
                       and decision.observed_at >= source.observed_at
                       and decision.freshness == Verdict.PASS)
            _require(decision.request == request, live, current, decision.outcome,
                     "revoked, stale or no longer authorized")
            return decision
