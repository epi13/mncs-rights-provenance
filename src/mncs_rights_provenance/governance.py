"""Canonical rights, responsibilities, provenance, and verified transitions.

This module is the single host mirror of the MNCS-language governance core.
It composes scoped authority grants, explicit accepted responsibilities,
content-addressed provenance records, and state-machine transitions into
tri-state decisions. Only a fully verified transition emits a receipt; unknown
or missing facts never become permission, and receipts are chained by digest so
a consumer cannot silently replace one verified history with another.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from .canonical import digest_prefixed
from .promotion import VERDICT_FAIL, VERDICT_PASS, VERDICT_UNKNOWN, VERDICTS, combine_verdict

GRANT_SCHEMA = "mncs.rights.authority-grant/1"
RESPONSIBILITY_SCHEMA = "mncs.rights.responsibility/1"
PROVENANCE_SCHEMA = "mncs.rights.provenance-record/1"
TRANSITION_SCHEMA = "mncs.rights.transition-request/1"
RECEIPT_SCHEMA = "mncs.rights.transition-receipt/1"
DECISION_SCHEMA = "mncs.rights.governance-decision/1"

GRANT_STATES = (
    "active",
    "pending",
    "expired",
    "revoked",
    "superseded",
    "incomplete",
)
RESPONSIBILITY_STATES = (
    "accepted",
    "proposed",
    "declined",
    "released",
    "revoked",
    "expired",
    "incomplete",
)
_SCOPE_KINDS = ("workspace", "repository", "worktree", "project", "path", "artifact")
_TERMINAL_GRANT_STATES = frozenset({"revoked", "expired", "superseded"})
_TERMINAL_RESPONSIBILITY_STATES = frozenset(
    {"declined", "released", "revoked", "expired"}
)


class GovernanceError(ValueError):
    """A governance record is structurally malformed."""


def _text(value: Any, field: str, *, required: bool = True, limit: int = 512) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > limit or "\x00" in value:
        raise GovernanceError(f"{field} must be bounded nonempty text")
    return value


def _actor_id(value: Any, field: str = "actor") -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return _text(value, field)
    if isinstance(value, Mapping):
        for key in ("participant_ref", "id", "name", "digest"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return _text(candidate, f"{field}.{key}")
        return None
    raise GovernanceError(f"{field} must be an identity string or object")


def _timestamp(value: Any, field: str, *, default: int | None = None) -> int | None:
    if value is None:
        return default
    if isinstance(value, bool):
        raise GovernanceError(f"{field} must be a timestamp")
    if isinstance(value, (int, float)):
        if value < 0:
            raise GovernanceError(f"{field} must not be negative")
        return int(value)
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise GovernanceError(f"{field} must be an ISO timestamp or epoch seconds") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return int(parsed.timestamp())
    raise GovernanceError(f"{field} must be an ISO timestamp or epoch seconds")


def _current_time(now: Any) -> int:
    if now is None:
        return int(datetime.now(UTC).timestamp())
    value = _timestamp(now, "now")
    assert value is not None
    return value


def _evidence_list(value: Any, field: str = "evidence", *, required: bool = False) -> list[dict[str, Any]]:
    if value is None:
        if required:
            raise GovernanceError(f"{field} must be a nonempty list")
        return []
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise GovernanceError(f"{field} must be a list")
    items: list[dict[str, Any]] = []
    for position, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise GovernanceError(f"{field}[{position}] must be an object")
        normalized: dict[str, Any] = {}
        for key in ("kind", "ref", "digest", "source", "note"):
            raw = item.get(key)
            if raw is not None:
                normalized[key] = _text(raw, f"{field}[{position}].{key}", limit=1024)
        if not normalized.get("digest") and not normalized.get("ref"):
            raise GovernanceError(f"{field}[{position}] needs a digest or reference")
        items.append(normalized)
    if required and not items:
        raise GovernanceError(f"{field} must be a nonempty list")
    return items


def normalize_scope(scope: Any) -> dict[str, Any]:
    """Normalize an explicit scope. Missing or unknown scope stays unknown."""
    if isinstance(scope, str):
        scope = {"kind": "artifact", "reference": scope}
    if not isinstance(scope, Mapping):
        raise GovernanceError("scope must be an object")
    kind = scope.get("kind")
    if kind not in _SCOPE_KINDS:
        raise GovernanceError(f"unsupported scope kind {kind!r}")
    result: dict[str, Any] = {"kind": kind}
    for key in ("repository", "checkout", "project", "reference"):
        raw = scope.get(key)
        if raw is not None:
            result[key] = _text(raw, f"scope.{key}")
    paths = scope.get("paths")
    if paths is not None:
        if not isinstance(paths, list) or not paths:
            raise GovernanceError("scope.paths must be a nonempty list")
        cleaned = []
        for position, path in enumerate(paths):
            text = _text(path, f"scope.paths[{position}]", limit=1024)
            assert text is not None
            if text.startswith("/") or any(part in {"", ".", ".."} for part in text.split("/")):
                raise GovernanceError("scope.paths must be repository-relative")
            cleaned.append(text)
        result["paths"] = sorted(set(cleaned))
    required_key = {
        "workspace": None,
        "repository": "repository",
        "worktree": "checkout",
        "project": "project",
        "path": "repository",
        "artifact": "reference",
    }[kind]
    if required_key is not None and not result.get(required_key):
        raise GovernanceError(f"{kind} scope requires {required_key}")
    if kind == "path" and not result.get("paths"):
        raise GovernanceError("path scope requires paths")
    return result



def scope_level_verdict(grant_kind: str, request_kind: str, same_identity: bool) -> str:
    """Mirror the normative kind/identity coverage lattice."""
    if grant_kind not in _SCOPE_KINDS or request_kind not in _SCOPE_KINDS:
        raise GovernanceError("scope kind is invalid")
    if grant_kind == "workspace":
        return VERDICT_PASS
    if grant_kind == "repository" and request_kind in {"repository", "worktree", "project", "path"}:
        return VERDICT_PASS if same_identity else VERDICT_FAIL
    if grant_kind == "worktree" and request_kind in {"worktree", "path"}:
        return VERDICT_PASS if same_identity else VERDICT_FAIL
    if grant_kind == "project" and request_kind in {"project", "path"}:
        return VERDICT_PASS if same_identity else VERDICT_FAIL
    if grant_kind == request_kind:
        return VERDICT_PASS if same_identity else VERDICT_FAIL
    return VERDICT_FAIL


def scope_decision(grant_scope: Mapping[str, Any], request_scope: Mapping[str, Any]) -> dict[str, Any]:
    """Tri-state coverage decision for two normalized scopes."""
    if not grant_scope or not request_scope:
        return {"verdict": VERDICT_UNKNOWN, "reason": "scope is unspecified"}
    g_kind = grant_scope.get("kind")
    r_kind = request_scope.get("kind")
    if g_kind not in _SCOPE_KINDS or r_kind not in _SCOPE_KINDS:
        return {"verdict": VERDICT_UNKNOWN, "reason": "scope kind is unspecified"}
    if g_kind == "workspace":
        return {"verdict": VERDICT_PASS, "reason": "workspace grant covers request"}
    if g_kind == r_kind:
        if g_kind == "path":
            if grant_scope.get("repository") != request_scope.get("repository"):
                return {"verdict": VERDICT_FAIL, "reason": "repository scope mismatch"}
            grant_paths = [item for item in grant_scope.get("paths", []) if isinstance(item, str)]
            request_paths = [item for item in request_scope.get("paths", []) if isinstance(item, str)]
            covered = bool(request_paths) and all(
                any(
                    request == grant or request.startswith(grant.rstrip("/") + "/")
                    for grant in grant_paths
                )
                for request in request_paths
            )
            return {
                "verdict": VERDICT_PASS if covered else VERDICT_FAIL,
                "reason": "path scope covered" if covered else "requested path outside grant",
            }
        identity_key = {
            "repository": "repository",
            "worktree": "checkout",
            "project": "project",
            "artifact": "reference",
        }[g_kind]
        same = bool(grant_scope.get(identity_key)) and grant_scope.get(identity_key) == request_scope.get(identity_key)
        verdict = scope_level_verdict(g_kind, r_kind, same)
        return {
            "verdict": verdict,
            "reason": f"{g_kind} scope matches" if verdict == VERDICT_PASS else f"{g_kind} scope mismatch",
        }
    if g_kind == "repository" and r_kind in {"worktree", "project", "path"}:
        same = bool(grant_scope.get("repository")) and grant_scope.get("repository") == request_scope.get("repository")
        verdict = scope_level_verdict(g_kind, r_kind, same)
        return {
            "verdict": verdict,
            "reason": "repository grant covers narrower scope" if verdict == VERDICT_PASS else "repository scope mismatch",
        }
    if g_kind == "worktree" and r_kind == "path":
        same = bool(grant_scope.get("checkout")) and grant_scope.get("checkout") == request_scope.get("checkout")
        verdict = scope_level_verdict(g_kind, r_kind, same)
        return {
            "verdict": verdict,
            "reason": "worktree grant covers path" if verdict == VERDICT_PASS else "worktree checkout mismatch",
        }
    if g_kind == "project" and r_kind == "path":
        same = bool(grant_scope.get("project")) and grant_scope.get("project") == request_scope.get("project")
        verdict = scope_level_verdict(g_kind, r_kind, same)
        return {
            "verdict": verdict,
            "reason": "project grant covers path" if verdict == VERDICT_PASS else "project identity mismatch",
        }
    return {"verdict": VERDICT_FAIL, "reason": f"{g_kind} grant does not cover {r_kind} request"}


def normalize_grant(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise GovernanceError("authority grant must be an object")
    schema = value.get("schema_version", GRANT_SCHEMA)
    if schema != GRANT_SCHEMA:
        raise GovernanceError(f"unsupported authority grant schema {schema!r}")
    grant_id = _text(value.get("grant_id") or value.get("identity"), "grant_id")
    issuer = _actor_id(value.get("issuer"), "grant issuer")
    subject = _actor_id(value.get("subject"), "grant subject")
    if issuer is None or subject is None:
        raise GovernanceError("authority grant requires explicit issuer and subject identity")
    actions = value.get("actions")
    if not isinstance(actions, list) or not actions:
        raise GovernanceError("authority grant requires explicit actions")
    normalized_actions = sorted({_text(action, "grant action", limit=160) for action in actions})
    basis = _text(value.get("basis"), "grant basis")
    scope = normalize_scope(value.get("scope"))
    issued_at = _timestamp(value.get("issued_at"), "issued_at")
    effective_at = _timestamp(value.get("effective_at"), "effective_at", default=issued_at)
    if effective_at is None:
        raise GovernanceError("authority grant requires issued_at or effective_at")
    expires_at = _timestamp(value.get("expires_at"), "expires_at")
    effect = value.get("effect", "allow")
    if effect not in {"allow", "deny"}:
        raise GovernanceError("authority grant effect must be allow or deny")
    supersedes = value.get("supersedes", [])
    if not isinstance(supersedes, list) or not all(isinstance(item, str) and item for item in supersedes):
        raise GovernanceError("grant supersedes must be a list of grant identities")
    evidence = _evidence_list(value.get("evidence"))
    constraints = value.get("constraints", {})
    if not isinstance(constraints, Mapping):
        raise GovernanceError("grant constraints must be an object")
    normalized: dict[str, Any] = {
        "schema_version": GRANT_SCHEMA,
        "grant_id": grant_id,
        "issuer": issuer,
        "subject": subject,
        "actions": normalized_actions,
        "scope": scope,
        "basis": basis,
        "issued_at": issued_at if issued_at is not None else effective_at,
        "effective_at": effective_at,
        "expires_at": expires_at,
        "effect": effect,
        "supersedes": sorted(set(supersedes)),
        "evidence": evidence,
        "revoked": bool(value.get("revoked", False)),
    }
    if constraints:
        normalized["constraints"] = dict(constraints)
    return normalized


def grant_state(grant: Mapping[str, Any], now: int, *, superseded: int = 0) -> str:
    if grant.get("revoked"):
        return "revoked"
    if superseded:
        return "superseded"
    if not grant.get("evidence"):
        return "incomplete"
    effective = int(grant.get("effective_at", 0))
    expires = grant.get("expires_at")
    if now < effective:
        return "pending"
    if expires is not None and now >= int(expires):
        return "expired"
    return "active"


def grant_verdict(
    state: str,
    *,
    actor_matches: bool,
    scope_matches: bool,
    evidence_current: bool,
    effect: str = "allow",
) -> str:
    """Normative grant verdict mirroring the MNCS governance core."""
    if state not in GRANT_STATES:
        return VERDICT_FAIL
    if state in _TERMINAL_GRANT_STATES:
        return VERDICT_FAIL
    if not actor_matches or not scope_matches:
        return VERDICT_FAIL
    if state == "incomplete" or not evidence_current:
        return VERDICT_UNKNOWN
    if state == "pending":
        return VERDICT_UNKNOWN
    if state == "active":
        return VERDICT_FAIL if effect == "deny" else VERDICT_PASS
    return VERDICT_UNKNOWN


def _superseded_ids(grants: Sequence[Mapping[str, Any]]) -> set[str]:
    superseded: set[str] = set()
    for grant in grants:
        for target in grant.get("supersedes", []):
            if isinstance(target, str):
                superseded.add(target)
    return superseded


def _evaluate_grant_record(
    grant: Mapping[str, Any],
    *,
    actor: str | None,
    action: str,
    scope: Mapping[str, Any],
    now: int,
    superseded: bool,
    evidence_digest: str | None,
) -> dict[str, Any]:
    grant_subject = grant.get("subject")
    actor_matches = bool(actor) and actor == grant_subject
    scope_result = scope_decision(grant.get("scope", {}), scope)
    scope_matches = scope_result["verdict"] == VERDICT_PASS
    evidence = grant.get("evidence", [])
    expected = None
    constraints = grant.get("constraints") if isinstance(grant.get("constraints"), Mapping) else {}
    if isinstance(constraints, Mapping):
        expected = constraints.get("evidence_digest")
    if expected is None:
        digests = [item.get("digest") for item in evidence if isinstance(item, Mapping) and item.get("digest")]
        if evidence_digest is not None and digests:
            expected = digests[0]
    evidence_current = bool(evidence)
    if evidence_digest is not None and expected is not None:
        evidence_current = evidence_digest == expected
    state = grant_state(grant, now, superseded=1 if superseded else 0)
    verdict = grant_verdict(
        state,
        actor_matches=actor_matches,
        scope_matches=scope_matches,
        evidence_current=evidence_current,
        effect=str(grant.get("effect", "allow")),
    )
    reasons: list[str] = []
    if verdict != VERDICT_PASS:
        if not actor_matches:
            reasons.append("actor-mismatch")
        if scope_result["verdict"] == VERDICT_FAIL:
            reasons.append("scope-mismatch")
        elif scope_result["verdict"] == VERDICT_UNKNOWN:
            reasons.append("scope-unknown")
        if state != "active":
            reasons.append(f"grant-{state}")
        if not evidence_current:
            reasons.append("evidence-missing-or-stale")
        if grant.get("effect") == "deny" and state == "active" and actor_matches and scope_matches:
            reasons.append("explicit-deny")
    return {
        "grant_id": grant.get("grant_id"),
        "effect": grant.get("effect", "allow"),
        "state": state,
        "verdict": verdict,
        "actor_matches": actor_matches,
        "scope": scope_result,
        "evidence_current": evidence_current,
        "explicit_deny": bool(grant.get("effect") == "deny" and state == "active" and actor_matches and scope_matches),
        "reasons": sorted(set(reasons)),
    }


def evaluate_authority(
    grants: Sequence[Mapping[str, Any]],
    *,
    actor: Any,
    action: str,
    scope: Any,
    now: Any = None,
    evidence_digest: str | None = None,
) -> dict[str, Any]:
    """Evaluate explicit grants for one scoped action; default is non-pass."""
    if not isinstance(action, str) or not action:
        return {"verdict": VERDICT_FAIL, "reason": "action is missing", "grants": []}
    try:
        request_scope = normalize_scope(scope)
    except GovernanceError as exc:
        return {"verdict": VERDICT_UNKNOWN, "reason": str(exc), "grants": []}
    try:
        actor_id = _actor_id(actor)
    except GovernanceError as exc:
        return {"verdict": VERDICT_UNKNOWN, "reason": str(exc), "grants": []}
    moment = _current_time(now)
    normalized: list[dict[str, Any]] = []
    malformed: list[str] = []
    for position, raw in enumerate(grants or []):
        try:
            normalized.append(normalize_grant(raw))
        except GovernanceError as exc:
            malformed.append(f"grant[{position}]: {exc}")
    if not normalized:
        return {
            "verdict": VERDICT_FAIL if malformed else VERDICT_UNKNOWN,
            "reason": "no usable authority grant" if malformed else "no authority grant supplied",
            "grants": [],
            "problems": malformed,
        }
    superseded = _superseded_ids(normalized)
    evaluations: list[dict[str, Any]] = []
    for grant in normalized:
        if grant["subject"] != actor_id:
            continue
        if action not in grant["actions"] and "*" not in grant["actions"]:
            continue
        evaluation = _evaluate_grant_record(
            grant,
            actor=actor_id,
            action=action,
            scope=request_scope,
            now=moment,
            superseded=grant["grant_id"] in superseded,
            evidence_digest=evidence_digest,
        )
        evaluation["action_matches"] = True
        evaluations.append(evaluation)
    if not evaluations:
        return {
            "verdict": VERDICT_UNKNOWN,
            "reason": "no grant names the requested actor and action",
            "grants": [],
            "problems": malformed,
        }
    passing = [item for item in evaluations if item["verdict"] == VERDICT_PASS]
    denials = [item for item in evaluations if item.get("explicit_deny")]
    if denials:
        verdict = VERDICT_FAIL
    elif passing:
        verdict = VERDICT_PASS
    else:
        verdict = VERDICT_PASS
        for evaluation in evaluations:
            verdict = combine_verdict(verdict, evaluation["verdict"])
    reasons = sorted({reason for item in evaluations for reason in item["reasons"] if item["verdict"] != VERDICT_PASS or verdict != VERDICT_PASS})
    return {
        "verdict": verdict,
        "reason": "authority verified" if verdict == VERDICT_PASS else (", ".join(reasons) or "authority not established"),
        "actor": actor_id,
        "action": action,
        "scope": request_scope,
        "evaluated_at": moment,
        "grants": evaluations,
        "problems": malformed,
    }


def normalize_responsibility(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise GovernanceError("responsibility must be an object")
    schema = value.get("schema_version", RESPONSIBILITY_SCHEMA)
    if schema != RESPONSIBILITY_SCHEMA:
        raise GovernanceError(f"unsupported responsibility schema {schema!r}")
    responsibility_id = _text(value.get("responsibility_id") or value.get("identity"), "responsibility_id")
    subject = _actor_id(value.get("subject"), "responsibility subject")
    assigned_by = _actor_id(value.get("assigned_by"), "responsibility assigner")
    if subject is None or assigned_by is None:
        raise GovernanceError("responsibility requires explicit subject and assigner")
    actions = value.get("actions")
    if not isinstance(actions, list) or not actions:
        raise GovernanceError("responsibility requires explicit actions")
    normalized_actions = sorted({_text(action, "responsibility action", limit=160) for action in actions})
    scope = normalize_scope(value.get("scope"))
    assigned_at = _timestamp(value.get("assigned_at"), "assigned_at")
    effective_at = _timestamp(value.get("effective_at"), "effective_at", default=assigned_at)
    if effective_at is None:
        raise GovernanceError("responsibility requires assigned_at or effective_at")
    expires_at = _timestamp(value.get("expires_at"), "expires_at")
    accepted_by = _actor_id(value.get("accepted_by"), "responsibility acceptor")
    accepted_at = _timestamp(value.get("accepted_at"), "accepted_at")
    normalized: dict[str, Any] = {
        "schema_version": RESPONSIBILITY_SCHEMA,
        "responsibility_id": responsibility_id,
        "subject": subject,
        "assigned_by": assigned_by,
        "actions": normalized_actions,
        "scope": scope,
        "basis": _text(value.get("basis", "explicit-assignment"), "responsibility basis"),
        "assigned_at": assigned_at if assigned_at is not None else effective_at,
        "effective_at": effective_at,
        "expires_at": expires_at,
        "accepted_by": accepted_by,
        "accepted_at": accepted_at,
        "acceptance_evidence": _evidence_list(value.get("acceptance_evidence")),
        "evidence": _evidence_list(value.get("evidence")),
        "declined": bool(value.get("declined", False)),
        "released": bool(value.get("released", False)),
        "revoked": bool(value.get("revoked", False)),
    }
    supersedes = value.get("supersedes", [])
    if not isinstance(supersedes, list) or not all(isinstance(item, str) and item for item in supersedes):
        raise GovernanceError("responsibility supersedes must be a list")
    normalized["supersedes"] = sorted(set(supersedes))
    if isinstance(value.get("delegated_from"), Mapping):
        normalized["delegated_from"] = dict(value["delegated_from"])
    return normalized


def accept_responsibility(
    responsibility: Mapping[str, Any],
    *,
    actor: Any,
    accepted_at: Any = None,
    evidence: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a copy with explicit recipient acceptance. No state is mutated."""
    normalized = normalize_responsibility(responsibility)
    actor_id = _actor_id(actor)
    if actor_id is None or actor_id != normalized["subject"]:
        raise GovernanceError("responsibility can only be accepted by its explicit subject")
    moment = _current_time(accepted_at)
    normalized["accepted_at"] = moment
    normalized["acceptance_evidence"] = _evidence_list(evidence, "acceptance_evidence", required=True)
    normalized["accepted_by"] = actor_id
    normalized["declined"] = False
    normalized["released"] = False
    normalized["revoked"] = False
    return normalized


def responsibility_state(
    responsibility: Mapping[str, Any],
    now: int,
    *,
    superseded: int = 0,
) -> str:
    if responsibility.get("revoked"):
        return "revoked"
    if responsibility.get("declined"):
        return "declined"
    if responsibility.get("released"):
        return "released"
    if superseded:
        return "released"
    if (
        not responsibility.get("accepted_by")
        or not responsibility.get("accepted_at")
        or not responsibility.get("acceptance_evidence")
    ):
        if not responsibility.get("accepted_by") and now < int(responsibility.get("effective_at", 0)):
            return "proposed"
        return "incomplete" if responsibility.get("accepted_by") else "proposed"
    if responsibility.get("accepted_by") != responsibility.get("subject"):
        return "incomplete"
    effective = int(responsibility.get("effective_at", 0))
    expires = responsibility.get("expires_at")
    if now < effective:
        return "proposed"
    if expires is not None and now >= int(expires):
        return "expired"
    return "accepted"


def responsibility_verdict(
    state: str,
    *,
    actor_matches: bool,
    scope_matches: bool,
) -> str:
    """Normative responsibility verdict mirroring the MNCS governance core."""
    if state not in RESPONSIBILITY_STATES:
        return VERDICT_FAIL
    if state in _TERMINAL_RESPONSIBILITY_STATES:
        return VERDICT_FAIL
    if not actor_matches or not scope_matches:
        return VERDICT_FAIL
    if state == "accepted":
        return VERDICT_PASS
    if state == "proposed":
        return VERDICT_UNKNOWN
    if state == "incomplete":
        return VERDICT_UNKNOWN
    return VERDICT_UNKNOWN


def evaluate_responsibility(
    responsibilities: Sequence[Mapping[str, Any]],
    *,
    actor: Any,
    action: str,
    scope: Any,
    now: Any = None,
) -> dict[str, Any]:
    """Evaluate explicit assigned-and-accepted responsibilities; no inference."""
    if not isinstance(action, str) or not action:
        return {"verdict": VERDICT_FAIL, "reason": "action is missing", "responsibilities": []}
    try:
        request_scope = normalize_scope(scope)
    except GovernanceError as exc:
        return {"verdict": VERDICT_UNKNOWN, "reason": str(exc), "responsibilities": []}
    try:
        actor_id = _actor_id(actor)
    except GovernanceError as exc:
        return {"verdict": VERDICT_UNKNOWN, "reason": str(exc), "responsibilities": []}
    moment = _current_time(now)
    normalized: list[dict[str, Any]] = []
    malformed: list[str] = []
    for position, raw in enumerate(responsibilities or []):
        try:
            normalized.append(normalize_responsibility(raw))
        except GovernanceError as exc:
            malformed.append(f"responsibility[{position}]: {exc}")
    if not normalized:
        return {
            "verdict": VERDICT_FAIL if malformed else VERDICT_UNKNOWN,
            "reason": "no usable responsibility" if malformed else "no responsibility supplied",
            "responsibilities": [],
            "problems": malformed,
        }
    superseded: set[str] = set()
    for item in normalized:
        superseded.update(item.get("supersedes", []))
    evaluations: list[dict[str, Any]] = []
    for item in normalized:
        if item["subject"] != actor_id:
            continue
        if action not in item["actions"] and "*" not in item["actions"]:
            continue
        scope_result = scope_decision(item["scope"], request_scope)
        actor_matches = bool(actor_id) and actor_id == item["subject"]
        state = responsibility_state(
            item, moment, superseded=1 if item["responsibility_id"] in superseded else 0,
        )
        verdict = responsibility_verdict(
            state,
            actor_matches=actor_matches,
            scope_matches=scope_result["verdict"] == VERDICT_PASS,
        )
        reasons: list[str] = []
        if verdict != VERDICT_PASS:
            if not actor_matches:
                reasons.append("actor-mismatch")
            if scope_result["verdict"] == VERDICT_FAIL:
                reasons.append("scope-mismatch")
            elif scope_result["verdict"] == VERDICT_UNKNOWN:
                reasons.append("scope-unknown")
            if state != "accepted":
                reasons.append(f"responsibility-{state}")
        evaluations.append({
            "responsibility_id": item["responsibility_id"],
            "state": state,
            "verdict": verdict,
            "actor_matches": actor_matches,
            "scope": scope_result,
            "reasons": sorted(set(reasons)),
        })
    if not evaluations:
        return {
            "verdict": VERDICT_UNKNOWN,
            "reason": "no responsibility names the requested actor and action",
            "responsibilities": [],
            "problems": malformed,
        }
    passing = [item for item in evaluations if item["verdict"] == VERDICT_PASS]
    if passing:
        verdict = VERDICT_PASS
    else:
        verdict = VERDICT_PASS
        for evaluation in evaluations:
            verdict = combine_verdict(verdict, evaluation["verdict"])
    reasons = sorted({reason for item in evaluations for reason in item["reasons"] if item["verdict"] != VERDICT_PASS})
    return {
        "verdict": verdict,
        "reason": "responsibility verified" if verdict == VERDICT_PASS else (", ".join(reasons) or "responsibility not established"),
        "actor": actor_id,
        "action": action,
        "scope": request_scope,
        "evaluated_at": moment,
        "responsibilities": evaluations,
        "problems": malformed,
    }


def compute_provenance_digest(record: Mapping[str, Any]) -> str:
    return digest_prefixed({key: value for key, value in record.items() if key != "content_digest"})


def seal_provenance_record(record: Mapping[str, Any]) -> dict[str, Any]:
    normalized = normalize_provenance_record(record, sealed=False)
    sealed = dict(normalized)
    sealed["content_digest"] = compute_provenance_digest(sealed)
    return sealed


def normalize_provenance_record(
    value: Mapping[str, Any], *, sealed: bool = True,
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise GovernanceError("provenance record must be an object")
    schema = value.get("schema_version", PROVENANCE_SCHEMA)
    if schema != PROVENANCE_SCHEMA:
        raise GovernanceError(f"unsupported provenance schema {schema!r}")
    record_id = _text(value.get("record_id") or value.get("identity"), "record_id")
    actor = _actor_id(value.get("actor"), "provenance actor")
    if actor is None:
        raise GovernanceError("provenance record requires explicit actor")
    action = _text(value.get("action"), "provenance action", limit=160)
    resource = normalize_scope(value.get("resource"))
    evidence = _evidence_list(value.get("evidence"), required=True)
    recorded_at = _timestamp(value.get("recorded_at"), "recorded_at")
    if recorded_at is None:
        raise GovernanceError("provenance record requires recorded_at")
    predecessor = value.get("predecessor_digest")
    if predecessor is not None:
        predecessor = _text(predecessor, "predecessor_digest", limit=160)
    normalized: dict[str, Any] = {
        "schema_version": PROVENANCE_SCHEMA,
        "record_id": record_id,
        "actor": actor,
        "action": action,
        "resource": resource,
        "evidence": evidence,
        "recorded_at": recorded_at,
        "predecessor_digest": predecessor,
    }
    if sealed:
        declared = value.get("content_digest")
        expected = compute_provenance_digest(normalized)
        normalized["content_digest"] = declared
        normalized["_expected_digest"] = expected
    return normalized


def verify_provenance_record(record: Mapping[str, Any]) -> dict[str, Any]:
    try:
        normalized = normalize_provenance_record(record, sealed=True)
    except GovernanceError as exc:
        return {"verdict": VERDICT_FAIL, "reason": str(exc), "record_id": None}
    declared = normalized.get("content_digest")
    expected = normalized.pop("_expected_digest")
    if not isinstance(declared, str) or declared != expected:
        return {
            "verdict": VERDICT_FAIL,
            "reason": "provenance digest mismatch",
            "record_id": normalized.get("record_id"),
            "expected_digest": expected,
            "declared_digest": declared,
        }
    normalized["content_digest"] = expected
    return {
        "verdict": VERDICT_PASS,
        "reason": "provenance record digest verified",
        "record": normalized,
        "content_digest": expected,
    }


def verify_provenance_chain(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Verify sealed records and explicit predecessor continuity."""
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)) or not records:
        return {"verdict": VERDICT_UNKNOWN, "reason": "no provenance records supplied", "records": []}
    verified: list[dict[str, Any]] = []
    previous: str | None = None
    problems: list[str] = []
    for position, record in enumerate(records):
        result = verify_provenance_record(record)
        if result["verdict"] != VERDICT_PASS:
            problems.append(f"record[{position}]: {result['reason']}")
            continue
        normalized = result["record"]
        predecessor = normalized.get("predecessor_digest")
        if position == 0 and predecessor is not None:
            problems.append(f"record[0]: unexpected predecessor {predecessor}")
        elif position > 0 and predecessor != previous:
            problems.append(f"record[{position}]: predecessor does not match prior digest")
        previous = result["content_digest"]
        verified.append(normalized)
    if problems:
        return {
            "verdict": VERDICT_FAIL,
            "reason": "; ".join(problems[:4]),
            "problems": problems,
            "records": verified,
            "head_digest": previous,
        }
    return {
        "verdict": VERDICT_PASS,
        "reason": "provenance chain verified",
        "records": verified,
        "head_digest": previous,
    }


def _precondition_check(precondition: Any) -> dict[str, Any]:
    if not isinstance(precondition, Mapping):
        return {"verdict": VERDICT_UNKNOWN, "reason": "precondition is unspecified"}
    expected = precondition.get("expected")
    actual = precondition.get("actual")
    if expected in (None, "") or actual in (None, ""):
        return {"verdict": VERDICT_UNKNOWN, "reason": "precondition expected/actual is missing"}
    if expected != actual:
        return {
            "verdict": VERDICT_FAIL,
            "reason": "precondition mismatch",
            "expected": expected,
            "actual": actual,
        }
    return {
        "verdict": VERDICT_PASS,
        "reason": "precondition matched",
        "expected": expected,
        "actual": actual,
    }


def _transition_state_check(
    from_state: Any,
    to_state: Any,
    allowed_transitions: Any,
) -> dict[str, Any]:
    if not isinstance(from_state, str) or not from_state or not isinstance(to_state, str) or not to_state:
        return {"verdict": VERDICT_FAIL, "reason": "transition states are missing"}
    if not isinstance(allowed_transitions, Mapping) or not allowed_transitions:
        return {"verdict": VERDICT_UNKNOWN, "reason": "allowed transitions are unspecified"}
    allowed = allowed_transitions.get(from_state)
    if not isinstance(allowed, (list, tuple, set, frozenset)):
        return {"verdict": VERDICT_FAIL, "reason": f"unknown source state {from_state!r}"}
    if to_state not in allowed:
        return {"verdict": VERDICT_FAIL, "reason": f"transition {from_state}->{to_state} is not legal"}
    return {"verdict": VERDICT_PASS, "reason": "transition is legal"}


def _transition_evidence_check(
    request_evidence: Any,
    provenance_records: Sequence[Mapping[str, Any]],
    precondition: Any,
) -> dict[str, Any]:
    try:
        required = _evidence_list(request_evidence, "evidence")
    except GovernanceError as exc:
        return {"verdict": VERDICT_FAIL, "reason": str(exc)}
    if not required:
        return {"verdict": VERDICT_UNKNOWN, "reason": "transition evidence is missing"}
    available: list[Mapping[str, Any]] = []
    for record in provenance_records:
        for item in record.get("evidence", []) if isinstance(record, Mapping) else []:
            if isinstance(item, Mapping):
                available.append(item)
    for item in required:
        def bound(candidate: Mapping[str, Any]) -> bool:
            compared = False
            for key in ("digest", "ref", "source"):
                wanted = item.get(key)
                if wanted is None:
                    continue
                compared = True
                if candidate.get(key) != wanted:
                    return False
            return compared
        if not any(bound(candidate) for candidate in available):
            return {
                "verdict": VERDICT_FAIL,
                "reason": "transition evidence is not bound by a verified provenance record",
            }
    if isinstance(precondition, Mapping):
        expected = precondition.get("expected")
        if isinstance(expected, str) and expected.startswith("sha256:"):
            if not any(
                item.get("digest") == expected or item.get("ref") == expected
                for item in required
            ):
                return {
                    "verdict": VERDICT_FAIL,
                    "reason": "precondition digest is not bound by transition evidence",
                }
    return {"verdict": VERDICT_PASS, "reason": "transition evidence is bound"}


def transition_verdict(
    authority: str,
    responsibility: str,
    provenance: str,
    state_legal: str,
    precondition: str,
    evidence: str,
    *,
    responsibility_required: bool = True,
) -> str:
    """Normative transition fold mirroring the MNCS governance core."""
    verdicts = [authority, provenance, state_legal, precondition, evidence]
    if responsibility_required:
        verdicts.append(responsibility)
    combined = VERDICT_PASS
    for verdict in verdicts:
        if verdict not in VERDICTS:
            return VERDICT_FAIL
        combined = combine_verdict(combined, verdict)
    return combined


def _request_digest(request: Mapping[str, Any]) -> str:
    return digest_prefixed(request)


def evaluate_transition(
    request: Mapping[str, Any],
    *,
    grants: Sequence[Mapping[str, Any]] | None = None,
    responsibilities: Sequence[Mapping[str, Any]] | None = None,
    provenance: Sequence[Mapping[str, Any]] | None = None,
    allowed_transitions: Mapping[str, Any] | None = None,
    now: Any = None,
    require_responsibility: bool = True,
    evidence_digest: str | None = None,
    previous_receipt_digest: str | None = None,
) -> dict[str, Any]:
    """Evaluate one explicit transition and emit a receipt only on PASS."""
    if not isinstance(request, Mapping):
        raise GovernanceError("transition request must be an object")
    schema = request.get("schema_version", TRANSITION_SCHEMA)
    if schema != TRANSITION_SCHEMA:
        raise GovernanceError(f"unsupported transition schema {schema!r}")
    transition_id = request.get("transition_id")
    if not isinstance(transition_id, str) or not transition_id:
        raise GovernanceError("transition_id is required")
    actor = _actor_id(request.get("actor"), "transition actor")
    action = _text(request.get("action"), "transition action", limit=160)
    try:
        scope = normalize_scope(request.get("resource"))
    except GovernanceError as exc:
        scope = None
        scope_error = str(exc)
    else:
        scope_error = None
    moment = _current_time(now if now is not None else request.get("decided_at"))
    authority = (
        evaluate_authority(
            grants if grants is not None else request.get("authority_grants", []),
            actor=actor,
            action=action,
            scope=scope if scope is not None else request.get("resource"),
            now=moment,
            evidence_digest=evidence_digest,
        )
        if scope is not None
        else {"verdict": VERDICT_UNKNOWN, "reason": scope_error, "grants": []}
    )
    if require_responsibility:
        responsibility = (
            evaluate_responsibility(
                responsibilities if responsibilities is not None else request.get("responsibilities", []),
                actor=actor,
                action=action,
                scope=scope,
                now=moment,
            )
            if scope is not None
            else {"verdict": VERDICT_UNKNOWN, "reason": scope_error, "responsibilities": []}
        )
    else:
        responsibility = {"verdict": VERDICT_PASS, "reason": "responsibility not required by explicit policy", "responsibilities": []}
    raw_provenance = provenance if provenance is not None else request.get("provenance_records", [])
    chain = verify_provenance_chain(raw_provenance)
    chain_records = chain.get("records", [])
    if chain["verdict"] == VERDICT_PASS:
        last = chain_records[-1]
        if (
            last.get("actor") != actor
            or last.get("action") != action
            or last.get("resource") != scope
        ):
            chain = {
                **chain,
                "verdict": VERDICT_FAIL,
                "reason": "last provenance record does not bind this actor, action, and resource",
            }
    state_check = _transition_state_check(
        request.get("from_state"),
        request.get("to_state"),
        allowed_transitions if allowed_transitions is not None else request.get("allowed_transitions"),
    )
    precondition = _precondition_check(request.get("precondition"))
    evidence = _transition_evidence_check(
        request.get("evidence"), chain_records, request.get("precondition"),
    )
    verdict = transition_verdict(
        authority["verdict"],
        responsibility["verdict"],
        chain["verdict"],
        state_check["verdict"],
        precondition["verdict"],
        evidence["verdict"],
        responsibility_required=require_responsibility,
    )
    checks = {
        "authority": authority,
        "responsibility": responsibility,
        "provenance": chain,
        "state": state_check,
        "precondition": precondition,
        "evidence": evidence,
    }
    reasons = sorted({
        f"{name}: {check.get('reason')}"
        for name, check in checks.items()
        if check.get("verdict") != VERDICT_PASS
    })
    request_digest = _request_digest({
        "transition_id": transition_id,
        "actor": actor,
        "action": action,
        "resource": scope,
        "from_state": request.get("from_state"),
        "to_state": request.get("to_state"),
        "precondition": request.get("precondition"),
        "evidence": request.get("evidence"),
        "provenance": [record.get("content_digest") for record in chain_records],
        "authority": [item.get("grant_id") for item in authority.get("grants", [])],
        "responsibility": [item.get("responsibility_id") for item in responsibility.get("responsibilities", [])],
        "require_responsibility": require_responsibility,
    })
    decision: dict[str, Any] = {
        "schema_version": DECISION_SCHEMA,
        "transition_id": transition_id,
        "verdict": verdict,
        "allowed": verdict == VERDICT_PASS,
        "reasons": reasons or ([] if verdict == VERDICT_PASS else ["transition not established"]),
        "checks": checks,
        "request_digest": request_digest,
        "evaluated_at": moment,
        "receipt": None,
    }
    if verdict != VERDICT_PASS:
        return decision
    receipt = {
        "schema_version": RECEIPT_SCHEMA,
        "receipt_id": "rcpt:" + digest_prefixed(request_digest)[7:],
        "transition_id": transition_id,
        "request_digest": request_digest,
        "previous_receipt_digest": previous_receipt_digest,
        "actor": actor,
        "action": action,
        "resource": scope,
        "from_state": request.get("from_state"),
        "to_state": request.get("to_state"),
        "precondition": dict(request.get("precondition") or {}),
        "evidence": [dict(item) for item in request.get("evidence") or []],
        "provenance_head_digest": chain.get("head_digest"),
        "authority": {
            "verdict": authority["verdict"],
            "grant_ids": [item.get("grant_id") for item in authority.get("grants", []) if item.get("verdict") == VERDICT_PASS],
            "decision_digest": digest_prefixed(authority),
        },
        "responsibility": {
            "verdict": responsibility["verdict"],
            "responsibility_ids": [item.get("responsibility_id") for item in responsibility.get("responsibilities", []) if item.get("verdict") == VERDICT_PASS],
            "decision_digest": digest_prefixed(responsibility),
        },
        "provenance_verdict": chain["verdict"],
        "decided_at": moment,
    }
    receipt["content_digest"] = digest_prefixed(receipt)
    decision["receipt"] = receipt
    return decision


def verify_receipt_chain(receipts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    if not isinstance(receipts, Sequence) or isinstance(receipts, (str, bytes)) or not receipts:
        return {"verdict": VERDICT_UNKNOWN, "reason": "no receipts supplied", "problems": []}
    previous: str | None = None
    problems: list[str] = []
    for position, receipt in enumerate(receipts):
        if not isinstance(receipt, Mapping):
            problems.append(f"receipt[{position}] is not an object")
            continue
        declared = receipt.get("content_digest")
        expected = digest_prefixed({key: value for key, value in receipt.items() if key != "content_digest"})
        if declared != expected:
            problems.append(f"receipt[{position}] digest mismatch")
            continue
        if receipt.get("schema_version") != RECEIPT_SCHEMA:
            problems.append(f"receipt[{position}] schema mismatch")
        if receipt.get("previous_receipt_digest") != previous:
            problems.append(f"receipt[{position}] previous receipt link mismatch")
        previous = declared
    if problems:
        return {"verdict": VERDICT_FAIL, "reason": "; ".join(problems[:4]), "problems": problems}
    return {"verdict": VERDICT_PASS, "reason": "receipt chain verified", "head_digest": previous, "problems": []}


@dataclass
class TransitionLedger:
    receipts: list[dict[str, Any]] = field(default_factory=list)
    states: dict[str, str] = field(default_factory=dict)

    @property
    def head_digest(self) -> str | None:
        if not self.receipts:
            return None
        return self.receipts[-1].get("content_digest")

    def current_state(self, resource: Any) -> str | None:
        try:
            key = _scope_key(normalize_scope(resource))
        except GovernanceError:
            return None
        return self.states.get(key)

    def apply(
        self,
        request: Mapping[str, Any],
        *,
        grants: Sequence[Mapping[str, Any]] | None = None,
        responsibilities: Sequence[Mapping[str, Any]] | None = None,
        provenance: Sequence[Mapping[str, Any]] | None = None,
        allowed_transitions: Mapping[str, Any] | None = None,
        now: Any = None,
        require_responsibility: bool = True,
        evidence_digest: str | None = None,
    ) -> dict[str, Any]:
        chain = verify_receipt_chain(self.receipts) if self.receipts else {"verdict": VERDICT_PASS}
        if chain["verdict"] != VERDICT_PASS:
            return {
                "schema_version": DECISION_SCHEMA,
                "transition_id": request.get("transition_id") if isinstance(request, Mapping) else None,
                "verdict": VERDICT_FAIL,
                "allowed": False,
                "reasons": ["existing receipt chain is invalid"],
                "checks": {"ledger": chain},
                "receipt": None,
            }
        transition_id = request.get("transition_id") if isinstance(request, Mapping) else None
        existing = next((item for item in self.receipts if item.get("transition_id") == transition_id), None)
        if existing is not None:
            decision = evaluate_transition(
                request,
                grants=grants,
                responsibilities=responsibilities,
                provenance=provenance,
                allowed_transitions=allowed_transitions,
                now=now,
                require_responsibility=require_responsibility,
                evidence_digest=evidence_digest,
                previous_receipt_digest=existing.get("previous_receipt_digest"),
            )
            if decision["request_digest"] == existing.get("request_digest"):
                return {**decision, "replayed": True, "receipt": existing}
            return {
                **decision,
                "verdict": VERDICT_FAIL,
                "allowed": False,
                "reasons": ["transition identity is already bound to another request"],
                "replayed": False,
                "receipt": None,
            }
        if isinstance(request, Mapping) and request.get("resource") is not None:
            try:
                key = _scope_key(normalize_scope(request.get("resource")))
            except GovernanceError:
                key = None
            if key is not None and key in self.states and self.states[key] != request.get("from_state"):
                return {
                    "schema_version": DECISION_SCHEMA,
                    "transition_id": transition_id,
                    "verdict": VERDICT_FAIL,
                    "allowed": False,
                    "reasons": ["from_state does not match the ledger's current state"],
                    "checks": {"ledger": {"verdict": VERDICT_FAIL, "reason": "state mismatch", "current_state": self.states[key]}},
                    "receipt": None,
                }
            if key is not None and key in self.states and isinstance(request.get("precondition"), Mapping):
                precondition = dict(request["precondition"])
                if precondition.get("expected") in (None, "") and isinstance(request.get("from_state"), str):
                    precondition["expected"] = self.states[key]
                    request = {**request, "precondition": precondition}
        decision = evaluate_transition(
            request,
            grants=grants,
            responsibilities=responsibilities,
            provenance=provenance,
            allowed_transitions=allowed_transitions,
            now=now,
            require_responsibility=require_responsibility,
            evidence_digest=evidence_digest,
            previous_receipt_digest=self.head_digest,
        )
        if decision["receipt"] is not None:
            self.receipts.append(decision["receipt"])
            try:
                key = _scope_key(normalize_scope(request.get("resource")))
            except GovernanceError:
                key = None
            if key is not None:
                self.states[key] = str(request.get("to_state"))
        return decision

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": "mncs.rights.transition-ledger/1", "receipts": list(self.receipts), "states": dict(self.states)}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "TransitionLedger":
        if not isinstance(value, Mapping) or value.get("schema_version") != "mncs.rights.transition-ledger/1":
            raise GovernanceError("unsupported transition ledger")
        receipts = value.get("receipts")
        states = value.get("states")
        if not isinstance(receipts, list) or not all(isinstance(item, Mapping) for item in receipts):
            raise GovernanceError("transition ledger receipts must be a list")
        if not isinstance(states, Mapping) or not all(isinstance(k, str) and isinstance(v, str) for k, v in states.items()):
            raise GovernanceError("transition ledger states must be a string map")
        ledger = cls([dict(item) for item in receipts], dict(states))
        chain = verify_receipt_chain(ledger.receipts) if ledger.receipts else {"verdict": VERDICT_PASS}
        if chain["verdict"] != VERDICT_PASS:
            raise GovernanceError(chain["reason"])
        return ledger


def _scope_key(scope: Mapping[str, Any]) -> str:
    return digest_prefixed(scope)


__all__ = [
    "DECISION_SCHEMA",
    "GRANT_SCHEMA",
    "GRANT_STATES",
    "GovernanceError",
    "PROVENANCE_SCHEMA",
    "RECEIPT_SCHEMA",
    "RESPONSIBILITY_SCHEMA",
    "RESPONSIBILITY_STATES",
    "TRANSITION_SCHEMA",
    "TransitionLedger",
    "accept_responsibility",
    "compute_provenance_digest",
    "evaluate_authority",
    "evaluate_responsibility",
    "evaluate_transition",
    "grant_state",
    "grant_verdict",
    "normalize_grant",
    "normalize_provenance_record",
    "normalize_responsibility",
    "normalize_scope",
    "responsibility_state",
    "responsibility_verdict",
    "scope_decision",
    "scope_level_verdict",
    "seal_provenance_record",
    "transition_verdict",
    "verify_provenance_chain",
    "verify_provenance_record",
    "verify_receipt_chain",
]
