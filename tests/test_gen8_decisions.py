import hashlib
import itertools
import json
import re
from pathlib import Path

from mncs_rights_provenance import _gen8_decisions, agent_context, claims, gates, policy

ROOT = Path(__file__).resolve().parents[1]
TABLES = _gen8_decisions.TABLES


def test_bindings():
    report = json.loads((ROOT / "evidence/gen8-decisions-qualification.json").read_text())
    digest = hashlib.sha256(Path(_gen8_decisions.__file__).read_bytes()).hexdigest()
    assert digest == report["tables_sha256"]
    assert digest == "3b8a0dffc40d58c8cccc6cc377606e83da398a248c324a2f132fcaac71896128"
    for name, corpus in [("agent_governance", "agent-governance"),
                         ("policy", "severity-combine"), ("claims", "claims")]:
        module = report["modules"][name]
        for key, path in [("source", f"rights_{name}.mncs"), ("corpus", f"corpora/{corpus}-corpus.json")]:
            data = (ROOT / "language" / path).read_bytes()
            assert hashlib.sha256(data).hexdigest() == module[key + "_sha256"]
    assert sum(len(t[2]) for t in TABLES.values()) == 290


def rows(key):
    domains, outputs, digits = TABLES[key]
    for args, digit in zip(itertools.product(*domains), digits, strict=True):
        yield args, outputs[int(digit)]


def test_governance_pairs():
    raw = (ROOT / "governance/agent-governance.json").read_text()
    for (field, value), decision in rows("agent_governance.guidance_decision"):
        profile = json.loads(raw)
        key = re.sub(r"(?<!^)[A-Z]", r"_\g<0>", field).lower()
        section, = [s for s in profile.values() if isinstance(s, dict) and key in s]
        section[key] = re.sub(r"(?<!^)[A-Z]", r"-\g<0>", value).lower()
        clean, errors = agent_context._validate_governance(profile)
        assert (clean is not None and not errors) == (decision == "Supported"), (field, value)


def test_claim_classes():
    for fn in ("attribution_due", "signed_state", "supersede_link_valid"):
        for args, expected in rows("claims." + fn):
            for other in (2, 3, 2**64 - 1):
                values = [other if x == 2 else x for x in args]
                assert getattr(claims, fn)(*values) == expected


def test_policy_tables(monkeypatch):
    levels = ["None", "Finding", "Review", "Blocking"]
    caps = ["Disabled", "FindingCap", "ReviewCap", "Fatal"]
    for (severity, cap), result in rows("policy.apply_enforcement"):
        assert gates.apply_enforcement(levels.index(severity), caps.index(cap)) == levels.index(result)
    outcomes = dict(rows("policy.outcome_from_severity"))
    inputs = policy.PolicyInput(*([0] * 15))
    first, second = gates.GATE_NAMES[:2]
    for (left, right), result in rows("policy.combine"):
        monkeypatch.setattr(policy, "GATE_TABLE", [
            (first, lambda _, v=levels.index(left): v, 3),
            (second, lambda _, v=levels.index(right): v, 3),
        ])
        actual = policy.evaluate_policy(inputs, enforcements={first: 3, second: 3})
        assert actual.severity == levels.index(result)
        assert actual.outcome.replace("-", "") == outcomes[(result,)].lower()


def test_invalid_guidance_never_becomes_supported():
    profile = json.loads((ROOT / "governance/agent-governance.json").read_text())
    for label in ("Verify", "VERIFY", "verify ", "record_source", [], None):
        profile["rights"]["external_material"] = label
        clean, errors = agent_context._validate_governance(profile)
        assert clean is None
        assert errors == ["governance rights.external_material is unsupported"]
