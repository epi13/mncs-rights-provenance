import hashlib
import itertools
import json
import os
import re
from pathlib import Path

import pytest

from mncs_rights_provenance import _gen8_boundaries as generated
from mncs_rights_provenance import check_projection as checks
from mncs_rights_provenance import implementation_lineage as lineage
from mncs_rights_provenance import license_action_runtime as actions
from mncs_rights_provenance import manifest_reference_consistency as refs

ROOT = Path(__file__).resolve().parents[1]


def test_bindings():
    report = json.loads((ROOT / "evidence/gen8-boundaries-qualification.json").read_text())
    digest = hashlib.sha256(Path(generated.__file__).read_bytes()).hexdigest()
    assert digest == report["tables_sha256"]
    assert digest == "bcc4ba991e1e30a235293b138388fb6d6bd71c0019c58de2d5303639786d8f7c"
    for module in report["modules"].values():
        source = ROOT / "language" / module["source"]
        assert hashlib.sha256(source.read_bytes()).hexdigest() == module["sha256"]
        if "corpus" in module:
            path = ROOT / "language/corpora" / module["corpus"]
            assert hashlib.sha256(path.read_bytes()).hexdigest() == module["corpus_sha256"]
    assert hashlib.sha256(actions._source_bytes()).hexdigest() == generated.ACTION_SOURCE


def rows(key):
    domains, variants, digits = generated.TABLES[key]
    for args, digit in zip(itertools.product(*domains), digits, strict=True):
        yield args, variants[int(digit)]


def label(name):
    return re.sub(r"(?<!^)[A-Z]", r"-\g<0>", name).lower()


def test_lineage_and_references():
    key = "implementation_lineage.implementation_component_status"
    domains = generated.TABLES[key][0]
    for domain, order in zip(domains[:3], (lineage.REPRESENTATION_ORDER, lineage.ORIGIN_ORDER,
                                           lineage.EVIDENCE_STATE_ORDER), strict=True):
        assert tuple(map(label, domain)) == order
    for args, expected in rows(key):
        indices = [d.index(v) for d, v in zip(domains, args, strict=True)]
        assert lineage.implementation_component_status(*indices) == expected
    for args, expected in rows("implementation_lineage.implementation_lineage_status"):
        assert lineage.implementation_lineage_status(*args) == expected
    for known, total in itertools.product(range(66), repeat=2):
        expected = "Invalid" if known > total else "Unknown" if not known else "Partial"
        assert lineage.implementation_lineage_status(known, total) == expected
    for fn in ("repeated_reference_metadata_conflict", "compatibility_review_required"):
        for args, expected in rows("manifest_reference_consistency." + fn):
            assert getattr(refs, fn)(*args) == expected
            assert getattr(refs, fn)(*(2**64-1 if v == 2 else v for v in args)) == expected


def test_check_outcomes():
    binding = dict(rows("check_projection.apply_binding"))
    for (name,), verdict in rows("check_projection.project_outcome"):
        for ok in (False, True):
            result, notes, error = checks.classify_report(
                {"outcome": label(name), "manifest_identity_matches": ok})
            assert error is None
            assert result == binding[verdict, "Yes" if ok else "No"].upper()
            assert any("drift" in note for note in notes) == (name == "Unrecognized")


def compare_actions():
    actions_by_name = {v[0]: k for k, v in actions._ACTION_VARIANTS.items()}
    conditions = {v[0]: k for k, v in actions._CONDITION_VARIANTS.items()}
    for (act, cond), expected in rows("license_actions.action_relation"):
        actual = actions.classify_action_relation(actions_by_name[act], conditions[cond])
        assert actual == actions._RELATION_VARIANTS[expected][0]


@pytest.mark.skipif(not (os.getenv("MNCS_BIN") or os.getenv("MNCS")), reason="live runtime not selected")
def test_live_license_agreement(monkeypatch):
    monkeypatch.delenv("MNCS_RP_ACTION_BACKEND", raising=False)
    compare_actions()


def test_gen8_no_live_dependency(monkeypatch):
    monkeypatch.setenv("MNCS_RP_ACTION_BACKEND", "gen8")
    monkeypatch.delenv("MNCS_BIN", raising=False)
    monkeypatch.delenv("MNCS", raising=False)
    monkeypatch.setattr(actions, "_cached_relations", lambda: pytest.fail("live backend invoked"))
    compare_actions()
    source = actions._source_bytes()
    monkeypatch.setattr(actions, "_source_bytes", lambda: source + b"\n")
    with pytest.raises(actions.NativeActionRuntimeError, match="differs"):
        compare_actions()
    monkeypatch.setenv("MNCS_RP_ACTION_BACKEND", "invalid")
    with pytest.raises(actions.NativeActionRuntimeError, match="unsupported"):
        compare_actions()
