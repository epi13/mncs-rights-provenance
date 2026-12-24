import json
import os
import runpy
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest

from mncs_rights_provenance import native_index as native
from mncs_rights_provenance.relations import Effect, Relation, Snapshot, Verdict

ROOT = Path(__file__).resolve().parents[1]


def test_qualified_artifacts():
    receipt = json.loads((ROOT / "evidence/gen8-index-qualification.json").read_text())
    corpus = ROOT / "language/corpora/index-corpus.json"
    build = runpy.run_path(str(ROOT / "language/tools/gen_index_corpus.py"))["build"]
    assert json.loads(corpus.read_bytes()) == build()
    assert sha256(corpus.read_bytes()).hexdigest() == receipt["corpus_sha256"]
    assert sha256((ROOT / "language/rights_index.mncs").read_bytes()).hexdigest() == receipt["source_sha256"]
    assert set(native.PINS) == {"walk", "intern"}
    for fn, pin in native.PINS.items():
        path = ROOT / f"src/mncs_rights_provenance/resources/index-{fn}.json"
        assert sha256(path.read_bytes()).hexdigest() == pin == receipt["functions"][fn]["artifact_sha256"]


@pytest.fixture
def vm():
    path = Path(os.getenv("MNCS_VM_BIN", ROOT.parent / "mncs-vm/target/release/mncs-vm"))
    if not path.is_file():
        pytest.skip("native VM not installed")
    return native.NativeIndex(path)


def test_exact_keys_and_digest(vm):
    e = Effect("repo:a:b", "1", "read")
    r = Relation("agent:x", "audit", e, "right", Verdict.PASS, "ev")
    rows = (r, replace(r, verdict=Verdict.FAIL, evidence="deny"),
            replace(r, participant="agent:y"), replace(r, intent="audit:repo", effect=replace(e, resource="a:b")),
            replace(r, effect=replace(e, resource="repo:a:b:child")),
            replace(r, effect=replace(e, revision="2")), replace(r, effect=replace(e, kind="write")),
            replace(r, dimension="constraint"), replace(r, intent="é"), replace(r, intent="é"))
    assert vm.intern(rows) == (1, 1, 3, 4, 5, 6, 7, 8, 9, 10)
    assert Snapshot("p", 1, 0, 10, rows, native_index=vm) == Snapshot("p", 1, 0, 10, rows)
    with pytest.raises(ValueError, match="too many observations"):
        Snapshot("p", 1, 0, 10, (r,)*33, native_index=vm)


def test_limits_and_pins(vm, monkeypatch):
    r = Relation("agent:x", "audit", Effect("repo:x", "v", "read"), "right", Verdict.PASS, "ev")
    with pytest.raises(ValueError, match="257"):
        vm.intern((r,)*258)
    with pytest.raises(ValueError, match="512"):
        vm.intern((replace(r, intent="é"*256),))
    monkeypatch.setitem(native.PINS, "intern", "0"*64)
    with pytest.raises(ValueError, match="identity mismatch"):
        vm.intern((r,))


def test_malformed_results():
    with pytest.raises(ValueError):
        native._decode({"outcome": {"kind": "exhausted"}}, 66)
    cell = {"Integer": {"bits": 64, "signed": False, "value": True}}
    row = {"outcome": {"kind": "completed"}, "record": {"returned": [{"Sequence": {"elements": [cell]}}]}}
    for width in (1, 66):
        with pytest.raises(ValueError):
            native._decode(row, width)


def test_cached_key_positions_do_not_reuse_verdict_or_evidence(vm, monkeypatch):
    r = Relation("agent:x", "audit", Effect("repo:x", "v", "read"), "right", Verdict.PASS, "ev")
    run = vm._run
    calls = []

    def counted(fn, inputs):
        calls.append(fn)
        return run(fn, inputs)

    monkeypatch.setattr(vm, "_run", counted)
    original = Snapshot("p", 1, 0, 10, (r,), native_index=vm)
    denied = (replace(r, verdict=Verdict.FAIL, evidence="revoked"),)
    changed = Snapshot("p", 1, 0, 10, denied, native_index=vm)
    assert original.digest != changed.digest
    assert changed == Snapshot("p", 1, 0, 10, denied)
    assert calls == ["intern"]
    vm.intern((replace(r, participant="agent:y"),))
    assert calls == ["intern", "intern"]
