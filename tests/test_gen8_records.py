import hashlib
import itertools
import json
import random
from pathlib import Path

from mncs_rights_provenance import _gen8_records, claims, gates, policy

ROOT = Path(__file__).resolve().parents[1]


def test_bindings():
    report = json.loads((ROOT / "evidence/gen8-records-qualification.json").read_text())
    digest = hashlib.sha256(Path(_gen8_records.__file__).read_bytes()).hexdigest()
    assert digest == report["tables_sha256"]
    assert digest == "d9f48689d3f1f7e86887137c6f56cd359ce760e863e261198eec4ec1a0c23aee"
    for name, module in report["modules"].items():
        source = ROOT / "language" / f"rights_{name}.mncs"
        assert hashlib.sha256(source.read_bytes()).hexdigest() == module["source"]
        for corpus, pin in module["corpora"].items():
            path = ROOT / "language/corpora" / f"{corpus}-corpus.json"
            assert hashlib.sha256(path.read_bytes()).hexdigest() == pin


def claim(identifier, **kw):
    return dict(dict.fromkeys(claims.CLAIM_FIELDS, 0), id=identifier, **kw)


def test_previous_host_behavior():
    # Captured from 5bac374 before replacing the host implementations.
    outputs = []
    values = (0, 1, 2, 3, 2**64 - 1)
    for args in itertools.product(values, repeat=4):
        outputs.append(claims.temporal_state(*args))
    for args in itertools.product(values, repeat=3):
        outputs.append(claims.evidence_state(*args))
    for args in itertools.product((0, 1, 2), repeat=6):
        rev, exp, sup, contested, evidence, verified = args
        item = claim(1, revoked=rev, expires=exp, contested=contested,
                     evidence=evidence, verified=verified)
        outputs.append(claims.claim_status(item, 1, sup))
    for dims in itertools.product((0, 1, 2, 3), repeat=6):
        for a, b in itertools.product((1, 5), repeat=2):
            outputs.append(claims.basis_compatible(a, *dims[:3], b, *dims[3:]))
    rng = random.Random(743)
    for _ in range(100):
        items = [claim(i, subject=rng.randrange(4), supersedes=rng.randrange(24),
                       expires=rng.randrange(4), basis=rng.randrange(6),
                       redistribute=rng.randrange(3)) for i in range(1, 21)]
        outputs.extend([claims.resolve_superseded(items, 1), claims.find_conflicts(items),
                        claims.supersession_problems(items, 1)])
    for profile in (False, True):
        for field in list(policy.PolicyInput.__annotations__)[:14]:
            for value in (-1, *range(9), 2**31-1):
                args = dict.fromkeys(list(policy.PolicyInput.__annotations__)[:14], 0)
                args[field] = value
                record = policy.PolicyInput(**args, canonical_release_profile=profile)
                outputs.append([fn(record) for _, fn, _ in gates.GATE_TABLE])
    digest = hashlib.sha256(json.dumps(outputs, sort_keys=True).encode()).hexdigest()
    assert digest == "d7623e99955eb70e1f3dc422df06d9477f51bdca68c2681eb3de71dbdba8344b"


def test_absent_link_does_not_supersede_zero_id():
    assert claims.resolve_superseded([claim(0), claim(1)], 1) == {0: False, 1: False}


def test_long_tail_into_cycle():
    items = [claim(i, supersedes=i+1) for i in range(1, 5000)]
    items.append(claim(5000, supersedes=4999))
    assert [p["claim"] for p in claims.supersession_problems(items, 1)
            if p["kind"] == "cycle"] == [4999, 5000]
    assert all(claims.resolve_superseded(items, 1)[i] for i in (2, 4999, 5000))
