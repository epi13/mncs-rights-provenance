import hashlib
import itertools
import json
from pathlib import Path

from mncs_rights_provenance import governance as g, relations as r, _gen8_tables

ROOT = Path(__file__).resolve().parents[1]


def test_source_and_projection_binding():
    report = json.loads((ROOT / "evidence/gen8-rights-qualification.json").read_text())
    assert hashlib.sha256(Path(_gen8_tables.__file__).read_bytes()).hexdigest() == report["tables_sha256"]
    for name, module in report["modules"].items():
        for key, path in (("source", f"rights_{name}.mncs"), ("corpus", f"corpora/{name}-corpus.json")):
            assert hashlib.sha256((ROOT / "language" / path).read_bytes()).hexdigest() == module[key + "_sha256"]


def test_all_finite_inputs():
    errors = []
    for key, (domains, variants, digits) in _gen8_tables.TABLES.items():
        name, fn = key.split(".")
        rows = list(itertools.product(*domains))
        assert len(rows) == len(digits)
        for row, digit in zip(rows, digits):
            if name == "relations":
                args = [r.Phase(v) if v in {p.value for p in r.Phase} else r.Verdict(v) for v in row]
                actual = getattr(r, fn)(*args).value
            else:
                a = [v == "Yes" if v in ("Yes", "No") else v.lower() for v in row]
                if fn == "grant_verdict":
                    actual = g.grant_verdict(a[0], actor_matches=a[1], scope_matches=a[2],
                                             evidence_current=a[3], effect="deny" if a[4] else "allow")
                elif fn == "responsibility_verdict":
                    actual = g.responsibility_verdict(a[0], actor_matches=a[1], scope_matches=a[2])
                elif fn == "transition_verdict":
                    actual = g.transition_verdict(*a[:-1], responsibility_required=a[-1])
                elif fn == "truth_verdict":
                    actual = "pass" if a[0] else "fail"
                else:
                    actual = getattr(g, fn)(*a)
            if actual.lower() != variants[int(digit)].lower():
                errors.append((key, row, actual, variants[int(digit)]))
    assert not errors, (len(errors), errors[:3])


def test_qualification_coverage_and_pre_cutover_parity():
    report = json.loads((ROOT / "evidence/gen8-rights-qualification.json").read_text())
    prior = report["prior_gen8"]["sources"]
    for filename, digest in prior.items():
        assert hashlib.sha256((ROOT / "language" / filename).read_bytes()).hexdigest() == digest
    assert len(prior) == 9
    functions = {name + "." + fn: record for name, module in report["modules"].items()
                 for fn, record in module["functions"].items()}
    assert functions.keys() == _gen8_tables.TABLES.keys()
    assert sum(f["inputs"] for f in functions.values()) == 2516
    assert sum(f["cases"] for f in functions.values()) == 213
    # Independently pinned after exhaustive comparison with the previous Python evaluators.
    assert report["tables_sha256"] == "1f108a136fff939482d9d871121ce5c79a3a003280dd50d547de90c951111882"
