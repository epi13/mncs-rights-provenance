"""Exhaustive binary fold and response tables, plus independent dimension probes."""

import json
from itertools import product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = "mncs.rights.relations.v01"
V = ("Pass", "Fail", "Unknown")
R = ("Proceed", "Observe", "Coordinate", "Decline")


def finite(value):
    kind, values = ("Verdict", V) if value in V else ("Response", R)
    name = f"{MODULE}::{kind}"
    return {
        "finite": {
            "type_identity": f"mncs:0.2:finite-type:{name}",
            "variant_identity": f"mncs:0.2:finite-variant:{name}::{value}",
            "discriminant": values.index(value),
        }
    }


def vectors():
    for a, b in product(V, repeat=2):
        yield "combine_verdict", (a, b), min((a, b), key=("Fail", "Unknown", "Pass").index)
        yield (
            "response",
            (a, b),
            {
                "Fail": "Decline",
                "Unknown": "Observe",
                "Pass": ("Proceed", "Coordinate", "Observe")[V.index(b)],
            }[a],
        )
    yield "eligibility", V[:1] * 6, "Pass"
    for i in range(6):
        for v in V[1:]:
            yield "eligibility", ("Pass",) * i + (v,) + ("Pass",) * (5 - i), v


def build():
    cases = []
    for fn, args, expected in vectors():
        cases.append(
            {
                "id": "-".join((fn, *args)),
                "request": {
                    "schema_version": "0.1",
                    "target": {"module": MODULE, "function": fn},
                    "arguments": list(map(finite, args)),
                    "step_budget": 4096,
                },
                "expected": [finite(expected)],
            }
        )
    return {"schema_version": "0.1", "name": "rights-relations-v1", "cases": cases}


if __name__ == "__main__":
    (ROOT / "language/corpora/relations-corpus.json").write_text(
        json.dumps(build(), indent=1) + "\n"
    )
