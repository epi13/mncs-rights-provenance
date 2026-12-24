"""All scope, liveness, freshness and provider response combinations."""
import json
from itertools import product
from pathlib import Path

MODULE = "mncs.rights.attenuation.v01"
TRUTH = ("No", "Yes")
RESPONSES = ("Proceed", "Observe", "Coordinate", "Decline")


def finite(value):
    kind, domain = ("Truth", TRUTH) if value in TRUTH else ("Response", RESPONSES)
    key = f"{MODULE}::{kind}"
    return {"finite": {"type_identity": "mncs:0.2:finite-type:" + key,
                       "variant_identity": "mncs:0.2:finite-variant:" + key + "::" + value,
                       "discriminant": domain.index(value)}}


def build():
    cases = []
    for args in product(TRUTH, TRUTH, TRUTH, RESPONSES):
        bound, live, current, decision = args
        if bound == "No" or live == "No" or decision == "Decline":
            expected = "Decline"
        else:
            expected = decision if current == "Yes" else "Observe"
        cases.append({"id": "-".join(args), "request": {
            "schema_version": "0.1", "target": {"module": MODULE, "function": "attenuate"},
            "arguments": list(map(finite, args)), "step_budget": 4096,
        }, "expected": [finite(expected)]})
    return {"schema_version": "0.1", "name": "rights-attenuation-v1", "cases": cases}


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "corpora/attenuation-corpus.json"
    path.write_text(json.dumps(build(), separators=(",", ":")) + "\n")
