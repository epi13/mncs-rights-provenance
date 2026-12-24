"""Every parent eligibility, edge verdict and local right combination."""
import json
from itertools import product
from pathlib import Path

MODULE = "mncs.rights.hierarchy.v01"
V = ("Pass", "Fail", "Unknown")
LOCAL = ("Absent", *V)


def finite(value, kind="Verdict"):
    name = MODULE + "::" + kind
    return {"finite": {
        "type_identity": "mncs:0.2:finite-type:" + name,
        "variant_identity": "mncs:0.2:finite-variant:" + name + "::" + value,
        "discriminant": (V if kind == "Verdict" else LOCAL).index(value),
    }}


def build():
    cases = []
    for parent, edge, local in product(V, V, LOCAL):
        values = (parent, edge, local)
        result = "Fail" if "Fail" in values else "Unknown" if "Unknown" in values else "Pass"
        cases.append({
            "id": "-".join(values),
            "request": {"schema_version": "0.1", "step_budget": 4096,
                        "target": {"module": MODULE, "function": "delegated_right"},
                        "arguments": [finite(parent), finite(edge), finite(local, "LocalRight")]},
            "expected": [finite(result)],
        })
    return {"schema_version": "0.1", "name": "rights-hierarchy-v1", "cases": cases}


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "corpora/hierarchy-corpus.json"
    path.write_text(json.dumps(build(), indent=1) + "\n")
