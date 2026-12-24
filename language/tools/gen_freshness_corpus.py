"""Complete dual-basis freshness matrix."""
import json
from itertools import product
from pathlib import Path

MODULE = "mncs.rights.freshness.v01"
DOMAINS = {
    "Basis": ("PeerQuorum", "LocalRootMonotonic"),
    "Link": ("Pinned", "Successor", "Broken"),
    "Epoch": ("Wall", "SameBoot", "ChangedBoot"),
    "Window": ("Current", "Outside", "Reversed"),
    "Verdict": ("Pass", "Fail", "Unknown"),
}


def finite(kind, name):
    key = f"{MODULE}::{kind}"
    return {"finite": {"type_identity": "mncs:0.2:finite-type:" + key,
                       "variant_identity": "mncs:0.2:finite-variant:" + key + "::" + name,
                       "discriminant": DOMAINS[kind].index(name)}}


def build():
    cases = []
    for row in product(*DOMAINS.values()):
        basis, link, epoch, window, evidence = row
        valid = (basis, epoch) in {("PeerQuorum", "Wall"), ("LocalRootMonotonic", "SameBoot")}
        if not valid or link == "Broken" or window == "Reversed" or evidence == "Fail":
            expected = "Fail"
        elif window == "Outside" or evidence == "Unknown":
            expected = "Unknown"
        else:
            expected = "Pass"
        cases.append({"id": "-".join(row), "request": {
            "schema_version": "0.1", "target": {"module": MODULE, "function": "freshness"},
            "arguments": [finite(k, v) for k, v in zip(DOMAINS, row, strict=True)], "step_budget": 4096,
        }, "expected": [finite("Verdict", expected)]})
    return {"schema_version": "0.1", "name": "rights-freshness-v1", "cases": cases}


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "corpora/freshness-corpus.json"
    path.write_text(json.dumps(build(), separators=(",", ":")) + "\n")
