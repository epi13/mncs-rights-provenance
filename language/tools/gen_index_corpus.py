"""Independent bounded examples for native key identity and hierarchy traversal."""
import json
from pathlib import Path

MODULE = "mncs.rights.index.v01"


def keys_wire(keys):
    return {"sequence": {"values": [
        {"sequence": {"values": [{"byte": {"value": n}} for n in key]}} for key in keys
    ]}}


def build():
    cases = []
    for name, fn, keys, prefix, stop in [
        ("empty", "intern", [], [], 0),
        ("collision", "intern", [b"\x01~", b"\0\0", b"\x01~", b"\0", b""], [1, 2, 1, 4, 5], 0),
        ("wrap", "intern", [b"\x01}", b"\x00\x01}", b"\x01}"], [1, 2, 1], 0),
        ("root", "walk", [b"a"], [], 0),
        ("chain", "walk", [b"a", b"b", b"c", b"a", b"b"], [3, 1], 0),
        ("duplicate", "walk", [b"a", b"a", b"b", b"a", b"b"], [1], 0),
        ("cycle", "walk", [b"a", b"a", b"b", b"b", b"a"], [1, 3], 1),
        ("ambiguous", "walk", [b"a", b"a", b"b", b"a", b"c"], [], 2),
        ("malformed", "walk", [b"a", b"b"], [], 4),
    ]:
        values = prefix + [0] * ((257 if fn == "intern" else 66) - len(prefix))
        values[-1] = stop
        cases.append({"id": name, "request": {"schema_version": "0.1",
            "target": {"module": MODULE, "function": fn}, "arguments": [keys_wire(keys)],
            "step_budget": 8000000}, "expected": [{"sequence": {"values": [
                {"integer": {"value": n, "type": {"bits": 64, "signed": False}}} for n in values
            ]}}]})
    return {"schema_version": "0.1", "name": "rights-index-v1", "cases": cases}


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "corpora/index-corpus.json"
    path.write_text(json.dumps(build(), separators=(",", ":")) + "\n")
