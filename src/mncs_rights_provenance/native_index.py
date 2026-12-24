"""Explicit provider-side Gen 8 VM transport for bounded exact relation keys."""

import json
import subprocess
import tempfile
from functools import lru_cache
from hashlib import sha256
from importlib.resources import files
from pathlib import Path

from ._gen8_index import MODULE, PINS


def _key(participant, intent, effect, dimension):
    # A JSON array preserves field boundaries and exact Unicode spellings.
    data = json.dumps([participant, intent, effect.resource, effect.revision, effect.kind, dimension],
                      ensure_ascii=False, separators=(",", ":")).encode()
    if len(data) > 512:
        raise ValueError("native index key exceeds 512 bytes")
    return data


_BYTES = tuple({"byte": {"value": n}} for n in range(256))


def _request(index, fn, keys):
    if len(keys) > 257:
        raise ValueError("native index exceeds 257 keys")
    values = [{"sequence": {"values": [_BYTES[b] for b in key]}} for key in keys]
    return {"id": str(index), "request": {
        "schema_version": "0.1", "target": {"module": MODULE, "function": fn},
        "arguments": [{"sequence": {"values": values}}], "type_arguments": [], "host_grants": [],
        "policy": {"effects": "unsupported"}, "step_budget": 8000000, "call_depth_budget": 128,
    }}


def _decode(row, width):
    if row["outcome"]["kind"] != "completed":
        raise ValueError("native index did not complete")
    result, = row["record"]["returned"]
    elements = result["Sequence"]["elements"]
    if len(elements) != width:
        raise ValueError("invalid native index result width")
    values = []
    for element in elements:
        n = element["Integer"]["value"]
        if type(n) is not int or not 0 <= n <= 257 or element != {
                "Integer": {"bits": 64, "signed": False, "value": n}}:
            raise ValueError("invalid native index cell")
        values.append(n)
    return values


class NativeIndex:
    """Use a trusted, operator-selected VM. Failures never select another backend."""

    def __init__(self, executable):
        self._vm = Path(executable).resolve(strict=True)
        # Keep only immutable paths scoped to this VM adapter. Never cache a decision.
        self._paths = lru_cache(maxsize=32)(self._walk)
        # Only first-occurrence positions depend on these ordered key bytes.
        self._positions = lru_cache(maxsize=8)(self._intern)

    def _run(self, fn, inputs):
        data = files(__package__).joinpath("resources", f"index-{fn}.json").read_bytes()
        if sha256(data).hexdigest() != PINS[fn]:
            raise ValueError("native index artifact identity mismatch")
        with tempfile.TemporaryDirectory() as tmp:
            artifact, calls, output = (Path(tmp) / name for name in ("artifact", "calls", "output"))
            artifact.write_bytes(data)
            calls.write_text(json.dumps([_request(i, fn, keys) for i, keys in enumerate(inputs)]))
            subprocess.run([self._vm, "batch", "--artifact", artifact, "--calls", calls,
                            "--output", output, "--workers", "1"], check=True, timeout=60,
                           stdout=subprocess.DEVNULL)
            rows = json.loads(output.read_bytes())["results"]
        results = {r["id"]: _decode(r, 257 if fn == "intern" else 66) for r in rows}
        if len(rows) != len(inputs) or set(results) != {str(i) for i in range(len(inputs))}:
            raise ValueError("incomplete or duplicate native index result")
        return [results[str(i)] for i in range(len(inputs))]

    def intern(self, relations):
        if len(relations) > 257:
            raise ValueError("native index exceeds 257 keys")
        keys = [_key(r.participant, r.intent, r.effect, r.dimension) for r in relations]
        return self._positions(tuple(keys))

    def _intern(self, keys):
        ids, = self._run("intern", [keys])
        if any(ids[len(keys):]):
            raise ValueError("invalid native index padding")
        for i, first in enumerate(ids[:len(keys)]):
            if not 1 <= first <= i+1 or keys[first-1] != keys[i] or ids[first-1] != first:
                raise ValueError("invalid native key identity")
        return tuple(ids[:len(keys)])

    def routes(self, request, effects, parents, digest):
        edges = []
        for group in parents.values():
            for edge in group:
                if len(edges) == 128:
                    raise ValueError("native traversal exceeds 128 edges")
                edges.append(edge)
        return dict(self._paths(digest, request, tuple(effects), tuple(edges)))

    def _walk(self, digest, request, effects, edges):
        # The digest binds policy, evidence, snapshot generation and validity interval.
        keys, parents = [], {}
        for edge in edges:
            parents.setdefault((edge.participant, edge.intent, edge.child), []).append(edge)
            keys.extend(_key(edge.participant, edge.intent, e, "right")
                        for e in (edge.child, edge.parent))
        stops = (None, "cycle", "ambiguous-parent", "depth-limit")
        routes = {}
        # Bound the transient JSON envelope independently of request fan-out.
        for start in range(0, len(effects), 4):
            chunk = effects[start:start+4]
            inputs = [[_key(request.participant, request.intent, e, "right"), *keys] for e in chunk]
            for leaf, values in zip(chunk, self._run("walk", inputs), strict=True):
                status = values[-1]
                if status >= len(stops) or values[64]:
                    raise ValueError("invalid native path")
                size = values.index(0)
                if any(values[size:65]) or (status == 3 and size != 64):
                    raise ValueError("invalid native path padding")
                current = leaf
                nodes = [leaf]
                for row in values[:size]:
                    if row % 2 != 1 or row >= len(inputs[0]):
                        raise ValueError("invalid native edge position")
                    edge = edges[row // 2]
                    if (edge.participant, edge.intent, edge.child) != (request.participant, request.intent, current):
                        raise ValueError("native path changed scope")
                    if any(e.parent != edge.parent for e in parents[edge.participant, edge.intent, current]):
                        raise ValueError("native path crossed conflicting parents")
                    current = edge.parent
                    nodes.append(current)
                if status == 1:
                    if current not in nodes[:-1]:
                        raise ValueError("invalid native cycle")
                    nodes.pop()
                if len(set(nodes)) != len(nodes):
                    raise ValueError("native path repeated a node")
                routes[leaf] = (tuple(nodes), stops[status])
        return tuple(routes.items())
