"""Generate record projections from the reviewed Gen 8 claim and policy cores."""
import itertools
import json
import tempfile
from copy import deepcopy
from pathlib import Path

from qualify_gen8 import (CLAIMS_PIN, COMPILER, GEN, PIN, ROOT, VM, batch, call,
                          compile_functions, finite, integer, sha)

POLICY_PIN = "3bee733b15c885f24f4aa8543320179199223c349dee2691922947894d71746a"
POLICY = "mncs.rights.policy.v01"
GATES = {
    "hash_correspondence": ("hash_mismatch", 2),
    "evidence_refs": ("broken_evidence_refs", 2),
    "graph_integrity": ("graph_invalid", 2),
    "incompatible_license": ("incompatible_source_count", 2),
    "contradictory_license": ("contradiction_count", 2),
    "rights_basis_resolved": ("rights_basis_code", 6),
    "third_party_resolved": ("third_party_code", 4),
    "copyright_resolved": ("copyright_code", 7),
    "provenance_passed": ("prov_valid_code", 4),
    "provenance_complete": ("prov_valid_code", 4),
    "human_review_ok": ("human_accept_code", 4),
    "unknown_source_license": ("unknown_source_count", 2),
    "attestation_integrity": ("attestation_conflicts", 2),
    "impossible_evidence_gate": ("impossible_evidence", 2),
}


def wire(value):
    if "integer" in value:
        n = value["integer"]
        return {"Integer": {"value": n["value"], **n["type"]}}
    if "finite" in value:
        f = value["finite"]
        return {"Finite": {"type_id": f["type_identity"], "variant_id": f["variant_identity"],
                           "discriminant": f["discriminant"], "payload": []}}
    r = value["record"]
    return {"Record": {"type_id": r["type_identity"], "name": r["name"],
                       "fields": [[k, wire(v)] for k, v in r["fields"]]}}


def record(template, **values):
    obj = deepcopy(template)
    for key, field in obj["record"]["fields"]:
        n = values.pop(key, 0)
        if "integer" in field:
            field["integer"]["value"] = n
        else:
            field.update(finite(POLICY, "Truth", ["No", "Yes"], n))
    if values:
        raise ValueError(values)
    return obj


def probes(fn, template):
    bits = range(2)
    if fn == "gate_severities":
        for gate, (key, size) in GATES.items():
            for value, profile in itertools.product(range(size), bits):
                yield (gate, value, profile), [record(template, canonical_release_profile=profile,
                                                       **{key: value})]
    elif fn == "claim_status":
        for row in itertools.product(bits, range(3), bits, bits, bits, bits):
            rev, exp, sup, contested, evidence, verified = row
            yield row, [record(template, revoked=rev, expires=exp, contested=contested,
                               evidence=evidence, verified=verified), integer(1), integer(sup)]
    elif fn == "temporal_state":
        for row in itertools.product(bits, range(3), bits):
            eff, exp, rev = row
            yield row, list(map(integer, (eff * 2, exp, 1, rev)))
    elif fn == "evidence_state":
        for row in itertools.product(bits, bits, bits):
            present, equal, checked = row
            yield row, list(map(integer, (present, present if equal else 1-present, checked)))
    elif fn == "dim_compatible":
        for row in itertools.product(range(3), repeat=2):
            yield row, list(map(integer, row))
    elif fn == "basis_compatible":
        for a, b, x, y, z in itertools.product((0, 5), (0, 5), range(3), range(3), range(3)):
            yield (a, b, x, y, z), list(map(integer, (a, 0, 0, 0, b, x, y, z)))


def project(fn, key, results):
    output, = results
    if fn == "gate_severities":
        fields = dict(output["Record"]["fields"])
        value = fields[key[0]]
        idx = value["Finite"]["discriminant"]
        if value != wire(finite(POLICY, "Severity", ["None", "Finding", "Review", "Blocking"], idx)):
            raise ValueError(value)
        return idx
    if fn == "claim_status":
        f = output["Finite"]
        names = ["Asserted", "Verified", "Contested", "Superseded", "Expired", "Revoked",
                 "Incompatible", "Unknown"]
        idx = f["discriminant"]
        if idx not in range(len(names)) or output != wire(finite(
                "mncs.rights.claims.v01", "ClaimStatus", names, idx)):
            raise ValueError(output)
        return names[idx]
    n = output["Integer"]["value"]
    if type(n) is not int or n not in range(4) or output != wire(integer(n)):
        raise ValueError(output)
    return n


def main():
    manifest = json.loads((COMPILER / "artifacts/gen8/manifest.json").read_text())
    compiler = COMPILER / manifest["custody_directory"] / manifest["artifact_name"]
    if sha(compiler) != PIN:
        raise ValueError("compiler identity mismatch")
    report = dict(generation=GEN, compiler_sha256=PIN, vm_sha256=sha(VM), modules={})
    tables = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name, pin, corpora, functions in [
            ("claims", CLAIMS_PIN, ["claims"], ["claim_status", "temporal_state", "evidence_state",
                                                 "dim_compatible", "basis_compatible"]),
            ("policy", POLICY_PIN, ["gate-severities", "policy-evaluation"], ["gate_severities", "evaluate"]),
        ]:
            source = ROOT / "language" / f"rights_{name}.mncs"
            if sha(source) != pin:
                raise ValueError("review record fields and comparison classes")
            module = f"mncs.rights.{name}.v01"
            groups = {fn: [] for fn in functions}
            info = report["modules"][name] = dict(source=pin, corpora={}, functions={})
            for corpus in corpora:
                path = ROOT / "language/corpora" / f"{corpus}-corpus.json"
                info["corpora"][corpus] = sha(path)
                for case in json.loads(path.read_text())["cases"]:
                    target = case["request"]["target"]
                    if target["module"] != module:
                        raise ValueError(target)
                    if target["function"] in groups:
                        groups[target["function"]].append(case)
            for fn, artifact in compile_functions(Path(tmp), compiler, source, module, name, groups):
                cases = groups[fn]
                template = cases[0]["request"]["arguments"][0] if cases else None
                vectors = dict(probes(fn, template))
                calls = [call(str(i), module, fn, args, 20000000) for i, args in enumerate(vectors.values())]
                calls += [call(c["id"], module, fn, c["request"]["arguments"], 20000000) for c in cases]
                actual = batch(Path(tmp), artifact, calls)
                for c in cases:
                    if actual[c["id"]] != list(map(wire, c["expected"])):
                        raise ValueError((fn, c["id"], str(actual[c["id"]])[:300]))
                if vectors:
                    tables[fn] = {k: project(fn, k, actual[str(i)])
                                  for i, k in enumerate(vectors)}
                info["functions"][fn] = dict(rows=len(vectors), cases=len(cases), artifact=sha(artifact))
                print(fn, len(vectors), len(cases), flush=True)
    path = ROOT / "src/mncs_rights_provenance/_gen8_records.py"
    from pprint import pformat
    path.write_text("# Generated by scripts/qualify_gen8_records.py. Do not edit.\nTABLES = "
                    + pformat(tables, width=110) + "\n")
    report["tables_sha256"] = sha(path)
    (ROOT / "evidence/gen8-records-qualification.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    main()
