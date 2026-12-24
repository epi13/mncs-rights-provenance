"""Regenerate the Phase II-H boundary projections from admitted Gen 8 artifacts."""
import itertools
import json
import re
import tempfile
from pathlib import Path

from qualify_gen8 import (COMPILER, GEN, PIN, ROOT, VM, batch, call, compile_functions,
                          finite, integer, returned_integer, sha)
from qualify_gen8_records import wire

PINS = {
    "implementation_lineage": "e8f51aefa7f59875ad2b311c6784deff2d28e123658ecb36970483d560971749",
    "manifest_reference_consistency": "38965913084f819ef79745c8cc3c268c70c72e28e770a77534f50a8a9e360cb4",
    "check_projection": "a792a3714dae100e76debce71c79c19a7f1d550f4c1993b735bcef1b508ed588",
    "license_actions": "eb56103d80cb160b398a6054a55eabb23d4128531725aa85d22706fd5b82f849",
}
SPECS = {
    "implementation_lineage": ("implementation-lineage", {
        "implementation_component_status": (["Representation", "Origin", "EvidenceState", 2, 2],
                                            "ClassificationStatus"),
        "implementation_lineage_status": ([2, 2], "LineageStatus"),
    }),
    "manifest_reference_consistency": ("manifest-reference-consistency", {
        "repeated_reference_metadata_conflict": ([3] * 7, 3),
        "compatibility_review_required": ([3], 2),
    }),
    "check_projection": (None, {
        "project_outcome": (["Outcome"], "CheckVerdict"),
        "apply_binding": (["CheckVerdict", "Truth"], "CheckVerdict"),
    }),
    "license_actions": ("license-action-guidance", {
        "action_relation": (["RedistributionAction", "IndexedCondition"], "ActionRelation"),
    }),
}


def arguments(module, fn, kinds, domains, row):
    args = [integer(i) if isinstance(kind, int) else finite(module, kind, domain, i)
            for kind, domain, i in zip(kinds, domains, row, strict=True)]
    if fn == "apply_binding":
        return [{"record": {
            "type_identity": f"mncs:0.2:record-type:{module}::BoundClaim::binding_ok%3ATruth%3Bclaim%3ACheckVerdict%3B",
            "name": "BoundClaim", "fields": [["binding_ok", args[1]], ["claim", args[0]]],
        }}]
    return args


def main():
    manifest = json.loads((COMPILER / "artifacts/gen8/manifest.json").read_text())
    compiler = COMPILER / manifest["custody_directory"] / manifest["artifact_name"]
    if sha(compiler) != PIN:
        raise ValueError("Gen 8 identity mismatch")
    report = dict(generation=GEN, compiler_sha256=PIN, vm_sha256=sha(VM), modules={})
    tables = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name, (corpus, specs) in SPECS.items():
            filename = "rights_license_actions" if name == "license_actions" else name
            source = ROOT / "language" / (filename + ".mncs")
            if sha(source) != PINS[name]:
                raise ValueError(f"review input classes for {name}")
            module = f"mncs.rights.{name}.v01"
            enums = {k: [v.strip() for v in body.strip().rstrip(",").split(",")]
                     for k, body in re.findall(r"enum (\w+)\s*\{([^}]+)\}", source.read_text())}
            info = report["modules"][name] = dict(source=source.name, sha256=sha(source), functions={})
            groups = {fn: [] for fn in specs}
            if corpus:
                path = ROOT / "language/corpora" / (corpus + "-corpus.json")
                info.update(corpus=path.name, corpus_sha256=sha(path))
                for case in json.loads(path.read_text())["cases"]:
                    target = case["request"]["target"]
                    if target["module"] != module:
                        raise ValueError(target)
                    groups[target["function"]].append(case)
            for fn, artifact in compile_functions(Path(tmp), compiler, source, module, name, groups):
                kinds, result = specs[fn]
                domains = [list(range(k)) if isinstance(k, int) else enums[k] for k in kinds]
                variants = list(range(result)) if isinstance(result, int) else enums[result]
                expected = [returned_integer(i) if isinstance(result, int)
                            else wire(finite(module, result, variants, i)) for i in range(len(variants))]
                rows = itertools.product(*(range(len(d)) for d in domains))
                calls = [call(str(i), module, fn, arguments(module, fn, kinds, domains, row), 20000000)
                         for i, row in enumerate(rows)]
                count = len(calls)
                calls.extend(call(c["id"], module, fn, c["request"]["arguments"], 20000000)
                             for c in groups[fn])
                actual = batch(Path(tmp), artifact, calls)
                for c in groups[fn]:
                    if actual[c["id"]] != list(map(wire, c["expected"])):
                        raise ValueError(c["id"])
                digits = []
                for i in range(count):
                    value, = actual[str(i)]
                    digits.append(str(expected.index(value)))
                tables[name + "." + fn] = domains, variants, "".join(digits)
                info["functions"][fn] = dict(rows=count, cases=len(groups[fn]), artifact=sha(artifact))
                print(fn, count, flush=True)
    path = ROOT / "src/mncs_rights_provenance/_gen8_boundaries.py"
    path.write_text("# Generated by scripts/qualify_gen8_boundaries.py. Do not edit.\n"
                    + f"ACTION_SOURCE = {PINS['license_actions']!r}\nTABLES = {{\n"
                    + "".join(f"    {k!r}: {v!r},\n" for k, v in sorted(tables.items())) + "}\n")
    report["tables_sha256"] = sha(path)
    (ROOT / "evidence/gen8-boundaries-qualification.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    main()
