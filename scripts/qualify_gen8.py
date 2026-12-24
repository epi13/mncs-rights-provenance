"""Compile governance and relations using the pinned self-hosted Gen 8 VM."""
import hashlib
import itertools
import re
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMPILER = ROOT.parent / "mncs-compiler"
sys.path.insert(0, str(COMPILER / "tools"))
from ecosystem_gen7_expansion import hosted, native_vm_artifact

GEN = "gen8_839a18e71119"
PIN = "3d7af717132881f77f85c34464d258d8c5c01aa7ddf40add3a2ffe798641734f"
CLAIMS_PIN = "a2d57a4ea4207b8003b9c290ecb08b193aaff1da92f4dc5be1b802797f2e37da"
VM = Path(hosted.BATCH.single_emit.VM_BIN).resolve()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def batch(folder, artifact, calls, compiler=False):
    inp, out = folder / "input.json", folder / "output.json"
    inp.write_text(json.dumps(calls))
    out.unlink(missing_ok=True)
    flags = ["--workload-profile", "compiler", "--workers", "1"] if compiler else []
    subprocess.run([VM, "batch", "--artifact", artifact, "--calls", inp,
                    "--output", out, *flags], check=True, stdout=subprocess.DEVNULL)
    rows = json.loads(out.read_text())["results"]
    by_id = {row["id"]: row for row in rows}
    if not calls or len(by_id) != len(rows) or len(rows) != len(calls) or set(by_id) != {c["id"] for c in calls}:
        raise ValueError("incomplete or duplicate batch")
    for row in rows:
        if row["outcome"]["kind"] != "completed":
            raise ValueError((row["id"], row["outcome"]))
    return {key: row["record"]["returned"] for key, row in by_id.items()}


def call(key, module, function, args, budget):
    return {"id": key, "request": {"schema_version": "0.1", "target": {
        "module": module, "function": function}, "arguments": args, "type_arguments": [],
        "host_grants": [], "policy": {"effects": "unsupported"},
        "step_budget": budget, "call_depth_budget": 128}}


def finite(module, kind, variants, index):
    return {"finite": {"type_identity": f"mncs:0.2:finite-type:{module}::{kind}",
                       "variant_identity": f"mncs:0.2:finite-variant:{module}::{kind}::{variants[index]}",
                       "discriminant": index}}


def integer(value):
    return {"integer": {"value": value, "type": {"bits": 64, "signed": False}}}


def returned_integer(value):
    return {"Integer": {"value": value, "bits": 64, "signed": False}}


def enumerate_inputs(data, module, exclude=(), include=None):
    # Integer classes are valid only for the reviewed claim predicates below.
    text = re.sub(r"//.*", "", data.decode())
    enums = {kind: [v.strip() for v in body.rstrip().removesuffix(",").split(",")]
             for kind, body in re.findall(r"enum (\w+)\s*\{([^}]+)\}", text)}
    signatures = re.findall(r"fn (\w+)\(([^)]*)\) -> \(result: (\w+)\)", text)
    if len(signatures) != len(re.findall(r"\bfn\s+", text)):
        raise ValueError("unsupported function signature")
    for fn, params, result in signatures:
        if fn in exclude or (include is not None and fn not in include):
            continue
        kinds = [p.split(":")[1].strip() for p in params.rstrip().removesuffix(",").split(",")]
        if "u64" in kinds or result == "u64":
            if (module != "mncs.rights.claims.v01"
                    or fn not in {"signed_state", "supersede_link_valid", "attribution_due"}
                    or hashlib.sha256(data).hexdigest() != CLAIMS_PIN):
                raise ValueError("review integer equivalence classes before projection")
        domains = [[0, 1, 2] if k == "u64" else enums[k] for k in kinds]
        vectors = [[integer(vs[i]) if k == "u64" else finite(module, k, vs, i) for i in range(len(vs))]
                   for k, vs in zip(kinds, domains)]
        yield fn, domains, result, ([0, 1, 2, 3] if result == "u64" else enums[result]), list(itertools.product(*vectors))


def qualify(folder, compiler, name, tables, *, source_name=None, corpus_name=None, exclude=(), include=None):
    source = ROOT / "language" / (source_name or f"rights_{name}.mncs")
    corpus = ROOT / "language/corpora" / f"{corpus_name or name}-corpus.json"
    module = f"mncs.rights.{name}.v01"
    groups = {}
    for case in json.loads(corpus.read_text())["cases"]:
        target = case["request"]["target"]
        if target["module"] != module:
            raise ValueError(target)
        if target["function"] in exclude or (include is not None and target["function"] not in include):
            continue
        groups.setdefault(target["function"], []).append(case)
    data = source.read_bytes()
    signatures = {}
    for fn, domains, result, variants, vectors in enumerate_inputs(data, module, exclude, include):
        signatures[fn] = domains, result, variants, vectors
        groups.setdefault(fn, [])
    if include is not None and set(signatures) != set(include):
        raise ValueError("missing selected function")
    details = {}
    for fn, artifact in compile_functions(folder, compiler, source, module, name, groups):
        cases = groups[fn]
        domains, result, variants, vectors = signatures[fn]
        if len(variants) > 10:
            raise ValueError("projection requires single-digit indices")
        probes = [call(str(i), module, fn, args, 20_000_000) for i, args in enumerate(vectors)]
        actual = batch(folder, artifact, probes + [
            call(c["id"], module, fn, c["request"]["arguments"], 20_000_000) for c in cases])
        values = []
        for i in range(len(vectors)):
            value, = actual[str(i)]
            if result == "u64":
                index = value["Integer"]["value"]
                if type(index) is not int or index not in variants or value != returned_integer(index):
                    raise ValueError(value)
                values.append(str(index))
                continue
            index = value["Finite"]["discriminant"]
            if type(index) is not int or not 0 <= index < len(variants):
                raise ValueError(value)
            expected_value = {"Finite": {"type_id": f"mncs:0.2:finite-type:{module}::{result}",
                                        "variant_id": f"mncs:0.2:finite-variant:{module}::{result}::{variants[index]}",
                                        "discriminant": index, "payload": []}}
            if value != expected_value:
                raise ValueError(value)
            values.append(str(index))
        tables[name + "." + fn] = (domains, variants, "".join(values))
        for c in cases:
            got = actual[c["id"]]
            expected = [returned_integer(v["integer"]["value"]) if "integer" in v else {"Finite": {"type_id": v["finite"]["type_identity"],
                                    "variant_id": v["finite"]["variant_identity"],
                                    "discriminant": v["finite"]["discriminant"],
                                    "payload": v["finite"].get("payload", [])}}
                        for v in c["expected"]]
            if json.dumps(got, sort_keys=True) != json.dumps(expected, sort_keys=True):
                raise ValueError((c["id"], got, expected))
        print(fn, len(cases), flush=True)
        details[fn] = {"inputs": len(vectors), "cases": len(cases), "artifact_sha256": sha(artifact)}
    return {"source_sha256": sha(source), "corpus_sha256": sha(corpus), "functions": details}


def compile_functions(folder, compiler, source, module, name, groups):
    data = source.read_bytes()
    args = hosted._build_project_args([("00_" + source.name, source, data)], 0, stride=1024)
    calls = [call(fn, hosted.VM_EMIT_4096_CALLER_MODULE, hosted.VM_EMIT_4096_CALLER_FN,
                  args + [hosted._semantic_id_wire_value(f"mncs:0.2:function:{module}::{fn}")],
                  3_000_000_000) for fn in groups]
    print("Compiling", module, len(calls), flush=True)
    compiled = batch(folder, compiler, calls, True)
    for fn in groups:
        emitted = hosted._decode_vm_batch_value(compiled[fn][0])
        if not emitted.get("ok"):
            raise ValueError((fn, emitted.get("error_code"), str(emitted.get("error_detail"))[:300]))
        sealed = native_vm_artifact.package_native_vm_artifact(
            emitted, data, allow_multi_module=True, compiler_revision=GEN,
            stage0_revision=json.loads((COMPILER / "mncs-language.lock.json").read_text())["revision"])
        artifact = folder / f"{name}-{fn}.json"
        artifact.write_text(json.dumps(sealed, sort_keys=True, separators=(",", ":")))
        subprocess.run([VM, "admit", "--artifact", artifact], check=True, stdout=subprocess.DEVNULL)
        yield fn, artifact


def previous_coverage():
    receipt = COMPILER / "evidence/phase3-gen8-ecosystem-expansion-20261224.json"
    doc = json.loads(receipt.read_text())
    if doc["compiler_artifact_sha256"] != PIN:
        raise ValueError("prior qualification used another compiler")
    passed = {r["module"] for r in doc["results"] if r["repository"] == ROOT.name
              and r["verdict"] == "PASS" and r["cases_passed"] == r["cases_total"] > 0}
    sources = json.loads((COMPILER / "artifacts/gen8/stage0-corpus.sources.json").read_text())
    bound = {}
    for raw, digest in sources["source_sha256"].items():
        path = Path(raw)
        if path.parent.parent.name != ROOT.name:
            continue
        local = ROOT / "language" / path.name
        module = re.search(r"^module ([\w.]+);", local.read_text(), re.M)
        if not module or module[1] not in passed or sha(local) != digest:
            raise ValueError(f"requalify {local.name}")
        bound[path.name] = digest
    if len(bound) != 9:
        raise ValueError("incomplete prior coverage")
    return {"receipt_sha256": sha(receipt), "sources": bound}


def main():
    manifest = json.loads((COMPILER / "artifacts/gen8/manifest.json").read_text())
    compiler = COMPILER / manifest["custody_directory"] / manifest["artifact_name"]
    if sha(compiler) != PIN:
        raise ValueError("Gen 8 compiler identity mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        tables = {}
        modules = {n: qualify(Path(tmp), compiler, n, tables) for n in ("governance", "relations")}
        report = {"generation": GEN, "compiler_sha256": PIN, "vm_sha256": sha(VM), "modules": modules}
        report["prior_gen8"] = previous_coverage()
        path = ROOT / "src/mncs_rights_provenance/_gen8_tables.py"
        path.write_text("# Generated by scripts/qualify_gen8.py. Do not edit.\nTABLES = {\n" +
                        "".join(f"    {k!r}: {v!r},\n" for k, v in sorted(tables.items())) + "}\n")
        report["tables_sha256"] = sha(path)
        (ROOT / "evidence/gen8-rights-qualification.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    main()
