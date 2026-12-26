"""Read-only Gen 8 custody check. Run with the compiler checkout as argument."""

import hashlib
import json
import sys
from pathlib import Path


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check(value, expected, label):
    if value != expected:
        raise ValueError(f"{label}: {value!r} != {expected!r}")


def verify(root):
    sys.path.insert(0, str(root / "tools"))
    import compiler_succession as succession

    production = root / "evidence/phase3-gen8-production-qualification-20261224.json"
    report = json.loads(production.read_bytes())
    check(report["qualification_passed"], True, "production qualification")
    receipts = report["component_receipts"]
    for name, receipt in receipts.items():
        check(digest(root / receipt["path"]), receipt["sha256"], name)
    baseline = report["compiler_under_test"]
    check(baseline["fixed_point_receipt"], receipts["fixed_point"], "fixed point receipt")
    point = json.loads((root / receipts["fixed_point"]["path"]).read_bytes())
    check(point["status"], "passed", "VM fixed point")
    native = json.loads((root / receipts["native_fixed_point"]["path"]).read_bytes())
    check(native["passed"], True, "native fixed point")
    check(native["input_artifact_sha256"], baseline["artifact_sha256"], "native input")
    frozen = succession.freeze_compiler_closure()
    check(frozen["manifest_sha256"], baseline["manifest_sha256"], "reconstructed source manifest")
    copies = {}
    for layer in ("existing_generation", "rebuilt_generation"):
        item = point[layer]

        def relocate(key, item=item):
            path = Path(item[key])
            return root.joinpath(*path.parts[path.parts.index(".build") :])

        artifact = relocate("artifact_path")
        provenance = relocate("provenance_path")
        record = json.loads(provenance.read_bytes())
        check(digest(artifact), baseline["artifact_sha256"], layer)
        for field in ("artifact_sha256", "artifact_id"):
            check(record[field], baseline[field], field)
            check(item[field], baseline[field], field)
        check(record["compiler_source_manifest_sha256"], frozen["manifest_sha256"], layer)
        check(record["closure_sources"], frozen["closure_source_summary"], layer)
        copies[layer] = dict(
            path=str(artifact.relative_to(root)),
            bytes=artifact.stat().st_size,
            provenance_sha256=digest(provenance),
            **{
                k: record[k]
                for k in (
                    "locked_stage0_revision",
                    "locked_stage0_sha256",
                    "canonical_vm_revision",
                    "execution_vm_sha256",
                    "admission_vm_sha256",
                    "producer_artifact_sha256",
                    "sealing_compiler_revision",
                )
            },
        )
    return {
        "baseline": baseline,
        "production_sha256": digest(production),
        "receipts": receipts,
        "qualified": report["summary"],
        "copies": copies,
        "sources": frozen["closure_source_summary"],
        "resources": point["rebuilt_generation"]["generation_vm"],
        "seconds": point["total_wall_seconds"],
    }


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).resolve()), indent=2))
