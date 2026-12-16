#!/usr/bin/env python3
"""Validate every versioned MNCS Rights & Provenance JSON example."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = ROOT / "schemas"
EXAMPLES_DIR = ROOT / "examples"


def schema_path_for(instance: object) -> Path | None:
    """Select the normative schema for an example's declared record version."""
    if not isinstance(instance, dict):
        return None

    version = instance.get("schema_version")
    if version == "0.1.0":
        return SCHEMAS_DIR / "mncs-rights-manifest.schema.json"
    if version == "0.2.0":
        schema_name = (
            "mncs-rights-manifest.schema.json"
            if "artifact" in instance
            else "evidence-record.schema.json"
        )
        return SCHEMAS_DIR / "v0.2" / schema_name
    if version == "0.3.0":
        schema_name = (
            "lineage-record.schema.json"
            if "lineage_id" in instance
            else "mncs-rights-manifest.schema.json"
        )
        return SCHEMAS_DIR / "v0.3" / schema_name
    if version == "0.4.0":
        return SCHEMAS_DIR / "v0.4" / "lineage-record.schema.json"
    if version == "mncs.rights-provenance.implementation-lineage/0.1.0":
        return SCHEMAS_DIR / "extensions" / "v0.1" / "implementation-lineage.schema.json"
    return None


def load_json(path: Path) -> object:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def main() -> int:
    failures = 0
    example_paths = sorted(EXAMPLES_DIR.rglob("*.json"))
    if not example_paths:
        print("ERROR: no examples found", file=sys.stderr)
        return 1

    validators: dict[Path, Draft202012Validator] = {}

    for path in example_paths:
        instance = load_json(path)
        schema_path = schema_path_for(instance)
        if schema_path is None:
            failures += 1
            print(f"FAIL {path.relative_to(ROOT)}")
            version = instance.get("schema_version") if isinstance(instance, dict) else None
            print(f"  <root>: unsupported schema_version {version!r}")
            continue
        if not schema_path.is_file():
            failures += 1
            print(f"FAIL {path.relative_to(ROOT)}")
            print(f"  <root>: schema is missing: {schema_path.relative_to(ROOT)}")
            continue
        validator = validators.get(schema_path)
        if validator is None:
            schema = load_json(schema_path)
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)
            validators[schema_path] = validator
        errors = sorted(validator.iter_errors(instance), key=lambda err: list(err.path))
        if errors:
            failures += 1
            print(f"FAIL {path.relative_to(ROOT)}")
            for error in errors:
                location = ".".join(str(part) for part in error.path) or "<root>"
                print(f"  {location}: {error.message}")
        else:
            print(f"PASS {path.relative_to(ROOT)}")

    if failures:
        print(f"\n{failures} example(s) failed validation.", file=sys.stderr)
        return 1

    print(f"\nValidated {len(validators)} schema(s) and {len(example_paths)} example record(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
