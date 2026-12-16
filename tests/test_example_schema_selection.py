from __future__ import annotations

import json

from scripts.validate_examples import ROOT, schema_path_for


def load_example(path: str) -> dict[str, object]:
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def test_current_handoff_manifest_uses_v03_schema() -> None:
    example = load_example("examples/rights-handoff.RIGHTS.json")

    assert schema_path_for(example) == ROOT / "schemas/v0.3/mncs-rights-manifest.schema.json"


def test_versioned_lineage_and_extension_examples_select_their_schemas() -> None:
    cases = {
        "examples/v0.3/lineage-record-example.json": "schemas/v0.3/lineage-record.schema.json",
        "examples/v0.4/lineage-from-live-compiler-binding.json": "schemas/v0.4/lineage-record.schema.json",
        "examples/v0.4/implementation-lineage-rights-handoff.json": (
            "schemas/extensions/v0.1/implementation-lineage.schema.json"
        ),
    }

    for example_path, schema_path in cases.items():
        assert schema_path_for(load_example(example_path)) == ROOT / schema_path


def test_legacy_examples_keep_the_v01_manifest_schema() -> None:
    example = load_example("examples/human-authored.json")

    assert schema_path_for(example) == ROOT / "schemas/mncs-rights-manifest.schema.json"
