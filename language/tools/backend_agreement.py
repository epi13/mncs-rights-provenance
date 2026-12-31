"""Run isolated native experiments and check complete, exact corpus agreement."""
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPORA = (
    ('gen10/report_coherence', 'report-coherence'),
    ('gen10/rights_policy', 'policy-evaluation'),
    ('gen10/rights_policy', 'severity-combine'),
    ('gen10/rights_policy', 'gate-severities'),
    ('pressure_provenance', 'pressure-verdict'),
    ('rights_claims', 'claims'),
    ('rights_license_actions', 'license-action-guidance'),
    ('rights_agent_governance', 'agent-governance'),
    ('implementation_lineage', 'implementation-lineage'),
    ('manifest_reference_consistency', 'manifest-reference-consistency'),
    ('source_license_status', 'source-license-status'),
    ('rights_governance', 'governance'),
    ('rights_relations', 'relations'),
    ('rights_hierarchy', 'hierarchy'),
    ('rights_index', 'index'),
    ('rights_freshness', 'freshness'),
    ('rights_attenuation', 'attenuation'),
)
BACKENDS = ("research-bytecode", "portable-wasm")


def outcomes(expected, cases):
    values = {case["case_id"]: case["returned"] for case in cases}
    if (not expected or len(set(expected)) != len(expected)
            or len(cases) != len(expected) or set(values) != set(expected)):
        raise ValueError("missing, duplicate or unexpected corpus cases")
    failed = [c["case_id"] for c in cases if c.get("expectation_met") is not True]
    if failed:
        raise ValueError(f"unmet expectations: {failed[:8]}")
    return json.dumps(values, sort_keys=True, allow_nan=False)


def main():
    from mncs_rights_provenance.license_action_runtime import (
        _language_binary_on_path,
        _selected_binary,
    )
    binary = (_selected_binary()[0] if os.getenv("MNCS_BIN") or os.getenv("MNCS")
              else _language_binary_on_path())
    for program, name in CORPORA:
        corpus = ROOT / "corpora" / f"{name}-corpus.json"
        expected = [c["id"] for c in json.loads(corpus.read_text())["cases"]]
        reference = None
        backends = BACKENDS
        if program == "gen10/rights_policy":
            backends += ("c11", "llvm-ir", "cranelift")
        for backend in backends:
            print(f"== {backend} / {name}", flush=True)
            with tempfile.TemporaryDirectory(prefix="mncs-rp-") as tmp:
                output = Path(tmp) / "out"
                subprocess.run([str(binary), "experiment", "run", str(ROOT / f"{program}.mncs"),
                                "--backend", backend, "--corpus", str(corpus),
                                "--output-dir", str(output)], check=True, stdout=subprocess.DEVNULL)
                cases = json.loads((output / "result.json").read_text())["cases"]
                actual = outcomes(expected, cases)
                if reference is not None and actual != reference:
                    raise ValueError(f"{name}: {backend} disagrees with {BACKENDS[0]}")
                reference = actual
        print(f"   agreement: {len(expected)} cases across {len(backends)} backends")


if __name__ == "__main__":
    main()
