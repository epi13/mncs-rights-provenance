# MNCS Rights & Provenance

<!-- MNCS:generated:begin -->
## Project entry

Working rights-and-provenance subsystem for MNCS: machine-native provenance evidence, rights manifests, contribution attestations, release-policy evaluation, and SPDX interoperability, with uncertainty as a first-class state throughout.

```bash
python3 -m pytest tests -q
```

Declared capabilities (declarations do not establish execution health):

- `rights-provenance/0.3.0` — mncs-library (experimental)

Semantic sources and ownership: `.mncs/projections.json`.
<!-- MNCS:generated:end -->

For new operational decisions, see [exact effect relations](docs/relations.md).
The older governance interface remains available for existing consumers.
For the ecosystem-wide relational responsibility audit and post-Gen-8 roadmap (Phases II–VI), see [Phase I Relational Responsibility Audit](docs/phase-1-relational-responsibility-audit.md) and [Relational Architecture Roadmap](docs/relational-architecture-roadmap.md).

A working rights-and-provenance subsystem for the MNCS ecosystem: machine-native
provenance evidence, rights manifests, contribution attestations, release-policy
evaluation, and SPDX interoperability.

> **Status:** experimental implementation, v0.3.0. Not legal advice. Provenance
> records evidence; it does not fabricate legal conclusions, and uncertainty is
> a first-class state throughout the system.

## What actually exists here

| Component | Path | What it is |
|---|---|---|
| Normative policy core | `language/rights_policy.mncs` | Pinned Gen 8 input (profile 0.6). The backend suite runs its checked Gen-10 equivalent in `language/gen10/rights_policy.mncs` (profile 0.19). |
| Normative pressure core | `language/pressure_provenance.mncs` | Tri-state verdicts for distributed pressure (`combine_verdict`, `promotion_combined`, `authority_verdict`, `lineage_verdict`) in **MNCS-language** (module `mncs.rights.pressure.v01`). Returns bare enums so the full corpus runs on `research-bytecode` **and** `portable-wasm` with agreement. |
| Normative check projection | `language/check_projection.mncs` | Pure Outcome -> check-verdict projection plus binding-failure downgrade in **MNCS-language** (module `mncs.rights.check_projection.v01`); compiled clean, arms pinned by `tests/test_check_projection.py`. |
| Normative claims core | `language/rights_claims.mncs` | Per-claim rights status, temporal/evidence state, mechanical compatibility, attribution duty, signed-assertion layering, and supersession-link validity in **MNCS-language** (module `mncs.rights.claims.v01`). Claims stay distinct from legal facts; missing evidence is `Unknown`, conflicts are reported never resolved. 50-case corpus passes on `research-bytecode` **and** `portable-wasm` with agreement. |
| Claim query layer | `src/mncs_rights_provenance/claims.py` | Host mirror of the claims core pinned to `conformance/claims-golden-vectors.json`, plus set-level queries that compose the pure core: supersession resolution, per-claim status/attribution views, conflict reporting, supersession-problem surfacing (dangling links, mismatches, cycles), and filter projection. |
| Lineage / authority / promotion | `src/mncs_rights_provenance/lineage.py`, `authority.py`, `promotion.py` | ChangeSet lineage records, scoped authority claims (identity ≠ permission), eight independent promotion dimensions (`FAIL > UNKNOWN > PASS`, breakdown retained). |
| Multi-backend corpora | `language/corpora/`, `language/run_backend_tests.sh` | Execution corpora generated from the normative cores; run on `research-bytecode` and `portable-wasm` backends with cross-backend agreement checks. |
| Golden vectors | `conformance/golden-vectors.json`, `conformance/pressure-golden-vectors.json`, `conformance/claims-golden-vectors.json` | Cross-implementation contracts consumed by Python tests and (for policy) `mncs-validator-rs`. |
| Reference library | `src/mncs_rights_provenance/` | Python implementation: canonical JSON (RFC 8785-compatible), SHA-256 content identities, manifest/evidence-record construction, structural validation, graph integrity, policy evaluation mirroring the MNCS core, SPDX 2.3 import/export and expression parsing, bounded agent context and known-term summaries, and Compiler/Forge artifact-binding adapters. |
| CLI | `mncs-rp` | `init`, `validate`, `identity`, `graph`, `attest`, `export-spdx`, `evidence verify`, `lineage verify`, `promotion evaluate`, `artifact-binding compiler-build`, `artifact-binding forge-build`, and `artifact-binding diagnose`. Structured JSON output first. |
| Boundary projection | `src/mncs_rights_provenance/check_projection.py`, `scripts/rp_to_check.py` | Authoritative native-report -> `mncs.check-result/1` projection (PASS/FAIL/UNKNOWN vs no-claim discipline); consumed by the pinned mncs-actions family workflow (`.github/workflows/mncs-family.yml`). |
| Schemas | `schemas/v0.3/`, `schemas/v0.2/`, `schemas/v0.1/` | Canonical schemas for manifests and lineage, plus the compact agent context, governance profile, and native artifact-binding reference contract. v0.2 remains accepted; migration invents nothing. |
| Specs | `specs/` | `distributed-pressure.md` (normative v0.3 role) and `policy-core.md` (the encoding contract) — describing what is implemented. |
| Dogfood manifests | `dogfood/` | Real manifests over real files at real commits in real MNCS repositories, generated by `scripts/dogfood_generate.py`. |
| End-to-end demo | `examples/end-to-end/run_demo.sh` | Fabric executes → emits evidence → Forge scans project license declarations → manifest binds the evidence references → validator reports policy state → Commons retains findings → SPDX exports. The scan does not establish license compatibility, contributor authority, or dependency completeness; unresolved rights remain `unknown`. |

`mncs-rp evidence verify` checks only a record's canonical content digest. For
Rights evidence records at `0.2.0`, it also returns a bounded summary of the
declared claims. For other versioned records such as Forge `LicenseEvidence`
`0.3.0`, it returns the digest result and declared envelope without validating
the producer schema or interpreting claims.

## Core rule

> **Uncertainty is a valid state.** Missing evidence is representable without
> fabrication; `unknown`, `unresolved`, and `insufficient-evidence` appear in
> every vocabulary where they can truthfully occur.

## Agent context and native artifact references

Environment may bind `RIGHTS.json` and an allow-listed governance profile to
project admission. The resulting `mncs.rights-provenance.agent-context/1`
projection provides a bounded rights summary, conditional license-term
references, unresolved questions, and authorized operational guidance. It
does not adopt the MNCS permissive-license draft or make a compatibility or
ownership conclusion. See
[`docs/rights-provenance-agent-context.md`](docs/rights-provenance-agent-context.md)
for the Environment boundary and the versioned native-artifact binding
contract.

## Origin classifications

v0.1 vocabulary unchanged: `human-authored`, `human-ai-assisted`,
`human-directed-machine-generated`, `autonomous-machine-generated`,
`mixed-machine-origin`, `third-party-derived`,
`generated-from-licensed-source`, `generated-from-public-domain-source`,
`origin-uncertain`.

These describe **origin evidence**, not ownership or copyrightability.

## How the family uses it

- **mncs-fabric** emits standalone content-addressed evidence records from
  executions (`mncs-fabric provenance emit`). Process observations only;
  origin proposals must be caller-supplied and stay attributed claims.
- **mncs-forge-mcp** validates v0.2/v0.1 manifests (`observe/advisory/enforced`
  modes) and scans project license declarations into confidence-ranked
  evidence records (`rights.license-evidence.scan` / MCP tool
  `mncs_forge_license_evidence_scan`). Unknown license state is explicit.
- **mncs-validator-rs** enforces canonical release policy independently
  offline (`mncs-rs rights-validate`), pinned to this repository's golden
  vectors. Outcomes: `pass`, `pass-with-findings`, `review-required`,
  `blocked`, `invalid` — never a legal warranty.
- **MNCS-Commons** retains findings via `adapters/rights.py`: inert
  Observations with explicit UNKNOWN statuses; historical material stays
  historical through standard lifecycle/supersession semantics.
- **mncs-control-mcp** carries rights context across agent handoffs as
  producer references (`rights_evidence` relation).
- **mncs-harness** projects actor provenance into manifest participants with
  stable identity references (`to_rights_participant`).

## Family verification (mncs-actions)

This repository is the first real caller of the family verification
infrastructure. Native `mncs-rp validate` output is projected into the
shared `mncs.check-result/1` contract (`src/mncs_rights_provenance/check_projection.py`,
`scripts/rp_to_check.py`) and composed with project tests by the pinned
reusable workflow (`.github/workflows/mncs-family.yml`, boundary
`rights-family`). The native result stays authoritative; the projection
carries it without redefining it. See
`docs/mncs-actions-integration.md` for the mapping table, FAIL vs
NOT_ESTABLISHED discipline, boundary meaning, and current honest state
(rights reports UNKNOWN until release review; never fabricated to PASS).

## Distributed development pressure (six-repository coordination)

v0.3 makes rights/provenance a first-class participant in the coordinated
pressure workflow (MNCDS + Commons + Forge + mncs-language + MNCS + this
repository). See `specs/distributed-pressure.md` (normative role) and
`docs/distributed-pressure-provenance.md` (contributor guide with a worked
cross-repository example).

```bash
python3 language/tools/gen_pressure_corpus.py  # regenerate pressure corpora + vectors
bash language/run_backend_tests.sh             # multi-backend execution checks
python3 -m pytest tests/test_pressure_provenance.py
mncs-rp lineage verify dogfood/distributed-pressure-changeset.json
mncs-rp promotion evaluate dogfood/distributed-pressure-changeset.json
python3 scripts/dogfood_pressure.py            # regenerate six-PR dogfood lineage
python3 scripts/migrate_02_to_03.py RIGHTS.json
```

The dogfood lineage record binds the five sibling pressure PRs
(MNCDS #7, Commons #32, Forge #74, mncs-language #104, MNCS #71) plus this
work into one reconstructable ChangeSet, with explicit UNKNOWNs wherever
evidence is genuinely absent.

## Policy evaluation

Gate semantics live in `language/rights_policy.mncs`; see
`specs/policy-core.md` for the encoding contract, gate table, enforcement
ceilings, and outcome derivation. Host implementations are tested against
the checked-in golden vectors. Set `MNCS_BIN` to a Gen-10 CLI built from
mncs-compiler `d3a650d` or a compatible successor before running the backend
suite. The policy uses nine module constants and two nested finite defaults.
`tests/test_gen10_policy.py` expands those constructs and compares every
remaining token against the Gen 8 input. Keep the two profiles in separate
compilations since both export the same module.

```bash
python3 language/tools/gen_corpus.py        # regenerate corpora + vectors
bash language/run_backend_tests.sh          # multi-backend execution checks
python3 -m pytest tests/test_policy_golden.py
(cd ../mncs-validator-rs && cargo test --test rights)
```

## Validate the examples

```bash
python3 -m pip install -e ".[dev]"
python3 -m pytest tests -q
python scripts/validate_examples.py         # legacy v0.1 schema examples
python scripts/dogfood_generate.py && python3 -c "
from pathlib import Path
import subprocess, sys
for path in sorted(Path('dogfood').glob('*.json')):
    result = subprocess.run(['mncs-rp', 'validate', str(path), '--findings-are-not-failures'])
    if result.returncode not in (0, 4):
        sys.exit(f'{path}: validation failed')"
```

## End-to-end

```bash
bash examples/end-to-end/run_demo.sh        # KEEP_WORK=1 to inspect artifacts
python scripts/dogfood_generate.py          # regenerate dogfood manifests
```

## Maturity and limitations

- Gen-10 runs all 72 policy cases on research bytecode, portable Wasm, C11,
  LLVM IR and Cranelift. The remaining corpora run on bytecode and Wasm.
  Historical findings are recorded in `docs/language-findings.md`.
- Attestation signatures have an extension point (ed25519 detached block);
  signature *verification* lives with consumers' trust policy (see
  `mncs-validator-rs attestation/trust`), not in this format layer.
- Passing policy means project evidence requirements were met. It is not a
  warranty of title or non-infringement.

## License

Apache License 2.0. See `LICENSE`.
