# Gen-10 Native Convergence & Governed Learning Authority

This document records the current native vs retained host surfaces in `mncs-rights-provenance` and the operational contract for `bin/mncs-rp-native`.

## Native MNCS-Lang Surfaces

| Surface | Path | Scope & Verification |
|---|---|---|
| 16 normative semantic cores | `language/*.mncs` | Pinned by 16 corpora (712 cases) across `research-bytecode` and `portable-wasm` (`language/run_backend_tests.sh`) |
| Exact-effect relation evaluator | `native/mncs/rights/relations_eval.mncs` | Pure MNCS-Lang 7-dimension evaluator (`right`, `constraint`, `responsibility`, `obligation`, `provenance`, `integrity`, `coordination`), freshness `[start, end)` + `current_digest`, 1–64 distinct effects, wildcard/duplicate/empty/65-effect refusal (`tests/native/relations_eval_tests.mncs`) |
| Trusted Policy Authority CLI | `native/mncs/rights/authority_app.mncs`, `applications/authority.json`, `bin/mncs-rp-native authorize` | Evaluates exact-effect `learn` permission + Memory receipt 4-tuple lineage + independent label provenance against an independently held `mncs.rights.authority-snapshot/1`, emitting content-bound `mncs.learn.evidence-source/1` and `mncs.rights.authority-pin/1` |
| Native launcher | `bin/mncs-rp-native`, `applications/launcher.json`, `native/mncs/rights/launcher.mncs` | Routes `authorize` and `test-relations` through `mncs-gen10 run-launcher` |

## Retained Host Surfaces (Differential Oracle & Compatibility)

- `src/mncs_rights_provenance/` (Python package, 633 passing pytest cases with `MNCS_BIN`, 5 skipped where external `mncs-vm` is absent): retained for release-policy CLI (`mncs-rp`), SPDX/license resolution, continuity/checkpoint transport, and compatibility with existing consumers.
- `scripts/rp_to_check.py`: retained per `AGENTS.md` and `tests/test_agent_contract.py` (`mncs.check-result/1` projection preserving `UNKNOWN` vs no-claim).

## End-to-End Governed Learning Chain

1. `mncs-rights-provenance` (`bin/mncs-rp-native authorize`) evaluates the independent authority snapshot against the participant request and emits `mncs.learn.evidence-source/1` + `mncs.rights.authority-pin/1` (`source_sha256`, `decision_digest`, `outcome: "Proceed"`).
2. `mncs-learn` (`bin/mncs-learn train`) requires `MNCS_RIGHTS_AUTHORITY_PIN` from the trusted environment for governed evidence, refuses mutually consistent requester-invented files without an authority pin, refuses post-validation tampering (`source_sha256` mismatch), and emits `mncs.learn.producer-receipt/1` binding `artifact_sha256`.
3. `mncs-models` (`bin/mncs-models handoff`) verifies full internal `state` vs `classes` consistency, validates `artifact_sha256` against `--producer-receipt` for governed lineage (marking ungoverned calls `structural_only` / `authorization_status: "unknown"`), derives source-bound identities, and rejects failed composition (`assembly_status != 0`).
