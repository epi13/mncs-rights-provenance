# MNCS Gen 9 Entry Package

**Status:** Ready for Gen 9 kickoff (Gen 9 compilation NOT initiated during Phase VI)  
**Date:** 2026-12-25  
**Source Campaign:** Rights & Provenance Phase VI (`ses_d320d286938ecc7b`)  
**Machine-Readable Manifest:** [`evidence/gen-9-entry-package-20261225.json`](../evidence/gen-9-entry-package-20261225.json)

---

## 1. Verified Gen 8 Baselines (Preserved Unchanged)

| Component | Baseline Revision / Receipt | Verified Facts |
|---|---|---|
| **Gen 8 Self-Hosted Compiler** | `mncs-compiler` `52c1a708a110235ca26a99e8f966f2ef266c9f8a` | Fixed-point verified; 384 modules across 44 repositories (0 Gen 7 regressions); 1,889-instruction SSA target; 9M decoder nodes; checkpoint `chk_4c5364e68b5859a3`. |
| **Language / Runtime** | `mncs-language` `f21522c` | Retained `libmncs_embed.so` C ABI (`mncs_session_open`/`call_batch`/`close`); `OnceLock<bool>` WASM trace hoist (Doctor 20 KiB cold scan: 38,800 ms → 1,672 ms). |
| **VM** | `mncs-vm` `1ba9c36` | Explicit `--provider CAP=FILE` on `serve`/`batch`; bounded `FactMemoProvider`; regenerated `request_policy.artifact.json`. |
| **Store** | `mncs-store` `fa4d741` | `MR v2` (`MR\x02\x00`), `PJ v1` (`PJ\x01\x00`), `commit_delta` / `commits_since`. |
| **Index** | `mncs-index` `d778f57` | Retained `libmncs_embed.so`, live Fabric `worker-03` 64-file / 152,284 B multi-repo scale gate (`PASS`, 5/6 reuse). |
| **Doctor** | `mncs-doctor` `a669046` | 12 pure policy modules frozen on `mncs-portable-wasm-mvp` (`family.backend.json` 2.36 MiB); `health_epoch.rs` retired. |
| **Alpine Guest Reference Bases** | `worker-03` `bases/` | `alpine-3.25.1-reference-20261219` (`ebc032dc…`), `mx3-platform-clock-consumer-20261220` (`658bf1e9…`), `mx4-native-musl-builder-20261220` (`6ecd0493…`). |

---

## 2. Deduplicated Commons Pressure Audit

| Roadmap ID | Commons Record ID | Commons Status / Note | Target Domain |
|---|---|---|---|
| `P-GEN9-VM-01` | `MNCS-LANG-52A5E0C72A39` | **`obsolete`** (superseded via `OBS-ABA8E2E6F36A`; in-process `libmncs_embed.so` delivered in Phase IV) | `language-semantics` |
| `P-GEN9-LANG-01` | `MNCS-LANG-6EADB5B43079` | Open (`major`, 1 obs) | `backend.structured-artifact-effects` |
| `P-GEN9-LANG-02` (a) | `MNCS-LANG-7EE649AA6711` | Open (`major`, 2 obs — distinct legacy `mncs-service` wildcard `SVC-P-007`) | `language-semantics` |
| `P-GEN9-LANG-02` (b) | `MNCS-LANG-CB28F5A4290B` | Open (`moderate`, 1 obs — module-level `const` declarations) | `syntax.module-constants` |
| `P-GEN9-LANG-03` | `MNCS-LANG-510A137D824C` | Open (`major`, 1 obs — Profile 0.19 `4096` capacity + `iterate > 1024`) | `profile.sequence-and-iterate-bounds` |
| `P-GEN9-STDLIB-01` (a) | `MNCS-TOOLING-146FB6F4BBC6` | Open (`moderate`, 8 obs — string-capable JSON encoding) | `language-semantics` |
| `P-GEN9-STDLIB-01` (b) | `MNCS-LANG-3125AEBBC1C3` | Open (`major`, 4 obs — relation values / graph traversal) | `language-semantics` |
| `P-GEN9-VM-02` (residual) | `MNCS-RUNTIME-EE3586E7680D` | Open (`major`, 1 obs — built-in `ed25519_verify` CLI provider + SSA output typing) | `vm.capabilities` |
| `P-GEN9-VM-03` | `MNCS-COMPILER-1476DE199040` | Open (`major`, 1 obs — compact frozen backend JIT/AOT throughput) | `codegen.performance` |
| *(Doctor lowering)* | `MNCS-COMPILER-F124E232DEB3` | Open (`major`, 1 obs — nested `[byte; up_to N]` lowering bug) | `codegen.lowering` |
| `P-GEN9-FABRIC-01` | **`MNCS-RUNTIME-1424E0F55483`** | **Newly registered in Phase VI** (`major`, 1 obs) | `fabric.native-artifact-distribution` |
| `P-ENV-TOOL-01` | `MNCS-TOOLING-010FFDB287DD` | Open (`major`, **2 obs** — Phase VI-E `OBS-63F0A84EDC1E` raised RP zero-config rate `0.5 → 1.0`, `$PATH` collision still open) | `cli.executable-identity-collision` |
| `P-GEN9-COMP-01` | Gen 8 `pressure/0029..0031` | Open (self-host stage-1 C11 execution & stack scaling `< 1,800 s`) | `compiler.self-host` |

---

## 3. Prioritized Unresolved Pressures (Ranked by Ecosystem Impact & Alpine Readiness)

### Rank 1 — `P-GEN9-VM-02` residual (`MNCS-RUNTIME-EE3586E7680D`)
- **Consequence:** Delegation & observation Ed25519 verification still executes in Python host callbacks (`cryptography`) rather than inside retained `mncs-vm` / `libmncs_embed.so` sessions.
- **Minimal Reproducer:** `mncs-vm/src/bin/mncs-vm.rs` (`load_capabilities_with_artifact`); signature `gen9:vm:p-gen9-vm-02-ed25519-provider-output-typing.v1`.
- **Required Semantics:** Built-in deterministic read-only `ed25519_verify` provider + verified SSA return-type admission check.
- **Acceptance Test:** Verify signed delegation chains entirely inside retained VM session with zero Python `cryptography` callback; negative suite rejects tampered signatures, wrong keys, and malformed provider outputs.

### Rank 2 — `P-GEN9-LANG-01` (`MNCS-LANG-6EADB5B43079`)
- **Consequence:** `structured_read`, `structured_write`, and `structured_digest` work only on `mncs-research-bytecode`, blocking native `c11`/`llvm-ir`/`cranelift`/`wasm` execution of RP canonical JSON & digest cores.
- **Minimal Reproducer:** `mncs-language/crates/mncs-codegen/src/matrix.rs:166-181`; signature `rp-phase1:structured-artifact-effects.compiled-backends.v1`.
- **Required Semantics:** Realize all three structured artifact effects across compiled backends (starting with `c11` for Alpine musl and `portable-wasm`).
- **Acceptance Test:** Differential digest parity test across `research-bytecode`, `portable-wasm`, and `c11`.

### Rank 3 — `P-ENV-TOOL-01` (`MNCS-TOOLING-010FFDB287DD`)
- **Consequence:** `~/.local/bin/mncs` collides with the Python Standard CLI, causing fresh agents/scripts outside sibling-discovery wrappers to invoke the wrong binary. Phase VI-E solved discovery inside `mncs_rights_provenance` (`0.5 → 1.0`), not system-wide `$PATH` collision.
- **Minimal Reproducer:** `which mncs && mncs --help` when Python `machine-native-complexity-standard` is installed alongside `mncs-language`.
- **Required Semantics:** Disambiguate executable names (or ship a canonical dispatcher / Environment-bound toolchain shim) with explicit self-identifying `--version --json`.
- **Acceptance Test:** Fresh shell with default `$PATH` and `MNCS_BIN`/`MNCS`/`MNCS_EMBED_LIB` unset resolves Language CLI unambiguously in `mncs-environment`, `mncs-rights-provenance`, and `mncs-doctor`.

### Rank 4 — `P-GEN9-VM-03` (`MNCS-COMPILER-1476DE199040`) & `MNCS-COMPILER-F124E232DEB3`
- **Consequence:** Doctor 20 KiB cold scan is `1,672 ms` under the WASM interpreter (23.2× faster than Phase IV's 38.8 s, still > 50 ms native target); nested `[byte; up_to N]` lowering bug forces fixed-width `[byte; 64]` workarounds.
- **Minimal Reproducer:** Run release `mncs-doctor` on a 20 KiB `.mncs` source with `family.backend.json`; compile `doctor.discovery.v1` with nested `TextView { bytes: [byte; up_to 64], length: u64 }`.
- **Required Semantics:** Native AOT/JIT execution path for compact frozen artifacts + correct lowering of nested bounded sequences.
- **Acceptance Test:** 20 KiB cold scan `< 50 ms`; `doctor.discovery.v1` compiles and passes all 166 vectors without fixed-width workarounds.

### Rank 5 — `P-GEN9-FABRIC-01` (`MNCS-RUNTIME-1424E0F55483`)
- **Consequence:** Remote Fabric workers rely on a portable Python wrapper delegating back to `libmncs_embed.so` when present; signed musl-native partition artifacts cannot yet be distributed through Fabric's package allowlist (`ALLOWED_PACKAGES = {"mncs-fabric"}`).
- **Minimal Reproducer:** `mncs-index/evidence/fabric-scale-gate.json`; signature `gen9:fabric:p-gen9-fabric-01-native-artifact-distribution.v1`.
- **Required Semantics:** Content-addressed, Ed25519-verifiable distribution of compact musl-native MNCS partition artifacts preserving existing worker resource ceilings and isolation.
- **Acceptance Test:** Enrolled remote Alpine musl worker executes a distributed partition artifact with zero Python semantic wrapper and matches canonical local digest.

### Rank 6 — `P-GEN9-LANG-03` (`MNCS-LANG-510A137D824C`)
- **Consequence:** Unestablished Profile 0.19 `4096`-capacity execution & `iterate <= 1024` limit force manual 4×/8× chunked loops in manifests, SPDX expressions, and multi-claim graphs.
- **Acceptance Test:** Execute 4,096-element sequence & single `iterate` loop across `research-bytecode`, `portable-wasm`, and `c11`.

### Rank 7 — `P-GEN9-LANG-02` (`MNCS-LANG-7EE649AA6711`, `MNCS-LANG-CB28F5A4290B`)
- **Consequence:** Missing enum wildcard `_ =>` arm and module-level `const` declarations inflate normative `.mncs` source size and duplicate constants across modules.
- **Acceptance Test:** Compile and verify `validation.py` / `governance.py` candidate ports using module `const` and exhaustive-plus-wildcard matches.

### Rank 8 — `P-GEN9-STDLIB-01` (`MNCS-TOOLING-146FB6F4BBC6`, `MNCS-LANG-3125AEBBC1C3`)
- **Consequence:** No native parameterized RFC 8785 `JsonWriter<N>` or open-addressed relation/graph traversal library (`std/relation_walk.mncs`), keeping JSON canonicalization and graph walks in Python/Rust hosts.
- **Acceptance Test:** Cross-backend JCS byte-equality test + bounded cycle/supersession graph walk test.

### Rank 9 — `P-GEN9-COMP-01` (Gen 8 `pressure/0029..0031`)
- **Consequence:** Stage-1 self-host compiler build time remains above 1,800 s without native C11 stage-1 execution and backend stack scaling.
- **Acceptance Test:** Fixed-point Gen 9 self-host pass completes in `< 1,800 s` with zero regressions across all 384+ Gen 8 modules.

---

## 4. Recommended Gen 9 Advancement Order

1. **Wave 1 (Foundational Correctness & Safety):** `MNCS-COMPILER-F124E232DEB3` (nested `[byte; up_to N]` lowering) + `P-GEN9-VM-02` residual (`ed25519_verify` VM provider & SSA output typing) + `P-ENV-TOOL-01` (`$PATH` CLI disambiguation).
2. **Wave 2 (Native Backend Coverage & Speed):** `P-GEN9-LANG-01` (`structured_*` on `c11`/`wasm`) + `P-GEN9-VM-03` (compact AOT/JIT `< 50 ms` Doctor cold scan) + `P-GEN9-COMP-01` (stage-1 C11 self-host speed).
3. **Wave 3 (Expressiveness & Stdlib):** `P-GEN9-LANG-02` (`const` + `_ =>` wildcard) + `P-GEN9-LANG-03` (`4096` capacity / `iterate > 1024`) + `P-GEN9-STDLIB-01` (`JsonWriter<N>` + `relation_walk.mncs`).
4. **Wave 4 (Distributed Musl & Alpine Self-Construction):** `P-GEN9-FABRIC-01` (signed musl artifact distribution to remote Fabric workers) -> return to full MNCS-Alpine native self-hosting campaign.

*(Minor tooling finding from Phase VI-D: `worker-03-bootstrap.py stop` prints `phase=stopped` after clean QMP/guest poweroff without persisting `phase: "stopped"` in `state.json`; fix during Alpine return.)*

## Independent qualification addendum

The [new measurements](../evidence/phase-6-independent-20261225.json) leave cross-model readiness unresolved. The original pressure ranking remains provisional. Linked debugger discovery now resolves registered sibling checkouts. Standalone executable discovery remains open. A stale Stage-0 receipt prevented compiler product consumption until the pinned provider was rebuilt. The Alpine run verified guest-native partition decisions and OpenRC restart on a host-prepared clone. It did not qualify guest-native construction or all six scenarios. No Gen 9 compiler work was initiated.
