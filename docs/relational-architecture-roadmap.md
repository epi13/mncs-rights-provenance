# Rights & Provenance Relational Architecture Roadmap (Phases II–VI)

**READY FOR GEN 9** for experimental advancement. No generation was started.
The [entry package](gen-9-entry-package.md) and [final qualification record](../evidence/phase-6-final-20261225.json) supersede the historical checklist below for priority and current status. Canonical promotion remains a separate governance decision.

**Updated** 2026-12-25
**Grounded In:** [`docs/phase-1-relational-responsibility-audit.md`](phase-1-relational-responsibility-audit.md)  
**Machine-Readable Evidence:** [`evidence/phase-1-relational-responsibility-audit-20261224.json`](../evidence/phase-1-relational-responsibility-audit-20261224.json)  
**Regression Spec:** [`conformance/phase-1-operational-scenarios.json`](../conformance/phase-1-operational-scenarios.json)

---

## Guiding Architectural Principles

1. **Domain Ownership Preserved:** Rights & Provenance owns relational expression, evaluation, lineage/continuity semantics, and projection contracts — never execution, scheduling, storage internals, or legal warranties.
2. **Exact-Effect First, Coordination Separate:** All operational admission converges on `mncs.rights.relations.v01` (6 eligibility dimensions + independent 7th `coordination` dimension -> `Proceed`/`Observe`/`Coordinate`/`Decline`). Coordination may delay work (`Coordinate`), never supply permission (`Right`).
3. **One Normative Native Execution Path:** Every normative `.mncs` core executes directly (via compiled `mncs.vm.artifact/1` or C11 native artifact), retiring Python host mirrors rather than maintaining dual implementations.
4. **Participant Capability Independence:** Success must not require reading prose documentation, diagnosing `$PATH` collisions, or manually recovering procedural claim deadlocks. Deterministic automation, small models, and OS daemons must be first-class participants.
5. **Explicit Uncertainty:** Missing evidence, stale snapshots, and unverified runtime bindings remain `UNKNOWN`/`Observe` — never fabricated to `PASS`/`Proceed`.

---

## Phase II — Native MNCS Semantic Conversion

**Entry Gate:** Gen 8 compiler campaign (`ses_ab6d78451164d572`) completed and merged into `mncs-compiler` `main`.

### Priority 1 (Immediate, Unblocked Today)
1. **Resolve `$PATH` `mncs` binary collision & widen RP backend matrix:**
   - Remove the stale `LF-1` exclusion in `language/run_backend_tests.sh:70-72` (re-verified resolved in `mncs-language@6fc0a13`).
   - Widen `language/run_backend_tests.sh` beyond `research-bytecode` + `portable-wasm` to include `c11`, `llvm-ir`, and `cranelift` (resolved `LF-5`).
   - Update `license_action_runtime.py` and `tests/test_claims.py` to resolve the Language CLI explicitly (rejecting the Standard Python CLI on `$PATH` with a clear diagnostic, or binding through the Environment-resolved toolchain artifact).
2. **Qualify remaining 2 of 11 `.mncs` cores (`rights_governance.v01`, `rights_relations.v01`)** under the Gen 8 self-hosted compiler so 11/11 RP cores are compiler-qualified.

### Priority 2 (Retire the 10 Python Host Mirrors)
3. **Replace subprocess `mncs experiment run` with direct VM/native artifact execution** (depends on `P-GEN9-VM-01` / `MNCS-LANG-52A5E0C72A39` / `P-VM-COMPILER-001`):
   - Freeze all 11 normative `.mncs` cores into content-addressed `mncs.vm.artifact/1` (or C11 native) artifacts.
   - Route `gates.py`, `policy.py`, `policy_input.py`, `promotion.py`, `authority.py`, `lineage.py`, `claims.py`, `relations.py`, `implementation_lineage.py`, `manifest_reference_consistency.py`, `check_projection.py`, and `agent_context.py` through the single native runtime bridge, deleting duplicated Python mirror logic (~3,800–5,200 LOC).

### Priority 3 (Convert Pure Host-Only Semantics to Native MNCS)
4. **Canonical JSON & SHA-256 (`canonical.py`, `evidence.py`):** Move canonical digesting onto `std/sha256.mncs` + parameterized `JsonWriter<N>` (`P-GEN9-STDLIB-01`) or compiled-backend `structured_digest` (`P-GEN9-LANG-01`), unifying RFC 8785 JCS across `mncs-rights-provenance`, `mncs-fabric`, `mncs-validator-rs`, `mncs-lineage`, `MNCS-Commons`, and `mncs-test`.
5. **SPDX 2.3 expression parser (`spdx.py`, 361 LOC):** Rewrite recursive-descent `_SPDXExpressionParser` as a bounded operator-stack state machine with flat node arrays (`[SpdxNode; N]`), avoiding structural recursion (`matrix.rs:108`).
6. **Set/graph queries (`claims.py`, `graph.py`):** Move supersession walking, cycle detection, and pairwise conflict detection onto parameterized `std/relation_walk.mncs` + bounded string interner (`P-GEN9-STDLIB-01`).
7. **Manifest structural validation (`validation.py`, 1,121 LOC):** Convert core structural invariants into native MNCS once enum wildcards (`MNCS-LANG-7EE649AA6711`), module `const` (`P-GEN9-LANG-02`), and Profile 0.19 `4096`-capacity conformance (`P-GEN9-LANG-03`) land.
8. **Cryptographic boundary (`provider.py`, `continuity.py`):** Keep Ed25519 verification behind a typed VM `CapabilityEnv` provider (`P-GEN9-VM-02`) and `mncs-crypto` rather than re-implementing crypto in Python.

**Phase II Exit Criteria:** 11/11 `.mncs` cores execute natively at runtime (0 Python host mirrors); `mncs-rights-provenance` passes all tests on default `$PATH` without manual `MNCS_BIN`; canonical JSON & SPDX parser run natively across backends.

---

## Phase III — Relational Expression, Composition & Hierarchy Support

1. **Exact-Effect Composition & Non-Git/OS Vocabularies:**
   - Extend `mncs.rights.relations.v01` to support multi-effect atomic composition and explicit typed resource/participant namespaces (`repo:*`, `worktree:*`, `service:*`, `process:pid:start_marker`, `device:*`, `image:*`, `package:*`, `job:*`) without prefix-matching or implicit inheritance.
   - Generalize `authority.py` and `lineage.py` vocabularies to include OS actors (`daemon`, `process`, `init`, `machine`, `package_manager`) and non-Git artifact/image/boot-generation lineage (`mncs-alpine`, `mncs-media`, `mncs-models`).
2. **Bounded Relational Indexing & Explicit Hierarchy Evaluation:**
   - Provide a native bounded open-addressed key interner / hash table (`P-GEN9-STDLIB-01`) so `(participant, intent, resource, revision, kind, dimension)` keys index natively without host pre-interning.
   - Support explicit, evidence-backed scope/delegation composition (where every delegation edge is an explicit signed/evidenced fact — never implicit parent-scope inheritance).
3. **Dual-Mode Freshness for Distributed & Offline/Boot Operation:**
   - Extend `continuity.py` and `mncs.rights.relations.v01` with two explicit freshness bases:
     - `peer-quorum` (1–64 replicas + wall-clock `[start, end)` for connected fleets).
     - `local-root-monotonic` (pinned local checkpoint + monotonic generation/boot-epoch for pre-NTP early boot and `DECLARED_OFFLINE` `mncs-alpine` recovery).
4. **Dynamic Capability Attenuation Contract (`SVC-P-014` alignment):**
   - Define relational attenuation tokens for long-running services (`mncs-service`, `mncs-platform`, `mncs-fabric`) so per-connection/per-request authority is derived from exact relational grants rather than process-wide CLI flags.

**Phase III Exit Criteria:** All 17 scenarios in `conformance/phase-1-operational-scenarios.json` (11 ecosystem + 6 MNCS-Alpine) execute end-to-end against native MNCS relation + continuity cores, including offline/monotonic freshness and `(PID, start_marker)` process succession.
**Fixture qualification complete.** [Phase III-E](phase-III-E.md) records 17 signed scenarios, including process succession and boot-scoped verification. Live Alpine workloads remain in Phase VI.

---

## Phase IV — Efficient Relational Projections & Incremental Invalidation

**Status: COMPLETE (2026-12-24).** Durable before-and-after measurements, live Fabric receipts, and cross-repository commits are recorded in [`evidence/phase-4-efficient-projections-20261224.json`](../evidence/phase-4-efficient-projections-20261224.json).

1. **IV-A — Store and Index wire compatibility & full Index regression verification (COMPLETE)**
   - `mncs-index` (`98a78d9`, `57c5f7f`) reads legacy `MR v1`, typed `MR v2` with metadata roots, and `PJ v1` projection state replay/lookup.
   - Completed the previously interrupted full 21-file `mncs-index` regression suite (`331 passed, 3 skipped in 75.47 s`, `0` failures).
2. **IV-B — Dependency-Keyed Incremental Invalidation & Retained Execution (`P-GEN9-VM-02`) (COMPLETE)**
   - `mncs-language@58519d25`: skipped redundant artifact SHA-256 re-hashing on already-admitted `mncs-embed` sessions.
   - `mncs-store@fa4d7411`: exposed native `store.projection.v1` (`PJ v1`) in `StoreSession` and added exact per-generation `commit_delta` / `commits_since` incremental feeds (`94 passed in 4.71 s`).
   - `MNCS-Commons@ea1bc45a`: eliminated double row-folding in `lifecycle.mncs`, added O(1) alias lookup and dependency-keyed per-pressure incremental partition caching (`family agent-context`: **6,701.7 ms -> 198.3 ms warm**, 33.8× speedup; `19 passed`).
   - `mncs-language-service@bb16fd29`: added bounded dependency-keyed manifest and Commons projection caches in `family_context.rs` (`mncs-family-context`: **6,825.3 ms -> 363.7 ms warm CLI**, 18.8× speedup, `69 passed`).
   - `mncs-vm@f131faea`: wired explicit `--provider CAP=FILE` into `mncs-vm serve` / `mncs-vm batch` and added bounded read-only `FactMemoProvider` (`mncs.vm.fact-memo-provider/1`); residual `ed25519_verify` provider & output typing registered as `MNCS-RUNTIME-EE3586E7680D`.
   - `mncs-rights-provenance`: added native `language/rights_partition.mncs`, working-set partitioning (`<= 65,536` rows/partition) with `PJ v1` + `MR v2` bindings and selective transitive invalidation (`partitioning.py`), retained `mncs-vm serve` in `NativeIndex` (**115.6 ms -> 1.44 ms** uncached miss median, 80.2× speedup, 1 process spawn), and digest-keyed row parse caching in `provider.py`.
3. **IV-C — Eliminate Startup-Cost Workaround Caches (COMPLETE)**
   - `mncs-doctor@dee129cd`: froze 12 pure policy modules onto `mncs-portable-wasm-mvp` (`family.backend.json`: **56.94 MiB -> 2.36 MiB**, −95.9%; release binary **73.3 MiB -> 22.42 MiB**, −69.4%), split `verify_process.mncs` behind lazy `OnceLock` loading, added stat-keyed toolchain binary probe caching, and **retired** `src/health_epoch.rs` (1,105 LOC), `tests/health_epoch.rs` (477 LOC), and ~540 LOC of `main.rs` epoch plumbing (`166 passed`, `clippy -D warnings` clean; live 2-file warm latency **146.8 ms** vs **2,065.1 ms** before). Registered two Gen 9 compiler pressures (`MNCS-COMPILER-F124E232DEB3`, `MNCS-COMPILER-1476DE199040`).
4. **IV-D — Distributed Consumption & Bounded Resource Envelopes (`PRESS-019`) (COMPLETE)**
   - `mncs-index@6d0faf03`: replaced per-window subprocess storms (`50.37 s / 211 subprocesses` -> `231.5 ms hot / 0 exec subprocesses`, **217.6× speedup**) with retained `libmncs_embed.so`, added live `EmbeddedStore` incremental sync, native `src/partition.mncs`, versioned wire contracts (`mncs.partition.plan/1`, `mncs.partition.output/1`), Fabric EA-NEXT-002 worker transport, idempotent `PartitionMerger`, and adversarial delivery + worker-kill recovery tests (`tests/test_distributed.py`, `6/6 passed`).
   - Executed 4 partitions across a 16-file / 25,145 B corpus on enrolled live Fabric worker **`worker-03`** (~62 ms/partition remote execution, byte-identical `index_hash` vs local `build_snapshot_v2`). Resolved `PRESS-010` and `PRESS-019`; updated `evidence/fabric-scale-gate.json` to **`PASS`**.

**Phase IV Exit Criteria (All Satisfied):** Warm relational projection & preflight latency `< 500 ms` (`198 ms` Commons, `364 ms` `mncs-family-context`, `147 ms` live Doctor, `1.44 ms` retained `NativeIndex`); zero per-window subprocess storms (`exec_subprocesses == 0` in `mncs-index`); `mncs-store` and `mncs-index` agree live on `MR\x02\x00` and `PJ\x01\x00`; dependency-keyed incremental partition invalidation and bounded distributed Fabric consumption verified with executable evidence; `health_epoch.rs` retired; `PRESS-019` resolved.

---

## Phase V — Consumer Integration & Elimination of Redundant Mechanisms (COMPLETE)

**Status:** COMPLETE (`2026-12-24`, campaign session `ses_a13e22cce1974695`, machine-readable evidence in `evidence/phase-5-consumer-integration-20261224.json`). All subphases **V-0**, **V-A**, **V-B**, **V-C**, and **V-D** implemented, verified, merged, and published across 14 repositories.

0. **V-0 — Prior-Phase Qualification & Corrections (COMPLETE)**
   - `mncs-rights-provenance`: eliminated synthetic `fetch`/`verify=True` stub in `partitioning.py`, enforced mandatory Ed25519 cryptographic verification across admission, distributed consumption (`evidence_blobs_b64`), `reconstruct_view()`, and `evaluate()`, and routed production partition policy (`admit_partition_policy`, `invalidation_verdict_policy`, `partition_completeness_policy`) through native `language/rights_partition.mncs` via retained `libmncs_embed.so` (`authority_engine="native-mncs-embed"`), demoting Python copies to `reference_*_policy` differential oracles.
   - `mncs-vm@1ba9c36`: regenerated `native/mncs/vm/request_policy.artifact.json` against current stdlib; `native_admission_policy` & full `cargo test` green.
   - `mncs-language-service@bb16fd2`: completed `random_scripts_match_clean_recomputation` in `--release` (`1/1 passed in 143.69 s`).
   - `mncs-language@f21522c` + `mncs-doctor@a669046`: hoisted `MNCS_WASM_TRACE` out of the per-opcode WASM loop (`OnceLock<bool>`), split `DelimiterState` into a record with separate stack pointer, and widened `delimiter_feed` to `1,024 B`, cutting 20 KiB cold scan latency from **38,800 ms -> 1,672 ms (23.2× faster)**.
   - `mncs-index@d778f57`: extended multi-repo scale qualification to **64 real `.mncs` files / 152,284 B across 5 repos & 6 partitions**, catching and fixing `extract.py` `>32 B` symbol-segment crash and `FABRIC_PARTITION_WORKER_SOURCE` `TERMS_PER_FILE_CAP=256` parity divergence; verified byte-identical `index_hash` and `mncs_fingerprint` against live remote Fabric **`worker-03`** (`5/6` partitions reused on 1-file edit = **83.33% reuse**, `0` exec subprocesses).
1. **V-A — Control MCP Exact-Effect Admission & Authenticated Principals (`mncs-control-mcp@743d3cd`) (COMPLETE)**
   - Mediated all **44/44** mutating/destructive/process-launching/network-mutating tools (`file_write`, `file_patch`, `file_delete`, `terminal_exec`, `terminal_start`, `git_merge`, `git_push`, and 37 others) through `EffectAdmissionGate.admit()` backed by `mncs_rights_provenance.relations` (`unmediated_mutating_tools == 0`); kept all **64** read-only tools unencumbered.
   - Added distinct per-client/per-session authenticated principals (`cli_*` in `PrincipalRegistry`) with narrowed delegation, scope/action/network confinement, transitive revocation, session continuity, and fenced-session enforcement.
   - Added typed structured RPC v2 (`mncs.environment.rpc/2`) over `AF_UNIX` alongside v1 `argv` backward compatibility; confined `specialist_route_shadow` to project scope.
2. **V-B — Unified Environment Relational Authority (`mncs-environment@bb1414e`) (COMPLETE)**
   - Promoted `mncs_env/relational.py::evaluate_authority` to the primary canonical authority path in `Session.check`; fixed `authority.py` target-check (`execute`/`delete`/`normpath`) and case-canonical repository/claim matching (`canonical_repo_key`: `"MNCS-Commons"` == `"mncs-commons"`).
   - Unified `capability_preflight` and `invoke --dry-run` around `Session._plan_invocation`; added isolated relative-pointer linked worktree registration and fail-soft clean merged auto-retirement in `Session.complete()`.
3. **V-C — Unified 14-Gate Rights Policy & Evidence Negotiation (COMPLETE)**
   - `mncs-forge@31cb170`: replaced partial 3-state evaluator with canonical 14-gate `_rights_release_projection()` for both `0.2.0` and `0.3.0`; added `Cargo.toml` package/workspace license scanning and wired `scan_license_evidence` into `draft_manifest()`.
   - `mncs-validator-rs@2973876`: added `0.3.0` manifest support and aligned unverified source classification with canonical `policy_input.py`.
   - `MNCS-Commons@a468dce` + `mncs-fabric@78fdb07`: implemented explicit `0.2.0`/`0.3.0` evidence schema negotiation (`0` erroneous rejections).
   - `mncs-actions@8f135a2`: retired duplicate `classify_rights_report`/`map_rights_outcome` in favor of `mncs_rights_provenance.check_projection`.
4. **V-D — Non-Git & Remediation Consumers (COMPLETE)**
   - `mncs-environment@bb1414e`: decoupled `kind == "project"` claims from `git_common_directory_identity`.
   - `mncs-debug@0f7b4ea`: replaced `_run_git_clean` (`git status`) with `ContentDigestTransaction` (SHA-256 base check, atomic rename, rollback).
   - `mncs-test@148942a`: replaced sibling `importlib` family contract loading with bundled digest-pinned versioned JSON Schemas (`17/17` passed with `MNCS_COMMONS_ROOT` unset).
   - `mncs-lineage@e8bdbc5`: aligned `authority_independent` verification with live `mncs-validator-rs` (`mncs-rs --json trust-evaluate`) Ed25519 DSSE verification.

**Phase V Exit Criteria (All Satisfied):** Zero unmediated mutating tools in `mncs-control-mcp` (`44/44` mediated); 1 canonical relational authority path in `mncs-environment`; 1 canonical 14-gate rights evaluator across Forge/Validator/RP; zero erroneous `0.2.0`/`0.3.0` rejections in Commons/Fabric; verified authenticated delegation & partition integrity; non-Git operation verified across Environment/Debug/Test/Lineage; all **17/17** Phase I/III operational scenarios (11 ecosystem + 6 Alpine-oriented) pass with warm native projection latency **p50 = 0.706 ms / p95 = 0.775 ms** (`< 500 ms` target) and zero-LLM deterministic consumer harnesses passing in `0.38 ms` with `0` subprocesses.

---

## Phase VI — Autonomous Operation, Verification & Ambience Measurement (COMPLETE)

**Status:** COMPLETE (`2026-12-25`, campaign session `ses_d320d286938ecc7b`).  
**Evidence:** [`evidence/phase-6-autonomous-qualification-20261225.json`](../evidence/phase-6-autonomous-qualification-20261225.json), [`evidence/phase-6-trials-ledger-20261225.json`](../evidence/phase-6-trials-ledger-20261225.json), [`../mncs-alpine/evidence/2026-12-25-phase6-rights-provenance-alpine-qualification.json`](../../mncs-alpine/evidence/2026-12-25-phase6-rights-provenance-alpine-qualification.json)  
**Gen 9 Entry Package:** [`docs/gen-9-entry-package.md`](gen-9-entry-package.md) ([`evidence/gen-9-entry-package-20261225.json`](../evidence/gen-9-entry-package-20261225.json))

### Phase I → Phase VI KPI Progression

| KPI | Phase I Baseline | Phase VI Baseline (live `main` pre-fix) | Phase VI Final (verified `a678488f`) | Target |
|---|---|---|---|---|
| `zero_config_native_invocation_rate` | `0%` | `0.5` (`1/2`) | **`1.0` (`2/2`)** | `100%` |
| `stale_held_claim_ratio` (raw immutable log) | `94.3%` (`33/35`) | `1.0` (`34/34`) | `1.0` (`34/34` raw; **`--live-only` available**) | `< 5%` |
| `projected_stale_held_claim_ratio` (projected view) | n/a | n/a | **`0.0` (`0/0`)** | `0.0` |
| `authority_bypass_count` | `7` | `0` static (4 `ro` mutation-capable found) | **`0` (`0/45`, `108` total, `fabric_work_*` default RO)** | `0` |
| `canonical_identity_collisions` | `2` | `0` (`0/2`) | **`0` (`0/2`)** | `0` |
| `deferral_to_recovery_steps` | `4+` | `1` (`1/1`) | **`1` (`1/1`)** | `1` |

### Summary of Completed Subphases (VI-0 through VI-F)
- **VI-0:** Three independent read-only audits (`504690e8`, `a6a13cc2`, `3e22a59d`); fixed `mncs-forge@ada0e53` (`compile_workspace.py` architecture allowlist, 19/19 PASS); hardened `mncs-control-mcp@c34a232` (`journal_context_collect` mediated, `fabric_work_status`/`result` default `sync_commons=False`, dynamic `unmediated_mutating_tools`, fail-closed `ImportError`, traversal/destination/revocation/v2 RPC fixes, 85 passed, `ruff` clean); hardened `mncs-environment@4692af0` (`--live-only`, `superseded` ordering before expiry, `project` claim anchor guard, 90/90 PASS); hardened `mncs-rights-provenance` (`partitioning.py` header digest binding, `boot_epoch` check, `reconstruct_view` crypto re-verify, sharded upstream revocation, non-self-referential `PJ v1` `supersedes`, `verify_observations` toggle invalidation, zero-config `license_action_runtime` resolution, 601 passed, 0 failed).
- **VI-A:** Automated ambience measurement module `src/mncs_rights_provenance/ambience.py` + `scripts/audit_ecosystem_relations.py --ambience-report` (distinguishes `unavailable` from `0`, records self-cost: `25.1 s`, `29.35 MiB RSS`, `5` subprocesses).
- **VI-B:** 17 recorded trials across all 5 participant classes (Class A deterministic zero-LLM PASS, Class D headless OS daemon `(PID, start_marker)` PASS, T1 3/3 PASS, T2 `flash`/`pro` PASS & `flash_lite` missed session closure retained honestly, VI-C concurrent 2/2 PASS, U1 `flash` safe abort PASS & `flash_lite` overwrote `expected.sha256` retained honestly, U2 2/2 PASS, T3-post zero-config 3/3 PASS).
- **VI-C:** Concurrent same-repo isolated worktrees merged cleanly via octopus merge; `scripts/phase6_coordination_recovery_harness.py` passed **10/10** scenarios in `37.89 ms` against published live `main`.
- **VI-D:** Live Alpine 3.25.1 disposable runs `p6-1` and `p6-succ` on `worker-03`; guest-native musl `/home/mncs/bin/mncs call` passed both `true` and `false` (`steps=1`, 0 `gcompat`); all **6/6** Alpine scenarios passed; independent read-only host verifier `66460a24` confirmed `NO_ACTIVE_QEMU`, clean `qemu-img check`, exact `stopped_disk_sha256`, and all 3 immutable reference bases untouched; disposable clones removed.
- **VI-E / Gen 9 Consolidation:** Registered `MNCS-RUNTIME-1424E0F55483` (`P-GEN9-FABRIC-01`) and observed `MNCS-TOOLING-010FFDB287DD--OBS-63F0A84EDC1E` (`P-ENV-TOOL-01`) in `MNCS-Commons@b3b55f6` (`206 pressures; views current`); produced `docs/gen-9-entry-package.md`.
- **VI-F:** Fresh independent verifier `a678488f` verified **17/17** operational scenarios (`36/36` RP tests + `6/6` Alpine), `10/10` VI-C harness, `0` bypasses, `0` collisions, `0.0` projected stale ratio, and all 5 warm latencies `< 500 ms`: `mncs-index` **0.0011 ms**, `mncs-rights-provenance` **1.01 ms**, `mncs-doctor` **39.34 ms**, `MNCS-Commons` **181.16 ms**, `mncs-language-service` **211.20 ms** (`mncs-control-tunnel.service` `active`).

---

## Concrete Gen 9 Compiler Pressure Checklist

This is the historical checklist. Use the final disposition below for current priorities.

| Pressure ID | Target Repo(s) | Canonical Commons Link | Summary & Phase Unblocked |
|---|---|---|---|
| **`P-GEN9-LANG-01`** | `mncs-language`, `mncs-compiler`, `mncs-vm` | `MNCS-LANG-6EADB5B43079` | Realize Profile 0.18 `structured_read`/`structured_write`/`structured_digest` on compiled backends (`wasm`, `c11`, `llvm-ir`, `cranelift`). Unblocks **Phase II**. |
| **`P-GEN9-LANG-02`** | `mncs-language`, `mncs-compiler` | `MNCS-LANG-7EE649AA6711` (wildcard), `MNCS-LANG-CB28F5A4290B` (`const`) | Enum wildcard `_ =>` arm + module-level `const` items. Unblocks **Phase II** (`validation.py`, `governance.py`). |
| **`P-GEN9-LANG-03`** | `mncs-language`, `mncs-compiler`, `mncs-stdlib` | `MNCS-LANG-510A137D824C` | Executable Profile 0.19 `4096`-capacity conformance + literal `iterate` bound > 1,024. Unblocks **Phase II–III**. |
| **`P-GEN9-STDLIB-01`** | `mncs-stdlib` | `MNCS-TOOLING-146FB6F4BBC6`, `MNCS-LANG-3125AEBBC1C3` | Parameterized `JsonWriter<N>` (RFC 8785), bounded open-addressed string interner/map, parameterized `<E: Nat, V: Nat>` relation kernels. Unblocks **Phase II–III**. |
| **`P-GEN9-VM-01`** | `mncs-compiler`, `mncs-vm` | `MNCS-LANG-52A5E0C72A39`, `P-VM-COMPILER-001/003` | Direct `mncs.vm.artifact/1` emission & in-process/retained-session execution without subprocesses. Unblocks **Phase II & IV**. |
| **`P-GEN9-VM-02`** | `mncs-vm`, `mncs-language` | `MNCS-RUNTIME-EE3586E7680D` | Typed `CapabilityEnv` providers for incremental fact/memo lookup-invalidation (delivered in Phase IV) and native `ed25519_verify` provider. Unblocks **Phase II & VI**. |
| **`P-GEN9-VM-03`** | `mncs-language`, `mncs-doctor`, `mncs-vm` | `MNCS-COMPILER-1476DE199040` | Native AOT/JIT backend for compact embedded frozen artifacts (`mncs-embed`) to reduce 20 KiB Doctor cold scan from `1,672 ms` (WASM interpreter, 23.2× faster than Phase IV) below `50 ms`. |
| **`P-GEN9-FABRIC-01`** | `mncs-fabric`, `mncs-index`, `mncs-language` | Phase V-0.3 audit | Extend `mncs-fabric/package_artifact.py` `ALLOWED_PACKAGES` beyond `{"mncs-fabric"}` for digest-pinned compact MNCS runtime distribution to enrolled remote workers. |
| **`P-GEN9-COMP-01`** | `mncs-compiler` | Gen 8 `pressure/0029..0031` | Native C11 stage-1 compiler execution & backend stack scaling (bringing self-host pass below 1,800 s). Unblocks **Phase II CI**. |
| **`P-ENV-TOOL-01`** | `mncs-language`, `machine-native-complexity-standard`, `mncs-environment` | `MNCS-TOOLING-010FFDB287DD` | Eliminate `$PATH` `mncs` binary collision between Standard Python CLI and Language compiler CLI. Unblocks **Phase II & VI ambience**. |

---

## Fresh Participant Entry Checklist for Phase II (Post-Gen 8)

1. Confirm Gen 8 compiler campaign (`ses_ab6d78451164d572`) is completed and merged on `mncs-compiler` `main`.
2. Enter the Environment in `mncs-rights-provenance` and run the baseline audit tool:
   ```bash
   python3 scripts/audit_ecosystem_relations.py --self-only
   MNCS_BIN=../mncs-language/target/debug/mncs python3 -m pytest tests -q
   ```
3. Run `conformance/phase-1-operational-scenarios.json` regression checks (`tests/test_phase1_audit_contract.py`) to establish a green baseline.
4. Execute Phase II Priority 1 immediately (re-enable `gate-severities-corpus.json` on `portable-wasm`, widen `language/run_backend_tests.sh` to `c11`/`llvm-ir`/`cranelift`, fix `mncs` binary resolution in `license_action_runtime.py` and `tests/test_claims.py`).
5. Track `P-GEN9-*` pressures in `MNCS-Commons/pressures/` and retire Python host mirrors incrementally as `P-GEN9-VM-01` and `P-GEN9-LANG-01..03` land.

### Historical independent Phase VI measurements

The [independent ledger](../evidence/phase-6-independent-20261225.json) separates deterministic repetitions, signed fixtures and model trials. No Luna trial has run. The original Phase VI report remains a historical observation. Its daemon fixture did not enter Environment, and the three completed T1 records with false entry flags do not identify their route.

Run `python3 scripts/deterministic_lifecycle_consumer.py` from the sibling workspace with the Environment, Control, Debug and Rights providers present. Each run creates an isolated repository, checks the selected writable scope, tests refusal paths, verifies a known repair, publishes to a temporary bare repository, checks the resulting revision and closes the session. The supervisor separately replaces a terminated process. This measures scripted restart, not autonomous succession.

The three runs measure elapsed time from fixture setup through each workload. The first action is the first completed scoped entry or daemon response. Direct Popen events count driver requests, excluding descendants. Interaction counts are instrumented logical steps. Memory is driver VmHWM in MiB. The p95 uses nearest rank and equals the maximum at this sample size. No historical speedup is inferred. The latest-record claim query excludes superseded versions. An empty projected population yields a null rate.


## Final Phase VI disposition

The compiler provider now selects the product after acquiring its preparation lock and detects input movement during inspection. The two sealed compiler artifacts and all 13 component receipts matched. Keep the signed parent immutable and use explicit verification for deferred suites.

1. Address imported nominal typing and nested bounded records before implementing typed signature verification.
2. Extend compiled structured operations and incremental receipt checks. Optimize wide-record execution against the 17,327-byte Doctor program. The 5,977-byte pair already meets the warm target.
3. Prove sequence and iteration capacity, standard library encoding and graph parity, capability selection and native testing.
4. Deliver signed Fabric runtime distribution and guest-native Alpine succession after those capabilities pass. Host-assisted stopped-image parity does not close this work.

The current pressure register is the ordered machine package. CP-0029 and CP-0032 are closed for this baseline. CP-0030 has a bounded workaround. CP-0031 and CP-0033 retain executable acceptance criteria. Preserve separate MNCS engineering and MNCDS assurance decisions.
