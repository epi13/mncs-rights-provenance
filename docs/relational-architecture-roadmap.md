# Rights & Provenance Relational Architecture Roadmap (Phases II–VI)

**Status:** Actionable Post-Gen-8 Implementation Roadmap  
**Date:** 2026-12-24  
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

1. **IV-A — Store and Index wire compatibility (complete at the adapter boundary)**
   - Index 98a78d9 reads legacy MR v1 and typed MR v2 with metadata roots. Index 57c5f7f adds PJ v1 projection state replay and lookup. Its Store projection tests exercise the native relationship encoder and projection corpus.
   - Feed coverage and producer verification remain separate. Callers supply receipts. Live subscription and dependency invalidation remain downstream work. The ecosystem audit reports structural signatures separately for each format.
2. **Dependency-Keyed Incremental Invalidation (`P-GEN9-VM-02`):**
   - Partition relational snapshots by working set (retaining `<= 65,536` rows/partition) and bind each projected view to exact input content/generation digests (`PJ\x01\x00`).
   - Replace full-registry folding (currently ~10.5 s in `mncs-language-service` `family_context.rs` and ~1,064 s cold in `mncs-index` subprocess storms) with incremental per-partition invalidation over in-process/retained VM sessions.
3. **Eliminate Startup-Cost Workaround Caches:**
   - Precompile frozen policy artifacts for `mncs-doctor`, retiring its ~1,105-LOC `health_epoch.rs` cache (which exists solely to amortize ~6 s startup).
4. **Distributed Consumption & Bounded Resource Envelopes:**
   - Define partition-level wire format + idempotent merge semantics to unblock `mncs-index`'s `BLOCKED` Fabric scale gate (`PRESS-019`) and support distributed `mncs-fabric` consumption without a centralized bottleneck.

**Phase IV Exit Criteria:** Warm relational projection & preflight latency `< 500 ms` (down from 10.5 s); zero per-window subprocess storms; `mncs-store` and `mncs-index` agree on `MR\x02\x00` with incremental partition invalidation verified under load.

---

## Phase V — Consumer Integration & Elimination of Redundant Mechanisms

Execute in strict dependency order so each redundant mechanism is retired only after its canonical replacement passes regression parity:

1. **Close Control MCP Bypass & Identity Collapse (`mncs-control-mcp`):**
   - Route `file_write`, `file_patch`, `file_delete`, `terminal_exec`, `terminal_start`, `git_merge`, and `git_push` (`server.py:328-492`) through exact-effect relational admission.
   - Mint per-client/per-session authenticated principals instead of the single server-wide `ctrl_<uid,state_dir>` hash (`environment_rpc.py:260-265`).
   - Replace the 9,600+ LOC MCP -> CLI `argv` -> `AF_UNIX` tunnel with one typed structured RPC protocol.
2. **Collapse Environment's 4 Authority Seams into 1 (`mncs-environment`):**
   - Promote `mncs.rights.relations.v01` from a post-hoc narrowing adapter (`mncs_env/relational.py`) to the primary authority projection; retire `mncs_env/governance.py` legacy bridge, `authority.py` special-case `pristine`/`delegate` rules, and the target-check bug (`authority.py:933`).
   - Canonicalize repository/resource identities (eliminating `"MNCS-Commons"` vs `"mncs-commons"` casing splits).
   - Isolate mutating sessions into dedicated linked worktrees using relative `.git` pointers (retiring nested `bwrap` in `retire.py` and auto-retiring clean merged worktrees on session completion).
   - Collapse `capability_preflight` into `invoke --dry-run`.
3. **Unify Rights Policy & Evidence Versions (`mncs-forge`, `MNCS-Commons`, `mncs-actions`, `mncs-validator-rs`):**
   - Replace `mncs-forge/application/rights_provenance.py`'s partial 3-state Python evaluator with the canonical 14-gate native/validator evaluator; add `Cargo.toml` scanning and wire `scan_license_evidence` into `draft_manifest`.
   - Align `mncs-forge` (`0.3.0`), `mncs-fabric` (`0.2.0`), and `MNCS-Commons/adapters/rights.py` (`0.2.0`) on one negotiated evidence schema version range.
   - Retire `mncs-actions/adapters/rights_adapter.py`'s duplicate `classify_rights_report` in favor of `mncs-rights-provenance`'s authoritative `check_projection`.
4. **Decouple Non-Git & Remediation Consumers (`mncs-doctor`, `mncs-debug`, `mncs-test`, `mncs-lineage`):**
   - Remove `git_common_directory_identity` requirement for `kind == "project"` in `mncs_env/claims.py:201,217-218`.
   - Replace `mncs-debug/remediate.py`'s `git status` guard with content-digest transactions; replace `mncs-test/tools/family_contract.py`'s sibling `importlib` import with versioned schema/artifact consumption.
   - Align `mncs-lineage`'s `authority_independent` check with cryptographic identity verification (`mncs-validator-rs/src/trust.rs`).

**Phase V Exit Criteria:** Zero unmediated mutating tools in `mncs-control-mcp`; 1 unified authority path in `mncs-environment`; 1 canonical 14-gate rights evaluator across Forge/Validator/RP; zero `0.2.0`/`0.3.0` schema rejections in Commons.

---

## Phase VI — Autonomous Operation, Verification & Ambience Measurement

1. **Automated Ambience Benchmark Suite:**
   - Continuously measure the 5 Phase I baseline KPIs (zero-config native invocation rate, stale-held claim ratio, authority bypass count, canonical identity collisions, deferral-to-recovery steps) via `scripts/audit_ecosystem_relations.py` + Environment activity projections.
2. **Participant Capability Independence Testing:**
   - Verify core workflows (enter -> isolated worktree -> mutate -> verify -> merge -> publish -> retire; principal succession; crash recovery) execute deterministically with: (a) a pure deterministic automation script (0 LLM reasoning), (b) a small/lightweight model without `docs/ENTRY.md` prose, and (c) an ordinary OS daemon.
3. **MNCS-Alpine Unattended Self-Construction Verification:**
   - Run all 6 MNCS-Alpine scenarios on `worker-03` / Alpine guest (`mx-*`): offline pre-NTP boot verification, snapshot-pinned `apk` + qcow2 + musl binary provenance chain, OpenRC `(PID, start_marker)` service supervision, and independent verification of a self-built successor image outside its builder.

---

## Concrete Gen 9 Compiler Pressure Checklist

| Pressure ID | Target Repo(s) | Canonical Commons Link | Summary & Phase Unblocked |
|---|---|---|---|
| **`P-GEN9-LANG-01`** | `mncs-language`, `mncs-compiler`, `mncs-vm` | `MNCS-LANG-6EADB5B43079` | Realize Profile 0.18 `structured_read`/`structured_write`/`structured_digest` on compiled backends (`wasm`, `c11`, `llvm-ir`, `cranelift`). Unblocks **Phase II**. |
| **`P-GEN9-LANG-02`** | `mncs-language`, `mncs-compiler` | `MNCS-LANG-7EE649AA6711` (wildcard), `MNCS-LANG-CB28F5A4290B` (`const`) | Enum wildcard `_ =>` arm + module-level `const` items. Unblocks **Phase II** (`validation.py`, `governance.py`). |
| **`P-GEN9-LANG-03`** | `mncs-language`, `mncs-compiler`, `mncs-stdlib` | `MNCS-LANG-510A137D824C` | Executable Profile 0.19 `4096`-capacity conformance + literal `iterate` bound > 1,024. Unblocks **Phase II–III**. |
| **`P-GEN9-STDLIB-01`** | `mncs-stdlib` | `MNCS-TOOLING-146FB6F4BBC6`, `MNCS-LANG-3125AEBBC1C3` | Parameterized `JsonWriter<N>` (RFC 8785), bounded open-addressed string interner/map, parameterized `<E: Nat, V: Nat>` relation kernels. Unblocks **Phase II–III**. |
| **`P-GEN9-VM-01`** | `mncs-compiler`, `mncs-vm` | `MNCS-LANG-52A5E0C72A39`, `P-VM-COMPILER-001/003` | Direct `mncs.vm.artifact/1` emission & in-process/retained-session execution without subprocesses. Unblocks **Phase II & IV**. |
| **`P-GEN9-VM-02`** | `mncs-vm`, `mncs-language` | Documented in Phase I audit | Typed `CapabilityEnv` providers for incremental fact/memo lookup-invalidation and Ed25519 verification. Unblocks **Phase II & IV**. |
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
