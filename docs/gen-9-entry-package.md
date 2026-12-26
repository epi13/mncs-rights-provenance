# Gen 9 entry decision

**READY FOR GEN 9** · 25 December 2026, Alaska time · Campaign `cmp_54136ba43140a9f4`

The verified Gen 8 compiler can serve as the parent for an experimental successor. The compiler team still needs explicit governance approval to promote a canonical compiler. No promotion, generation build or Alpine migration was performed. This decision covers the named input set and local development route. It establishes no new MNCDS conformance or legal determination.

[Machine-readable package](../evidence/gen-9-entry-package-20261225.json) · [Final observations](../evidence/phase-6-final-20261225.json) · [Earlier partial campaign](../evidence/phase-6-independent-20261225.json)

## Evidence for the decision

Two independent checks reconstructed the 15-source manifest, hashed both 79,614,308-byte artifacts and verified all 13 component receipts. This was a custody check of the completed fixed point. The historical production run verified 384 modules across 44 repositories, including all 383 previously verified modules. It passed 15/15 core, 91/92 baseline and 374/387 ecosystem cases. Coverage was 80.33%. The imported nominal call refusal remains a compiler objective.

| Identity | Verified value |
|---|---|
| Generation | `gen8_839a18e71119` |
| Compiler artifact SHA-256 | `3d7af717132881f77f85c34464d258d8c5c01aa7ddf40add3a2ffe798641734f` |
| Source manifest SHA-256 | `839a18e71119522dc5ca2886ab6091e82999074d1ca902633390d03565d0842e` |
| Sealing compiler | `b33b101fdb286fb14143aef0f78253d0dac47684` |
| Stage-0 source lock | `6a3f6907e4acd4a98afd4a9421548a978ff266e6` |
| Current development probe SHA-256 | `298663ba6ebb2968c84f4d62ed001b0eb0f8ed18dd08d9b816cafc4c87189a8a` |
| Development provider after fixes | `mncs-compiler@0234a2e` |

The machine package separates the historical oracle, generating VM, admission VM, fixed-point VM and current development probe. It contains each source digest, byte count and page count. Preserve both copies and their provenance. A current development receipt cannot replace the sealing receipt.

### Entry and resumption

1. Select `mncs-compiler` with development intent. Use the authenticated Environment operation `enter` or, from the selected local checkout, the workspace's `mncs-environment/scripts/mncs-env enter --consumer NAME`. Check configuration, checkout identity, writable repository, active claims, required capabilities and toolchain. Workspace orientation grants no mutation authority.
2. After an uncertain response, select `continuation` with the existing session ID and principal. For standalone use `mncs-env context SESSION --consumer NAME` and inspect the existing operation and claims. A busy waiter did not establish the outcome of another caller. Do not manufacture a new claim or edit the Store. Use authenticated handoff when the participant changes.
3. From Rights main run `python3 scripts/verify_gen8_inputs.py ../mncs-compiler`. From Compiler main run `python3 tools/vm_provider.py inspect` and `python3 -m pytest -q tools/test_vm_provider.py tools/test_compiler_succession.py`. Require the pinned provider to be ready with no mismatches. Use the provider-owned build only for an unavailable development probe. Refuse moved, missing or inconsistent sealed inputs.
4. Run `mncs-env verify SESSION` explicitly for deferred suites. Record the precise suite, checkout and receipt. Zero ambient executions prevent tests from occupying interactive entry. No deferred test counts as passing. Use the registered project test runner when present. Debug uses `python3 -m unittest discover -s tests -p test_compiler_product.py -v` in a socket-capable development context. Require one execution and zero skips.
5. Use a retained authorized job for long work. Persist the producer VM, input manifest, output batch digest and admission identity before resumption. Verify them together before reusing a checkpoint. Reconcile actual publication, then complete the session and retire only clean merged work.

Use the compiler VM profile with 30 million cells, 100 billion steps, depth 1,024, 1,024 effects and one million iterations. The prior fixed point consumed 51,206,793,606 steps, 24,022,419 cells, 3,461,173,248 peak RSS bytes and 907,986,862 batch bytes. Allow room for inputs, outputs and temporary data. Its 5,018.059 s elapsed time exceeded the ordinary 1,800 s terminal window. Use a bounded 16 MiB worker stack for the large SSA probe. Retain the 9 million node decoder ceiling and rejection tests.

## Qualification findings

**Entry and contention.** The two historical 300 s calls lack complete traces. An independent shared entry held the entry lock during automatic native suite execution. The driver had already read 1.69 GB logically and published a recoverable session. After more than 173 s we interrupted it, recovered its exact context and completed it with no claim error. This demonstrates a cause of delayed responses without attributing every historical timeout to it. Store writer contention is separately observable. Two isolated entrants completed in 4.418 and 7.067 s with one creation, one reuse and 4.212 s of waiting. A 25 ms waiter published nothing. Three observation operations under contention preserved generation 13.

Environment reduced cold snapshot reads from 120 to 48 and projection publications from eight to five on 24 unrelated sessions. Cold time moved from 3.895 to 3.862 s. The two warm observations moved from 2.441/2.296 to 2.530/2.349 s. No warm speedup is established. Compiler main, using a fresh isolated Store, took 31.224 s cold and 15.239 s on reuse. Store open took 1.641 and 1.670 s. The selected 90 obligations had zero invalid declarations, zero executions and 89 deferred. Four malformed dependency lists previously prevented discovery. Use the measured arrays in the ledger for timing boundaries. Each main sample has n=1, so it does not estimate tail latency. The full shared Store had 910 session headers during diagnosis. Do not extrapolate the fixture distribution to it.

**Doctor.** The 5,977-byte two-file benchmark fell from 793.17 to 329.15 ms median across the owner's series. All 15 warm calls met 500 ms. Independent seven-run medians were 801.001 and 332.982 ms, with p95 of 844.167 and 348.490 ms. Four concurrent clients agreed byte-for-byte. Doctor revalidates directory listings and unselected file metadata, then runs current policy for selected files with bounded workers. The invalidated first process took 1.743 s. A changed delimiter produced DOC106 at byte 3301. A topology change invalidated reuse. No cached health verdict was introduced.

A separate 1,877-byte pair retained the DOC103 migration diagnostic and exit 1. The 17,327-byte governance file took 1.334 s warm. Direct policy calls spent about 191 ms on header/newline processing and 1,070 ms on delimiter processing. A 1,024-byte ASCII window alone took 66.87 ms. The same retained interface on Cranelift took about 990 ms for delimiters. This isolates a runtime cost without proving that compiler changes are the only possible remedy.

**Discovery and product integrity.** A clean installation trial placed the Rights wheel, language binary, colliding validator and Environment launcher outside the sibling tree. The selected alias evaluated 22 relations. Capability probing requires successful help output. For authenticated deployments set `MNCS_BIN_SHA256` from a trusted distribution receipt. A help string alone cannot authenticate an executable. The Environment launcher needs its Rights dependency and is absent from the default shell PATH here. An explicitly registered non-Git sample resolved to its exact writable identity from an unrelated directory. Undeclared directories must remain unavailable. The standalone refusal correction is described in the publication record.

Previous stale generated bindings and the stale Stage-0 receipt were products of separately updated producer inputs. Debug checks pinned source before mechanical remediation. The development probe was refreshed in the earlier campaign. This campaign reproduced a second failure when a waiting reader reused an artifact selected before the cache lock. Provider selection now occurs under the lock. Revalidation covers nested files, tools, the pin, inspection races and malformed receipts. Two processes produced one cold result and one reuse. Interrupting receipt publication left no accepted partial product. Relocation retained artifact content and changed the receipt. An independent reviewer reproduced three defects during development and confirmed all three fixes. The live Debug test reached a source-mapped stop, stepped, resumed and rejected a forged artifact.

**Authority and continuity.** Live Control reported the provider importable at `caad894`. The isolated server enumerated 108 registered tools. All 45 tools lacking a read-only annotation matched the effect table exactly. The other 63 declared read-only behavior. Tests exercised RPC v2, legacy handling, client separation, delegation, revocation and effect scope. Missing evaluation cannot authorize an effect. Repair provider availability before re-evaluation. For an evaluated refusal inspect scope or seek a legitimate grant. Retain legacy routing until all deployed clients have equivalent structured coverage. The inventory comparison is registration evidence, not a production execution of each mutator.

Direct Git publication and path-reuse tests now fence checkout identity separately from legitimate HEAD changes. Only reachable, clean, original work is eligible for retirement. A signed non-Git fixture gave two writers the same base. One committed, one conflicted. Tampering and replay failed. Only the issuer's new signed intent advanced the baseline. A later edit survived rollback. The separate participant verified a signed handoff without the signing key. These are fixture credentials and cooperative locking, with no claim of production identity transfer.

**Recovery and Alpine.** Two deterministic repetitions used isolated Store sessions, temporary Git remotes and a script-managed daemon. The independent systemd trial recorded three unique process markers and invocation IDs under one UID, two restarts and process-lifetime exclusive leases. A replacement refused a missing dependency. After the driver restored it, the next replacement reopened generation 1 and rejected the stale generation. The OS supplied restart. The trial did not authenticate a successor to an Environment session or prove independent dependency repair.

Worker-03 passed six bounded scenarios. The new deployed helper persists stopped state and clears the QEMU PID. Repeating stop preserved the state bytes. Seven live file hashes matched independent read-only stopped-image extraction. The reference hashes and host boot were unchanged. The disposable guest, key and connection were removed. Guest musl execution, OpenRC and offline observations were live. Construction was host-assisted, generation inputs synthetic and device refusal simulated. The ledger binds the non-Git evidence by SHA-256.

**Measurement.** Comprehensive observation took 5,246.256 ms, four direct subprocesses and 30.31 MiB peak RSS. It found 146 expired raw holds among 147 latest held claims. One effectively held claim remained, with zero projected stale holds. Historical records were left intact. The two-row ledger-only projection took 0.070 ms median and 0.111 ms p95 over 100 warm calls. It performs no live refresh. Use `python3 -m mncs_rights_provenance.ambience --trials-only --trial-ledger FILE` for this path. Recovery steps require explicit observations. Missing entry routes, absent intervention counts and empty denominators remain unknown.

Six fresh assignments separated implementation, review, debugger consumption and a new signed handoff. The ledger records requested configurations. No independent effective model telemetry was available. One local debug attempt skipped on socket access and recovered through Control. No model ranking or unattended-success rate follows from these observations. The older goal runner was usage-limited.

## Remaining work by dependency

**A — No open advancement prerequisite.** Stop if either sealed digest, the closure, the provider or the applicable rights and authority checks cease to match. Canonical promotion requires its own decision.

**B — Compiler and runtime objectives.** The machine package records consumers, tests and the exact Commons event heads for 12 records. An open record alone does not establish current failure. Reproduce each language pressure before implementing it.

1. Establish typed nominal-call parity for CP-0033 and nested bounded-byte lowering. Add native VM Ed25519 verification with output-type checks, wrong-key, malformed-output and tamper tests.
2. Compile structured operations on C11 and portable WASM. Preserve canonical bytes, runtime admission and incremental provenance. Target the single-file Doctor workload below 500 ms warm and a complete fixed point below 1,800 s with no lost Gen 8 coverage.
3. Prove 4,096-element execution, extend bounded iteration, constants and finite matches, then move canonical JSON, relation traversal, test discovery and executable identity into supported native interfaces. Keep independent differential oracles.

CP-0029 and CP-0032 were corrected. CP-0030 still requires bounded stack handling. CP-0031 retains a runtime cost despite successful checkpoint reuse. The obsolete retained-session pressure stays retired. Native crypto call typing and VM provider availability are different acceptance tests.

**C — Integration after capability delivery.** Distribute signed native Fabric artifacts to musl workers, then verify guest-native construction and independent succession. Convert host adapters before Gen 10 only after native parity. Keep scheduling, execution and remediation with their owners.

**D — Additional evidence.** Repeat shared-service tail measurements, broaden participant comparisons, run the remaining Environment suite, and exercise authenticated production daemon succession. These do not gate experimental compiler work on this verified route.

## Reproduction and publication notes

The [single-file cost experiment](../evidence/phase-6-final-20261225.json) includes the MNCS source and driver under `doctor.single_file_cost.minimal_reproducer`. With 1,024 input bytes and seed 37, both loops returned 99,402. Carrying the cursor alongside an unchanged 1,016-element array cost 54.168 ms versus 1.708 ms for a scalar on portable WASM and 25.779 versus 1.141 ms on Cranelift. Preserve the stack bound, result and diagnostics while reducing copying.

From the Rights checkout run the following with the workspace root as the argument where indicated. The live supervisor trial requires a working user systemd instance. It terminates only its disposable unit. The signed scenarios execute zero proposed effects.

```sh
python3 scripts/verify_gen8_inputs.py ../mncs-compiler
python3 scripts/qualify_digest_handoff.py ..
python3 scripts/qualify_supervised_restart.py ..
python3 scripts/phase6_coordination_recovery_harness.py
python3 scripts/deterministic_lifecycle_consumer.py --output /tmp/mncs-trials.json
PYTHONPATH=src python3 -m mncs_rights_provenance.ambience --trials-only --trial-ledger /tmp/mncs-trials.json
```

The final campaign published Environment entry and lifecycle corrections, Doctor and the compiler provider. The standalone unregistered-project refusal patch passed 22 tests locally. Automatic approval review withheld publication of that follow-up. Registration remains mandatory. The project-view refresh reported one pending projection with zero blockers. Its source declarations did not change. Preserve the unrelated working-copy projection.

The focused Environment run passed 182 tests, 17 proofs and a vertical check. A broader baseline run stopped at a native briefing mismatch after 195 passes. The classifier now includes deferred authority evidence, and the focused rerun passed. Compiler passed 13, Debug 97, Control 127, Doctor 170 Rust and 18 Python, and Alpine 28 helper tests. Three linked compiler tests skipped without the local bootstrap and ran successfully on main. The pinned Rights run passed 638 tests including the package checks. Baseline debug subprocess warnings, the Control settings annotation warning and three pre-existing Rust formatting differences are recorded separately from failed tests.
