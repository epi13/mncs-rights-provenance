# Phase III-E — integrated provider qualification

The 17 Phase I scenarios now run as signed, isolated provider fixtures.
This closes the Phase III fixture gate. Live service enforcement, guest boot
and hardware qualification remain separate work. No effect in this suite
is executed. In particular the device-write case only evaluates a request.

## Evidence path

The provider accepts an optional **operator-pinned hierarchy_digest**.
Configure it with the complete verified view digest, independently of the
request and bundle. A matching bundle carries a delegations array of
Delegation records. Encode parent and child as exact Effect objects. The
evidence signer authenticates each edge.statement(snapshot.digest).
For local mode wrap that statement in local_statement(boot_epoch, statement)
before signing. Include signature bytes in the evidence map under their
SHA-256 references. The signer must verify the delegation's meaning and
validity before signing. Publish a new trusted pin for every changed view.

Omitting both fields retains exact evaluation. Supplying only one is an
error. A mismatched view cannot proceed. The provider rechecks the operator
configuration and persisted head after hierarchy traversal and retains the
freshness basis and boot epoch in the decision. The decision's snapshot ID
is the composite view digest, so narrowing a connection cannot silently
switch delegation graphs. Replay-bound requests still require independent
exact authority, acceptance and verified history before hierarchy evaluation.

Pass the same trusted NativeIndex instance as native_index to Connection or
provider.evaluate for the VM path. The eight-entry position cache keys only
on the complete ordered encoded keys. It stores first-occurrence positions.
It never caches signatures, evidence, verdicts, deadlines or eligibility.
Route caching remains bound to the hierarchy digest. Providers must serialize
publication and actual effects against current resource revisions.

## Reproduction and interpretation

From the repository root with the provider extra and Linux boot clock, run
`PYTHONPATH=src MNCS_VM_BIN=../mncs-vm/target/release/mncs-vm python3 scripts/qualify_phase3.py`.
See evidence/phase-III-E.json for per-scenario times, source pins and VM
identity. The script uses disposable keys, temporary SQLite checkpoints,
local documents for two peers and the real Linux boot clock for six
Alpine-shaped fixtures. The legacy installer name is bound to a synthetic
process incarnation. Campaign and process succession replay a signed
proposal, acceptance, release, replacement proposal and acceptance. Other
scenario-specific observations come from the Phase I vectors. This checks
composition, not whether a production observer collected those facts.

Each fixture includes a two-hop signed path. Positive leaf rights outside
replay depend on delegation. Other dimensions stay local. For each backend,
open a connection, issue and redeem once if allowed, then close. Non-pass
cases stop at admission. The comparison also checks full decisions including
evidence with only observation timestamps normalized. Native traversal
and interning run as Gen 8 VM artifacts. Finite decisions use the previously
qualified Gen 8 tables. Python verifies signatures, reads and persists
state, replays histories and transports VM arguments.

Report the median across 17 per-case medians. Host and warm VM each use
five trials. Cold VM uses one fresh adapter per scenario. Signing and
provisioning are outside the timer. The host measurement includes the same
signed hierarchy and attenuation checks. These timings are local observations,
not fleet throughput or a production latency guarantee.

## Gen 9 pressure consolidation

| Pressure | Evidence and next check |
| --- | --- |
| P-GEN9-VM-01 | Cold signed evaluation launches separate interning and walk batches. Measure retained VM execution before enabling native traversal by default. |
| P-GEN9-VM-02 | Reuse structural positions and routes only. Preserve per-use proof checks while adding dependency-keyed invalidation and native verification capabilities. |
| P-GEN9-STDLIB-01 / P-GEN9-LANG-03 | The rights-local index handles 257 keys, 512 encoded bytes per key, 128 edges and 64 hops. Generic capacity and larger bounded collections still need qualification. |
| P-GEN9-LANG-01 / P-GEN9-COMP-01 | Structured evidence transport and direct compiler emission remain host-assisted. This run does not establish portable structured I/O or compiler self-host performance. |
| Native index obligations | The index receipt retains unresolved overflow, bounds, iteration cost and intent obligations. Case agreement cannot discharge them. |
| SVC-P-014 | Service, Platform and Fabric still own real connection enforcement and cancellation. A signed decision does not alter process permissions. |

Phase IV can now measure incremental invalidation against the signed baseline.
Keep permission, coordination and execution separate.
