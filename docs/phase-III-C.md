# Phase III-C — signed freshness before and after clock synchronization

The provider owns selection. A participant submits the same exact request in
both modes. A lost peer never triggers local authorization. A clock error
never substitutes a timestamp from a different clock.

| Configuration basis | Trust source | Time unit for start, end, event.at and observed_at |
| --- | --- | --- |
| peer-quorum (default) | All 1–64 configured peers, independent evidence key | Unix seconds |
| local-root-monotonic | Independently pinned local root, evidence key and current boot | Nanoseconds of Linux CLOCK_BOOTTIME, including suspend |

Both accept only the retained head or its immediate successor with a matching
policy and previous digest. Validity is half-open. The native freshness core
receives the observed link, clock basis, interval state and evidence verdict.
The host owns time sampling, signature verification, exact equality and
durable checkpoint updates. The returned Decision labels freshness_basis
and boot_epoch. Pure unverified snapshot evaluations leave both unset.
A consumer forwarding observed_at should retain those labels. Existing
Environment summaries that drop the labels must not interpret an offline
tick count as Unix time.

## Local provisioning

1. Have the trusted boot authority obtain the actual epoch and elapsed
   nanoseconds with boot_clock.sample(). The Linux adapter reads
   /proc/sys/kernel/random/boot_id and CLOCK_BOOTTIME. Without both, defer.
2. Use independently established current policy state to issue the boot's
   observation set. Each observation signs
   `local_statement(epoch, observation(row, policy, generation, start, end, tip))`
   with the evidence key. Hash the signature bytes and put the lowercase
   hex digest in row.evidence. Construct the exact snapshot from those rows.
3. Construct Head from policy, generation, snapshot digest and predecessor.
   The independent root signs `local_head_statement(epoch, head, tip)`.
   The local bundle uses the [signed provider](signed-provider.md) fields
   plus root_evidence, the digest of this signature. Store both kinds of
   signature as hex under their digests in evidence. Bind an optional
   continuation tip to the head and every row. Each event signs
   `local_statement(epoch, event.statement())` before computing its digest.
4. Supply an operator-owned absolute config path. Set basis to
   `local-root-monotonic`, boot_epoch to the canonical boot UUID, anchor to
   the independently verified Head, root_key and evidence_key to distinct
   raw Ed25519 public keys encoded in hex, and database and bundle to
   absolute local filenames. Omit peers and max_age. Keep all trusted
   configuration and state outside participant-writable storage.
5. Run provider.initialize(config) once for that boot's dedicated database.
   Call provider.evaluate(config, request) as usual. It verifies the bundle,
   persists the head before allowing continuation and rechecks the clock
   and current head after evaluation. Never initialize on a read failure.

A reboot requires a fresh trusted boot binding and newly signed evidence.
Do not reuse prior ticks or reset an existing checkpoint. This version does
not automatically migrate a history between epochs. Protect the independent
anchor across reboot and recovery. SQLite detects presented rollback against
retained state but cannot protect against restoration of the whole machine
and its trust store. Selecting this mode for DECLARED_OFFLINE is an operator
decision. No live fleet, guest or host configuration is changed by this work.

## Verification

The signed Linux fixture in tests/test_freshness.py is executable without
network, real deployment keys or a synchronized wall clock. Other tests
control clock samples to check epoch changes, reversal, expiry during
verification and replay, mixed settings, rejected continuations and forks.
These fixtures do not qualify an actual Alpine boot.

Regenerate with `python3 language/tools/gen_freshness_corpus.py` and
`python3 scripts/qualify_gen8_freshness.py`. The generated table covers
162 input combinations. See evidence/gen8-freshness-qualification.json
for compiler, VM, source, corpus and output identities.
