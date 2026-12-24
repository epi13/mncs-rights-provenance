# Legacy scoped governance compatibility

New work uses [exact relations](relations.md). Existing scope semantics are retained only for compatibility.

`language/rights_governance.mncs` is the normative verdict algebra for
explicit authority grants, accepted responsibilities, scoped coverage, and
verified transitions in the MNCS rights model. The host adapter is
`mncs_rights_provenance.governance`; both are pinned to the same generated
corpus and golden vectors.

## Boundaries

The core and host adapter decide only whether explicit records establish a
verdict for a stated actor, action, and scope. They do not create grants,
infer responsibility from identity, resolve legal rights, or rewrite history.
Missing or stale facts stay `unknown`; explicit mismatch, denial, expiry,
revocation, supersession, and release are `fail`.

- An authority grant requires an issuer, subject, action list, normalized
  scope, basis, effective time, evidence, and explicit allow/deny effect.
  Active matching denies dominate allows. Terminal grants never pass.
- A responsibility requires explicit assignment and explicit acceptance by
  its subject with acceptance evidence. Unaccepted proposals stay `unknown`.
- Scope coverage is a kind/identity lattice: workspace covers all; repository
  covers narrower worktree, project, and path scopes; worktree and project
  cover path scopes. Path grants require every requested path to be covered.
- Provenance records are canonical content-addressed JSON with sealed
  digests and explicit predecessor links. Tampering or broken continuity
  fails verification.
- A transition passes only when authority, responsibility (unless explicitly
  waived by policy), provenance, legal state transition, precondition, and
  evidence binding all pass. Only a passing decision emits a receipt bound to
  the request digest and previous receipt digest.

## Records

- Grant: `mncs.rights.authority-grant/1`
- Responsibility: `mncs.rights.responsibility/1`
- Provenance record: `mncs.rights.provenance-record/1`
- Transition request: `mncs.rights.transition-request/1`
- Transition receipt: `mncs.rights.transition-receipt/1`
- Decision: `mncs.rights.governance-decision/1`
- Ledger: `mncs.rights.transition-ledger/1`

`TransitionLedger` verifies its receipt chain before accepting a request,
replays identical transition identities idempotently, rejects the same
identity bound to a different request, and enforces the current resource
state when advancing. A receipt chain is evidence of verified transitions;
consumers still validate the chain and retain authority decisions.

## Gen 8 qualification and execution

The governance and exact-effect adapters use a build-time projection of the
finite MNCS functions. The VM evaluates every input tuple in declaration
order. Each digit in the generated table selects a result variant, with
the last argument varying fastest. Live lookups require no compiler, VM
process, or writable cache. Python still validates input, assembles evidence,
and coordinates decisions. Direct per-request VM execution remains separate.

In the initial comparison, 24 grant and 6 responsibility tuples disagreed.
An explicit actor or scope mismatch now fails even when the state is pending,
proposed, or incomplete. Matching uncertain states remain unknown. All 30
tuples are covered by the governance corpus. The corrected tables agreed
with the pre-cutover host implementation across 2,516 finite inputs.

With sibling mncs-compiler and mncs-vm checkouts, restored Gen 8 custody
artifact and release VM, run `python3 scripts/qualify_gen8.py` from the
repository root. Review `evidence/gen8-rights-qualification.json` and
`src/mncs_rights_provenance/_gen8_tables.py` together. Run
`python3 -m pytest tests`. The table digest in the tests pins pre-cutover
agreement. Review any change against independent expectations before updating
it. Nine other modules retain their original Gen 8 entrypoint coverage,
conditional on unchanged source digests. They were not exhaustively retested.
Roll back the adapters, tables, core and corpus together by reverting the
qualification commit.
