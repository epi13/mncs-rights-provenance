# Legacy scoped governance compatibility

New work uses [exact relations](relations.md). Existing scope semantics are retained only for compatibility.

`language/rights_governance.mncs` is the normative verdict algebra for
explicit authority grants, accepted responsibilities, scoped coverage, and
verified transitions in the MNCS rights model. The host mirror is
`mncs_rights_provenance.governance`; both are pinned to the same generated
corpus and golden vectors.

## Boundaries

The core and host mirror decide only whether explicit records establish a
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
