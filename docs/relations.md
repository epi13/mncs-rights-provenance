# Exact effect relations v1

Use `mncs_rights_provenance.relations` for independent evaluation of proposed
work. The native contract lives in `language/rights_relations.mncs`. The
Python adapter indexes evidence and returns findings for each effect.
The previous governance API remains isolated for compatibility. The evaluator
never falls back to its grants, roles or scope hierarchy.

## Data contract

A participant expresses an intent against 1–64 distinct effects. Each effect
names a resource, its exact revision and an effect kind. Use stable opaque
identifiers. No prefix matching, aliases, parent scopes, role ordering,
implicit delegation or wildcard expansion occurs. A participant can be a
person, agent, program or machine. Equivalent facts give equivalent outcomes.

A verified provider supplies a complete snapshot independently of the request.
Each row relates the participant, intent and exact effect to one dimension,
a verdict and an evidence reference. The provider must check that evidence
applies to this key and policy. Never copy declarations from an unverified
request into the snapshot. Evidence references are identifiers. Their
presence alone cannot establish authenticity or legal rights.

| Dimension | What a passing observation establishes |
|---|---|
| right | This participant may perform the exact effect |
| constraint | All applicable restrictions and consent conditions are satisfied |
| responsibility | Required commitments have been accepted |
| obligation | Required conditions have been satisfied |
| provenance | The relevant contribution history has been verified |
| integrity | The proposed change preserves applicable state invariants |
| coordination | The resource is ready for this effect |

A policy finding that a requirement is inapplicable needs an explicit,
evidenced pass. Missing rows give Unknown. Within each dimension a failure
dominates uncertainty, which dominates a pass. The first six dimensions
determine eligibility. The seventh independently determines coordination.
All effects must qualify together. No partial execution is implied.

## Responses

- Decline when any eligibility condition fails.
- Observe when eligibility is uncertain or eligible work lacks coordination evidence.
- Coordinate when eligibility passes and coordination fails.
- Proceed only with fresh, complete, passing observations.

A stale snapshot cannot produce Proceed. Historical failures remain visible.
Every decision retains the request, evaluation time, snapshot identity,
freshness, independent findings and evidence references. A decision records
an evaluation only. A completed contribution requires separate execution evidence.

## Example

```python
from mncs_rights_provenance.relations import Effect, Request, Snapshot

edit = Effect("compiler", "revision-42", "transform")
request = Request("participant-b", "continue-repair", (edit,))
snapshot = Snapshot("policy-1", 5, 100, 160, ())
decision = snapshot.evaluate(request, now=120, current_digest=snapshot.digest)
assert decision.outcome == "Observe"
assert len(decision.findings) == 7
```

In production the provider supplies the current digest independently, alongside
a reliable evaluation time in Unix seconds. The example uses a fixed fixture.
On continuation, retain the prior contribution and its provenance. Evaluate
the incoming participant's rights and acceptance separately. An overlapping
reservation can delay the transformation without changing those rights.

## Freshness and distribution

Bind policy identity, generation, validity interval [start, end) and sorted
observations into the snapshot digest. A provider must advance the current
digest on revocation, replacement or policy changes, prevent rollback and
retain prior snapshots for replay. End validity by the earliest dependency
expiry. If the current digest cannot be established, defer execution.
Recheck freshness and exact resource revisions at the effect boundary.
This library does not authenticate providers, distribute state, update
resource revisions or execute operations.

Partition by the working set required for the decision. Each snapshot admits
at most 65,536 rows and 32 observations per exact dimension. Construction
sorts once for deterministic identity. Evaluation performs seven indexed
lookups per effect. A provider must include conflicting evidence in each
applicable partition. Reject incomplete partitions or mark them unknown.

## Verified acquisition and distributed freshness

Use `mncs_rights_provenance.continuity.acquire` at the provider boundary.
The low-level Snapshot constructor remains a pure evaluator for trusted inputs.
Never deserialize a caller's Acquisition as verification. Supply the policy,
checkpoint, peer set, clock, age limit, evidence reader and verifier independently
of the participant. The provider is responsible for obtaining complete observations.

1. Pin a Head for the policy. Supply reports from 1–64 distinct configured peers.
   Each report binds the peer, head and observation time. Only the checkpoint or
   its direct successor with matching predecessor and policy qualifies.
2. Verify each report against its content address and its exact statement.
   Missing, stale or future reports leave freshness unknown. Forks and rollback
   fail. Acquisition stops on either result. Reconcile divergent peers externally
   by replaying agreed successors one generation at a time. No peer wins by rank.
3. Fetch each evidence blob by SHA-256 reference and verify its bytes against
   the exact observation statement, including policy, generation, validity,
   participant, intent, effect, dimension, verdict and optional history tip.
   Blobs are limited to 1 MiB. The reader must also bound transport reads.
4. Use Acquisition.evaluate with a separately established current digest.
   Its validity ends at the earliest report expiry or snapshot expiry.
   Persist the newly agreed checkpoint atomically against the previous one
   before relying on it. The library provides no persistence or peer transport.

The built-in pinned_verifier freezes an independently supplied mapping from
statement SHA-256 to evidence SHA-256. Establish pins from a separate verified
source. Computing them from the unverified response would defeat this check.
A provider may instead supply a verifier that authenticates the evidence and
checks its semantics. Fetch failures propagate and cannot yield eligibility.
Neither content identity nor a participant label authenticates a speaker.

## Responsibility and contribution continuity

Event.statement binds the participant, intent, effect, time, previous event
digest, phase and immutable contribution digest. The verifier must establish
the named participant's acceptance and the applicable basis for closure.
Event.digest also commits to the evidence reference. replay checks up to
4,096 linked events against an independently retained expected tip.

A proposal can be accepted, released or revoked. Accepted commitments can
complete, release or be revoked. Terminal commitments cannot be reopened.
A different participant can start a new proposal after release or revocation.
Completion closes this history. Participant disappearance alone changes nothing.
A replacement preserves the original contribution and attribution. It receives
no inherited right, acceptance or coordination reservation.

For continuation, acquire observations bound to the accepted history tip.
Call resume with that acquisition, the full event sequence, current tip,
current snapshot digest, time, evidence reader and verifier. It returns a
decision only after replay and independent evaluation of the incoming
participant. A new contribution or revision requires a separate history.

The native transition, replacement, continuation and reconcile functions
define the verdicts. Host code obtains observations and validates links.
Legacy scoped governance is available through the explicit governance module.
Old package-level names emit a deprecation warning on explicit access and
are excluded from wildcard imports. Existing legal and licensing records
retain their original meanings.

See [signed provider deployment](signed-provider.md) for transport, signature verification and durable checkpoints.

## Explicit scope delegation

See [Phase III-A](phase-III-A.md) for the separate, provider-verified
hierarchy view. Exact snapshots never infer delegation from resource names.

See [Phase III-B](phase-III-B.md) for optional native key interning and
bounded delegation traversal, including input limits and VM qualification.

See [Phase III-C](phase-III-C.md) for separate peer-quorum and local-root
freshness bases, signed boot-scoped evidence and checkpoint replay.

See [Phase III-D](phase-III-D.md) for connection-scoped authority, exact
request attenuation, one-use redemption and revocation on close.
