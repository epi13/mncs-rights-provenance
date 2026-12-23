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
