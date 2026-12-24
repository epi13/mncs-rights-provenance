# Phase III-D — per-connection and per-request authority

A service can accept a verified set of operations for an authenticated
peer and hand one smaller operation to its handler. The service retains
its process identity. Closing the connection invalidates all outstanding
handles without stopping the process.

## Provider boundary

Install the provider extra. Use one Connection per authenticated transport
connection. The trusted service chooses the config, peer identity, ceiling,
request IDs and time limits. The request may propose work. It cannot supply
its own provider, connection object, authenticated identity or grant.

```python
from mncs_rights_provenance.attenuation import Connection
from mncs_rights_provenance.relations import Effect, Request

image = Effect("image:system", image_digest, "read")
manifest = Effect("artifact:manifest", manifest_digest, "read")
ceiling = Request(authenticated_peer, "inspect", (image, manifest))

with Connection(config, peer=authenticated_peer, ceiling=ceiling,
                lifetime_ns=60_000_000_000) as connection:
    operation = Request(authenticated_peer, "inspect", (manifest,))
    token = connection.issue(request_id, operation, lifetime_ns=2_000_000_000)
    decision = connection.redeem(token, request_id, operation)
```

An opaque token is a reference to connection-local state. Keep it private
and out of logs. Route requests to the original connection. Another connection
for the same peer cannot redeem its tokens. Use revoke(token) on cancellation
and close() on disconnect, including exceptional exits. Never copy or persist
connection state. New processes must authenticate separately.

## What is checked

1. The signed provider must return Proceed for the full ceiling. All effects
   in the ceiling must be eligible together. Use a narrower ceiling when a
   continuation is bound to a single effect.
2. Issue accepts a nonempty subset of exact effects, including kind and
   revision, with the same participant and intent. Local monotonic deadlines
   are capped by the connection lifetime. There are at most 64 pending or
   in-flight handles per connection. Issuance cannot perform an operation.
3. Redemption verifies the request ID and exact request. A second concurrent
   redemption is refused. The service rechecks the signed provider without
   holding the connection lock. Clock basis, epoch, snapshot and observation
   order must remain current. After a generation change acquire a fresh
   ceiling. Provider errors consume the handle and propagate.
4. The final locked check consumes the handle and observes revocation,
   disconnect and expiry during verification. Refused.outcome distinguishes
   Observe, Coordinate and Decline. No exception permits execution.

This is a decision boundary. Apply the exact operation immediately under
the consuming service's own revision and resource checks. Closing a connection
cannot undo an effect already admitted. For long transfers check again at
the next operation boundary. Consumers own cancellation, scheduling and
idempotency across separate requests.

## Evidence and remaining integration

The same interface works with [peer and local signed providers](phase-III-C.md).
The native attenuation function covers 32 input combinations. Regenerate with
`python3 language/tools/gen_attenuation_corpus.py` and
`python3 scripts/qualify_gen8_attenuation.py`. The receipt binds source,
corpus, Gen 8 artifact and projected table. Tests exercise real signed fixture
bundles, connection isolation, narrowed requests, clock changes, concurrency,
revocation and process identity changes.

This supplies the Rights contract for mncs-service SVC-P-014. Host code still
owns connection state, opaque handles, time and transport. Service, Platform
and Fabric must enforce the decision at their effect boundaries. No runtime
CLI grant, filesystem permission, live daemon or scheduler changes here.
