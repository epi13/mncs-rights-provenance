# Signed relational provider
The default basis is `peer-quorum`. For independently provisioned offline operation,
see [local root provisioning](phase-III-C.md). The settings below describe peer mode.

Install the Rights package with the provider extra in the interpreter used by
Control and Environment. Keep provider configuration, checkpoint storage and
trust anchors outside writable projects. Use absolute paths. Only the operator
sets MNCS_RELATIONS_CONFIG to the configuration file in the service environment.
Never obtain it from a request. Without that setting, existing consumers keep
their current behavior. With it, an unavailable provider defers covered work.

## Provisioning

The executable local example in tests/test_provider.py generates two temporary
replicas and one independent evidence signer. Its private keys are test-only.
Use your own independent public keys and a verified current head for deployment.

The JSON configuration contains:

- anchor with policy, generation, digest and previous (null for the first head).
- database, an absolute SQLite filename inside an existing private directory.
- evidence_key, the hex encoding of a raw Ed25519 public key.
- max_age, the maximum age of a replica observation in seconds.
- peers, a map from distinct replica names to objects containing key and endpoint.
- bundle, the location of the complete observation set.

Use absolute files or HTTPS endpoints serving JSON, up to 8 MiB per document.
HTTPS uses the interpreter's trusted certificates and rejects redirects. Each
replica returns head, observed, signature and evidence. Sign the bytes from
continuity.report_statement with that replica's key. Encode the signature in
hex and set evidence to its lowercase SHA-256 digest over the raw signature.

The bundle contains head, start, end, rows and evidence. Sign each
continuity.observation with the evidence signer, include its signature digest
in the row, and index the hex signature by digest in evidence. For a resumed
contribution also include tip and events, bind every observation to tip, and
include signatures over Event.statement in evidence. The evidence service must
authenticate acceptance and contribution history before signing. Preserve the
original evidence records independently.

After checking the anchor, initialize the checkpoint once from a trusted shell.

```python
from pathlib import Path
from mncs_rights_provenance.provider import initialize
initialize(Path("/absolute/path/to/operator-config.json"))
```

Initialization refuses overwrite. On loss of storage, recover from a verified
current head. Never provision from an obsolete anchor. A read requires all
configured replicas at the same generation. Reconcile a gap by supplying each
agreed successor in order. Agreement and persistence run under a SQLite write
transaction. Refresh observations before expiry. This is a reader for published
replica documents. It does not create a signing service or elect a replica.

## Environment binding

A request uses the authenticated principal, session ID, exact action and
revision. Compute its resource with mncs_env.relational.effect_key using the
observed repository, checkout facts, target and normalized scope. A session
check can only narrow an existing allow. The provider does not authorize
otherwise forbidden actions. Changes to the checkout require fresh observations.
Continue enforcing native compare-and-update checks when applying effects.

## Optional signed hierarchy

See [Phase III-E](phase-III-E.md) for independent hierarchy pins, signed
delegation records and the integrated provider qualification.
