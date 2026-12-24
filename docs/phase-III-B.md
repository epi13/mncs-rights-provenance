# Phase III-B — bounded native relation indexing and traversal

Providers can explicitly select a trusted Gen 8 VM for either operation.
A request has no backend selection field. Prepare and verify the complete
snapshot and delegation set as described in [Phase III-A](phase-III-A.md).

```python
from mncs_rights_provenance.native_index import NativeIndex
from mncs_rights_provenance.relations import Snapshot
from mncs_rights_provenance.hierarchy import Hierarchy

index = NativeIndex(trusted_vm_executable)
snapshot = Snapshot(policy, generation, start, end, observations, native_index=index)
view = Hierarchy(snapshot, edges, fetch=read_evidence, verify=verify_delegation)
projection = view.evaluate(request, now=observed_time, current_digest=trusted_head,
                           native_index=index)
```

## Ownership and bounds

The native intern function consumes up to 257 opaque keys. Each key is an
unambiguous compact UTF-8 JSON array of participant, intent, resource,
revision, operation kind and dimension. The maximum is 512 encoded bytes.
Open addressing compares full bytes and length, including on wraparound.
First occurrence positions are one-based, local to this batch and never
persistent identities. A new insertion always has a free slot because the
number of earlier inputs is strictly less than the slot count.

For walk, the first key is the requested right. Up to 128 verified edges
follow as child and parent right keys. Each is exact and revision-bound.
The native table identifies agreeing edges, ambiguous parents, cycles,
roots and the 64-hop limit. It returns original child row positions so
the provider can retain all evidence, including repeated observations.
The stop code is separate from the final verdict. Missing evidence never
becomes a right. A conflicting parent cannot be silently chosen.

Python binds evidence, encodes keys, retains the snapshot and evidence
maps, validates returned references and folds observations via the existing
projected verdict functions. No host-assigned integer or hash stands in for
a key on entry. The two VM artifacts are digest-pinned package resources.
One VM process handles up to four walk calls. Out-of-range inputs, a missing
VM, artifact drift and failed execution raise errors. There is no truncation
or automatic fallback. Providers needing the larger Phase III-A envelope
can omit the native option independently on snapshot creation or traversal.

## Measurements and remaining pressure

On the Control workspace with the two-hop graph in tests/test_hierarchy.py,
a fresh VM adapter took 114.9 ms per evaluation (best of five). Repeating
the same request on one adapter took 0.065 ms versus 0.063 ms on the host
path (best of three runs of 100). The 32-entry per-adapter cache retains
immutable routes keyed by hierarchy digest, request, ordered effects and
verified edges. It never retains a decision. Both time and the independently
supplied current digest are checked on every call. These synthetic results
support keeping VM use explicit until retained execution is available.

This is a rights-local implementation of part of P-GEN9-STDLIB-01. Generic
stdlib extraction, arbitrary capacities and resident VM execution remain
open. P-GEN9-VM-01 matters for cold queries. The per-backend observations in
evidence/gen8-index-qualification.json distinguish case agreement from
compiler assurance. Both research bytecode and portable WebAssembly retained
unresolved arithmetic, sequence bounds, resource cost and intent obligations.
No universal safety or equivalence claim follows from the examples.

## Reproduction

Regenerate the nine-case corpus with `python3 language/tools/gen_index_corpus.py`.
Run `PYTHONPATH=src MNCS_BIN=../mncs-language/target/debug/mncs python3 scripts/qualify_gen8_index.py`
with the pinned sibling compiler and VM. The script checks both language
backends, admits the two Gen 8 artifacts and exercises five additional
capacity and depth cases. Set MNCS_VM_BIN to the release VM when running
the integration tests outside the standard sibling layout.
