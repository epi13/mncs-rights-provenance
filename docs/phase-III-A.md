# Phase III-A — explicit scope delegation

A provider can answer one question for an agent, service or process. Does
every proposed effect have an eligible, evidenced path for this participant
and intent? The answer includes an independent coordination result. It
does not assign work, reserve resources, transfer responsibility or execute
effects. The existing Snapshot.evaluate API continues to use exact facts only.

## Provider use

```python
from mncs_rights_provenance.hierarchy import Hierarchy

view = Hierarchy(verified_snapshot, verified_edge_candidates,
                 fetch=read_evidence, verify=verify_delegation)
result = view.evaluate(request, now=observed_time, current_digest=trusted_head)
decision = result.decision
for trace in result.traces:
    inspect_path(trace.effect, trace.edges, trace.observations, trace.problems)
```

The provider selects the complete snapshot and edge set independently of
the request. Fetch returns evidence bytes by SHA-256. Verify receives a
Delegation.statement and those bytes. It must check the issuer's authority,
the exact terms and their validity for the snapshot interval. A digest alone
cannot establish this. Failed authentication aborts construction. The
statement binds the base digest, participant, intent, both exact effects and
verdict. The hierarchy digest commits to the base and sorted statements and
evidence references. Independently pin that digest, including removals and
revocations. Passing the view's own digest unconditionally defeats freshness.

## How an answer is derived

For example, an inspection of service:s at v1 may depend on image:i at v1
and repo:r at v1. Both edges must explicitly cover that participant, intent,
revision pair and operation. Names never establish an edge. Each parent
must independently satisfy right, constraint, responsibility, obligation,
provenance and integrity. The child's local constraints, accepted responsibility,
obligations, provenance and integrity remain necessary. Only the right can
come from the parent. The native delegated_right function distinguishes
a missing local right from an explicit Unknown. A failure dominates uncertainty.
An attached edge constrains even a direct local pass in this view.

All observations of one parent are combined. Competing parents, cycles
and more than 64 hops leave the path unresolved. Failures observed on the
visited path still stand. A missing root right stays unknown. Traces run
from leaf toward root. The raw observations retain evidence and missing
dimensions. The decision folds every requested effect together, with
coordination only for requested effects. A stale digest or time outside
[start, end) cannot yield Proceed. Snapshots accept up to 65,536 edges
and 32 observations per child, participant and intent.

Use identity(namespace, name) for typed names and process_identity(pid,
start_marker) for processes. Include the host and boot incarnation in the
marker when needed. Legacy process:pid-N:start-M and process:N:M are
distinct exact identities. A process name or PID alone is insufficient.
The v0.4 lineage vocabulary adds daemon, process, init, machine and
package_manager actor types plus image, boot-generation and package
artifact classes. Older schema readers may reject these new labels.

## Verification and limits

Run python3 language/tools/gen_hierarchy_corpus.py and python3
scripts/qualify_gen8_hierarchy.py with sibling compiler and VM checkouts.
The 36 cases exercise the native composition function. The registered
backend runner also checks research bytecode and portable WebAssembly.
The Phase I scenario tests exercise projections using fixture observations,
including a separately bound installer incarnation. They do not exercise
live Alpine workloads. Indexing, evidence retrieval and bounded path walking
remain Python responsibilities. Offline boot freshness, native indexing and
consumer rollout remain open.
