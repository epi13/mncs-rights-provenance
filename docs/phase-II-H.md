# Phase II-H — evidence boundaries and Phase III readiness

At baseline 45e5752, seven functions in four language files still lacked
packaged Gen 8 projections. All eleven existing language files now contribute
projected results. This is module coverage. Python still makes some decisions.

| Boundary | Gen 8 rows | Corpus cases | Remaining host work |
| --- | ---: | ---: | --- |
| Implementation lineage | 724 | 18 | Validate labels, resolve evidence and verifier references, compare counts |
| Manifest references | 2,190 | 13 | Group exact references and compare six metadata fields |
| Check projection | 13 | 0 | Reject contradictory reports, retain identity and diagnostic notes |
| License actions | 22 | 22 | Bind action and condition identifiers, present guidance and unresolved terms |

The check module has no separate corpus. Its seven outcome and six binding
rows were checked against the pre-cutover adapter, including vocabulary drift.
The lineage aggregate uses zero/nonzero known count and known <= total.
Manifest flags and counts above one use representative two. The tests cover
all count pairs from 0 through 65 and maximum unsigned manifest values.
A supported implementation component cannot establish complete lineage.
Repeated declarations cannot establish license compatibility.

## Runtime selection

The default license backend remains live. Missing or unusable tools leave
affected conditions unclassified for review. Set
`MNCS_RP_ACTION_BACKEND=gen8` to use the generated projection without a
language executable. This path checks the packaged source digest against the
qualified source before lookup. Unsupported backend names and changed sources
leave actions unresolved. No automatic fallback occurs. Both paths share the
same source and finite bindings. Consumers choose when to act.

## Host decisions that matter for hierarchy

| Location | Remaining decision | Phase III issue |
| --- | --- | --- |
| governance.py | Grant state, responsibility state and replacement IDs | Compare the effects of pending, revoked and expired successors before generalizing inheritance. A named grant target enters the superseded set independently of successor liveness. |
| claims.py and graph.py | Live same-subject edges, cycle membership, conflict grouping and integrity | Keep direct edges distinct from inherited reachability. Preserve cycles, missing targets and conflicting evidence. |
| relations.py | Snapshot validity interval and digest freshness, missing findings and effect iteration | Bind projected answers to the caller's snapshot and time. Keep coordination separate from eligibility. |
| artifact_binding.py | Consistency of aggregate rights state, transformation and relationship evidence, completeness diagnostics | Model which evidence supports each edge and retain unknown completeness when no authoritative attestation exists. |
| host_gate.py | Consumer-specific subject reduction to blocked, review or clear | Keep host policy separate from reusable relationship facts. |
| continuity.py | Observation, agreement, evidence acquisition and replay | Keep external evidence verification explicit when changing hosts. |

## Gen 9 observations and reproduction

All seven selected functions compiled and passed VM admission. No compiler
failure was reproduced. The generator still supplies record type identities,
enum domains, representative inputs and comparison classes. Compiler-emitted
type and field metadata would reduce that duplication. Variable-size graph
traversal and incremental invalidation remain workloads to measure before
claiming a compiler limitation.

Run `python3 scripts/qualify_gen8_boundaries.py` with the sibling compiler and
VM checkouts. Review source pins and comparison classes before regeneration.
The receipt in evidence/gen8-boundaries-qualification.json binds sources,
corpora where available, admitted artifacts, compiler, VM and table digest.
Run `PYTHONPATH=src python3 -m pytest tests/test_gen8_boundaries.py` with
MNCS_BIN set to the language executable for the independent live comparison.
