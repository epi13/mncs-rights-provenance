# Phase II-F — agent guidance, claims and release policy

Gen 8 now supplies 24 projected functions across seven of eleven native
modules. This measures available functions, not runtime traffic. Consumers
read local tables without launching a compiler or contacting a scheduler.

| Decision | Rows | Corpus calls |
| --- | ---: | ---: |
| Governance field and value support | 176 | 33 |
| Claim signature, supersession link and attribution | 78 | 16 |
| Enforcement ceiling, severity combination and outcome | 36 | 32 |

The governance adapter keeps the profile shape and exact wire spellings.
Unsupported guidance cannot establish authority. The release adapter still
collects findings, checks structure and computes individual gate inputs and
raw severities. Claim graph traversal, time and evidence comparisons remain
host responsibilities.

The three selected claim predicates compare their unsigned inputs only to
zero or one. Two represents every larger value. The generator pins the
reviewed source because a new comparison could invalidate this partition.
Recheck each comparison before changing CLAIMS_PIN. Do not apply the same
partition to timestamps or identifiers.

Regenerate with `python3 scripts/qualify_gen8_decisions.py` using sibling
compiler and VM checkouts. The receipt is in
`evidence/gen8-decisions-qualification.json`. Run
`PYTHONPATH=src python3 -m pytest tests/test_gen8_decisions.py` to verify
source, corpus and output identities. The pinned table was compared with
the adapters at b83221f before cutover, including policy aggregation via
paired gates and claims with 3 and the maximum u64 as additional inputs.
