# Phase II-G — claim relationships and record evaluation

Run `python3 scripts/qualify_gen8_records.py` with the sibling Gen 8 compiler
and VM. The generator admits seven functions, checks 74 corpus calls and
projects 323 rows. See `evidence/gen8-records-qualification.json` for identities.
The full native evaluate function runs on 20 corpus records during qualification.
Runtime profiles compose the 14 projected gate fields with Phase II-F ceilings
and severity combination. Structural validation stays separate.

Review both source pins before regeneration. Time representatives preserve
zero expiry and ordering relative to now. Evidence keys retain presence and
exact equality. Dimension keys retain equality and the special unknown value.
Basis probes use dimension pairs (0,0), (0,1), (0,2) to represent each
compatibility result. Gate rows vary the relevant field and profile flag.
These projections depend on the reviewed field dependencies and comparisons.
The regression digest in tests/test_gen8_records.py comes from 5bac374.

The host indexes supersession edges by ID, detects cycles iteratively and
compares claims within each subject in original pair order. Zero denotes an
absent edge even when a claim has ID zero. The graph queries report conflicts
and cycle members without choosing a winner.

## Synthetic measurement

Best of three single calls in the Control workspace, including normalization,
with outputs checked against 5bac374. For IDs 1 through 3000 with each target
equal to ID minus one and all other fields zero except subject, resolving a
single-subject chain at time 1 took 335.76 ms before and 11.44 ms after.
Conflict reporting with subject equal to ID took 198.39 ms before and 9.63 ms
after. Within one subject, conflict enumeration remains quadratic.
