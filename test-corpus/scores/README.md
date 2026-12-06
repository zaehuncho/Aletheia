# Validated-row baselines

These files are the scorecard delta gate (decompiler completion map, P0.2,
`docs/suite-plan/23-decompiler-completion.md`). A file names one scorecard
format of one frozen corpus. It lists the rows the last accepted full score
validated, and the rows it recorded as diverging. The format is
`aletheia.score_baseline` v1 (`rust/aletheia-corpus/src/score/baseline.rs`).

| Path | Gates |
|---|---|
| `ordinary-v1.json` | The headline scorecard without PDBs (`aletheia.scorecard`) |
| `ordinary-v1.matching-pdb.json` | The supplemental scorecard with matching PDBs (`aletheia.scorecard.matching_pdb`) |

A row is keyed by its frozen variant, export, and RVA. The ignored score
tests `ordinary_scorecard_twice` and `ordinary_matching_pdb_scorecard_twice`
compare their first scorecard with the baseline. Each test writes
`<run>.baseline.json` next to the scorecard: the baseline that scorecard
would set. When the comparison runs, the test also writes `<run>.delta.json`.
It deletes any earlier delta first, so a refused baseline (another format,
corpus, freeze, or row set) never leaves a stale delta behind. A test fails
when:

- a row the baseline validated is no longer validated, or
- a row diverges that the baseline did not record.

Gains and cleared divergences pass. Either one leaves the file here stale, and
the test then prints a reminder. To ratchet the gate, copy the run's
`<run>.baseline.json` over the file here and commit it with the change that
produced the difference. A cleared divergence left in the file would let that
row diverge again unnoticed. A baseline names the digest of the freeze record. If
the corpus is refrozen, the default test
`checked_in_baselines_are_canonical_and_current` fails until both baselines
are set again from a full score. The same test checks that every listed row
is a frozen identity (its variant's truth names that export at that RVA), and
that no row is both validated and diverging.

The files hold row identities only: no time, path, or host value. They sit
outside the scorer's source sets and outside the manifest digest. Updating
one therefore changes neither the decompiler identity in a scorecard header
nor the frozen corpus.

## Current baselines

Both were ratcheted by the full native score of 2026-12-05 for pointer
provenance (completion map P1.1). Each mode's two scorecards were
byte-identical. Neither had a diverging row, and neither lost a row the
previous baseline validated (set at commit `ce0f933`: 237 and 256 of 470).

| Baseline | `/Od` | `/O2` | Total |
|---|---|---|---|
| No PDB | 113 of 235 (48.08%) | 131 of 235 (55.74%) | 244 of 470 |
| Matching PDB | 125 of 235 (53.19%) | 138 of 235 (58.72%) | 263 of 470 |
