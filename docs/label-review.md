# Label review

The labels in `datasets/labels.csv` were first suggested from each recording's documented attack. I reviewed all 268 on 20 December 2026 and confirmed every one, so the headline results (a 76.5 per cent false-positive reduction at 100 per cent recall) now stand on reviewed labels. The findings explain [how the review was done](findings.md#how-the-labels-were-reviewed).

This file explains how to review the labels and re-score the results, which is needed again whenever new alerts are added.

## How to review a label

For each alert:

1. Read the triggering event, the process ancestry and what the same process did next.
2. Confirm or correct the label (`malicious` or `benign`).
3. Write a short reason, naming the evidence the decision rests on.
4. Change the status from `suggested` to `reviewed`.

Decide from the evidence and the recording's documentation, never from the model's verdict.

## The review sheet

Reviewing 268 alerts one by one is slow, and most alerts from the same rule in
the same recording look alike. So I review them in groups.

```bash
triage-lab review-sheet results/2026-12-20-claude-opus-5-5
```

This writes `data/label-review.xlsx`, with one row per group of alerts that
share a recording, a Sigma rule and a suggested label (90 groups). Each row
shows the triggering event, the process ancestry, the same process's other
activity, the recording's documented attack and the reason for the suggested
label. Where the alerts in a group differ, the row shows how many different
values there are and the most common ones. The Alerts sheet lists every alert
on its own.

For each group I fill in three columns:

* **Decision:** `Confirm` keeps the suggested label and `Change` flips it.
* **Reason:** the evidence the decision rests on. It is required for a change.
  If I leave it blank on a confirm, the existing reason is kept.
* **Status:** `Done` once decided. `Unsure` rows are skipped and stay suggested.

If one alert in a group doesn't fit, I give it its own label and reason in the
Override columns on the Alerts sheet, which win over the group decision for
that alert only.

The model's verdict is only used to put the rows in order and to flag the
disagreements. It isn't shown as evidence.

When I've finished:

```bash
triage-lab apply-review data/label-review.xlsx --dry-run   # check what will change
triage-lab apply-review data/label-review.xlsx
triage-lab score
```

`apply-review` writes every `Done` group into `datasets/labels.csv` with
`label_source` set to `reviewed` and my reason in the notes, and lists every
label that changed. `prelabel` never overwrites a reviewed row.

## Order of review

Review in this order, so that the labels most likely to change the score are checked first.

1. **Disagreements.** Alerts where the model's verdict and the suggested label differ. Labelling errors are most likely here, and they move the score.
2. **Remaining false positives.** The 19 benign alerts still in the queue after triage. Confirm each one really is benign. If one turns out to be malicious, recall is unaffected and the finding is worth reporting.
3. **Attack alerts.** The 187 alerts labelled `malicious`, especially near-duplicates from the same recording. Not every alert raised during an attack recording is part of the attack. This is the most common labelling mistake.
4. **Everything else.** Spot-check the remaining benign alerts, most of which are obvious.

## When the review is finished

- [x] Every row in `datasets/labels.csv` is marked `reviewed`.
- [x] `triage-lab score` has been re-run against the reviewed labels.
- [x] Any label changes and their effect on the numbers are recorded in `docs/findings.md`.
- [x] The README, the results page and the profile README show the re-scored numbers.
- [x] The provisional banner is removed from the results page.
- [x] The README's Status and Roadmap mark Phase 2 human review as complete.
