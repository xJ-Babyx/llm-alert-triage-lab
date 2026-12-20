# Label review

I reviewed all 268 suggested labels on 20 December 2026. None changed, so neither did the scores: 76.5% fewer false positives in the queue, with all 187 malicious alerts still visible. Here’s the process to use when new alerts are added.

## What to check

Read the triggering event, the process ancestry and any related activity from the same process. Check those details against the recording’s documentation. Confirm or change the label and leave a short reason that points to the evidence. Don’t use the triage verdict to decide what the label should be.

## Build the review sheet

```bash
triage-lab review-sheet results/2026-12-20-claude-opus-5-5
```

This writes `data/label-review.xlsx`. The main sheet has 90 groups, one per recording, Sigma rule and suggested label. It shows the evidence and the reason for the suggested label. Where field values differ within a group, it shows how many distinct values there are and which ones are most common. The Alerts sheet shows individual alerts.

Fill in three columns for each group:

- `Decision`: `Confirm` keeps the label; `Change` flips it.
- `Reason`: explain the evidence. Required for a change; a blank confirmation keeps the existing reason.
- `Status`: mark finished groups `Done`. Groups marked `Unsure` stay suggested.

If one alert doesn’t fit the group, use the Override columns on the Alerts sheet. That decision applies only to that alert. The workbook uses the model verdict to order rows and flag disagreements, not as evidence for the label.

## Where to start

Start with disagreements between the model and the suggested labels. Then check the 19 benign alerts the model left in the queue. Next, check the 187 malicious alerts, paying attention to near-duplicates and normal activity that happened during a recording. Finish with the remaining benign alerts, spot-checking individual rows where the group evidence is clear.

## Apply the review and re-score

```bash
triage-lab apply-review data/label-review.xlsx --dry-run
triage-lab apply-review data/label-review.xlsx
triage-lab score
```

`apply-review` marks completed rows as `reviewed` in `datasets/labels.csv`, saves the reasons and lists any changes. `prelabel` won’t overwrite a reviewed row.

For this run, all rows were marked reviewed and the scores were regenerated. The findings record that no labels changed. The README, results page and profile use the reviewed numbers, and the provisional banner has been removed.
