# Findings from the first triage run

I sent 268 Sigma alerts from 10 public OTRF recordings to Claude Opus 5.5, one alert per call. The run is saved in `results/2026-12-20-claude-opus-5-5`. The scores below use the reviewed labels in `datasets/labels.csv`. I checked all 268 after the run and didn’t change any.

| | Before triage | After triage |
|---|---:|---:|
| Alerts in the analyst queue | 268 | 206 |
| False positives in the queue | 81 | 19 |
| Malicious alerts in the queue | 187 | 187 |

The queue had 76.5% fewer false positives and kept every malicious alert. That’s 100% recall for the queue, not 100% accuracy for the model. Each call took about 6 seconds and used about 4,700 input tokens on average.

![Before and after triage](img/results.svg)

## 1. The confidence gate is what kept recall at 100 per cent

The model called six malicious logons `benign`. All six came from “External Remote SMB Logon from Public IP.” The source was `172.18.39.5`, a private address, and the event showed a Kerberos network logon by `pgustavo`. The rule was wrong about the address. The model was wrong to take that as evidence that the logon was harmless.

The model gave all six verdicts medium confidence. One put it plainly: "The alert alone does not rule out lateral movement with valid credentials, so confidence is medium rather than high." The lab only closes `benign` alerts with `high` confidence, so all six stayed in the queue.

## 2. What the model couldn’t see

The model saw one Windows logon event at a time. The evidence bundle had no Sysmon process ancestry or same-process activity for those events. It didn’t show that the source workstation was already compromised, or that other alerts on the target lined up with the logons to within milliseconds.

I think the prompt contributed to the mistake. It tells the model that private ranges aren’t public, which is correct, but it doesn’t make the next distinction clear enough: a rule can fire for the wrong reason and still catch malicious activity. The verdicts acknowledged the uncertainty. I’d rather they’d said `needs_review`.

## 3. A rule worth tuning

Of the 34 SMB logon alerts, 28 came from computer accounts logging on from loopback, IPv6 link-local or private IPv4 addresses. The model kept pointing to the same gaps in the rule’s exclusions: IPv6 cases and `172.16.0.0/12`. That gives me a rule to review, not just 28 alerts to close.

## 4. Why 19 benign alerts stayed in the queue

All 50 “Alternate PowerShell Hosts” alerts were benign in this run. The model closed 31 and left 19 in the queue at medium confidence. Those 19 came from routine Desired State Configuration checks on the domain controller. The activity looked enough like WMI-related PowerShell activity that I’d rather review it than loosen the gate to clear it.

## 5. Where the model got it right

The model called the other 181 malicious alerts `true_positive` with high confidence. For detections that already had clear evidence, the verdict mostly helped explain what fired and map it to ATT&CK.

## How the labels were reviewed

I used `triage-lab review-sheet` to group the 268 alerts by recording, Sigma rule and suggested label. That gave me 90 groups to check. The sheet showed the event, any process ancestry and related process activity, and the recording’s documented attack. Disagreements were flagged, but the model’s verdict wasn’t shown as evidence. I also asked a second model from a different provider to check the sheet. It agreed on all 90 groups.

I spent the most time on the cases that could change the score. The six SMB logons matched the documented attacker’s user, source and target and lined up with nearby attack activity. The 19 remaining false positives were routine DSC checks; the `Remove-WindowsFeature` line that initially looked suspicious only defined an alias. I also checked a `whoami /user` alert against the documented parent process before keeping its malicious label.

None of the labels changed, so the re-score matched the first run. The six logons were the only verdicts that disagreed with the reviewed labels.

## What I’ll try next

1. Give the model nearby alerts for the same host and user. I want to see whether it calls the six logons `true_positive` or at least `needs_review`.
2. Test prompt changes against the DSC alerts without loosening the gate.
3. Run the same 268 alerts through Ollama and compare accuracy and cost with the API run.

## Reproduce

```bash
pip install -e '.[dev]'
triage-lab score
triage-lab showcase results/2026-12-20-claude-opus-5-5
```

`score` needs the data from a run in `data/`. `showcase` rebuilds the results page and chart from the saved verdicts.
