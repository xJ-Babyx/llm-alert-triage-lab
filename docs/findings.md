# Findings from the first triage run

This write-up covers the run in `results/2026-12-20-claude-opus-5-5`, where 268
Sigma alerts from 10 public OTRF recordings were each sent to the model in a
single call.

> **About the labels.** Every number here is scored against the *suggested*
> labels in `datasets/labels.csv`. They come from each recording's documented
> attack ([method](labelling.md)) rather than from any model, but I haven't
> reviewed them all by hand yet, and I will re-score the run once I have.

## Headline

| | Without triage | With triage |
|---|---|---|
| Alerts in the analyst queue | 268 | 206 |
| False positives in the queue | 81 | 19 |
| Real attacks kept | 187 of 187 | 187 of 187 |

The model closed 62 of the 81 benign alerts, which is a **76.5 per cent
reduction in false positives**, and it closed none of the real attacks, so
**recall stayed at 100 per cent**. Each alert took about 6 seconds and around
4,700 input tokens on average.

![Before and after triage](img/results.svg)

## 1. The confidence gate is what kept recall at 100 per cent

The model called **six real attacks benign**. All six came from the same rule,
"External Remote SMB Logon from Public IP", which fired on `pgustavo` logging on
over Kerberos from 172.18.39.5, the attacker's foothold in the PsExec, WMI and
scheduled task recordings.

As far as it went, the model's reasoning was correct. 172.18.39.5 is a private
address, so the rule's "public IP" premise is false, and a type 3 Kerberos logon
by a domain user looks like ordinary traffic. What it couldn't see was that this
host and user belonged to the attacker, because each alert is triaged on its own.

It answered `benign` with **medium** confidence in all six cases, and one of the
verdicts says so directly: *"The alert alone does not rule out lateral movement
with valid credentials, so confidence is medium rather than high."* Since only
`benign` with `high` confidence closes an alert, all six stayed in the queue.

The lesson I take from this is that an LLM triager should never be the only
control between an alert and the bin, and the suppression policy has to be
stricter than the model.

## 2. The model is good at spotting broken rule logic

Of the 34 SMB logon alerts, 28 were computer accounts (`MORDORDC$` and `WEC$`)
logging on from loopback, IPv6 link-local or 172.18.x.x addresses. The rule's
exclusions miss IPv6 and the whole 172.16.0.0/12 range, and the model noticed
this every time and recommended the same tuning fix. For a detection engineer
that is where the real value lies, because the verdicts point to the rule that
needs fixing rather than just the alert to close.

## 3. Where it stayed cautious

19 of the 50 "Alternate PowerShell Hosts" alerts are benign, caused by the
Desired State Configuration agent running `Get-Module` inside `wmiprvse.exe` as
SYSTEM. The model recognised the pattern but only gave it medium confidence, so
those alerts stayed in the queue. That costs analyst time, but it fails in the
right direction, because `wmiprvse.exe` spawning PowerShell is also exactly how
WMI lateral movement looks.

## 4. Malicious alerts were the easy part

181 of the 187 malicious alerts were called `true_positive` with high
confidence, from Empire launchers and AMSI bypasses through to LSASS dumps via
`comsvcs.dll`, SAM copies with `esentutl` and the `fodhelper` UAC bypass. These
rules already carry a strong signal, so the model mostly adds an explanation and
an ATT&CK mapping on top.

## What comes next

1. **My own label review**, followed by a re-score of this run.
2. **Host and user context for logon alerts.** I want to give the model the
   other alerts on the same host and user within the same time window, so a
   logon from a host that is already running an Empire agent is judged in that
   light. The target is to move the six lateral-movement logons to
   `true_positive`.
3. **Prompt iteration on the DSC pattern**, measured run by run and without
   loosening the gate.
4. **A local model comparison** with Ollama on the same 268 alerts, looking at
   accuracy and cost against the API model.

## Reproduce

```bash
pip install -e '.[dev]'
triage-lab score                                   # needs data/ from a run
triage-lab showcase results/2026-12-20-claude-opus-5-5   # results page and chart
```
