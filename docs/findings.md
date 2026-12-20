# Findings: first triage run

Run: `results/2026-12-20-claude-opus-5-5`, 268 Sigma alerts from 10 public
OTRF recordings, one model call per alert.

> **About the labels.** Every number here is scored against the *suggested*
> labels in `datasets/labels.csv`. They come from each recording's documented
> attack ([method](labelling.md)), not from any model, but they have not had a
> full human review yet. The numbers will be re-scored after that review.

## Headline

| | Without triage | With triage |
|---|---|---|
| Alerts in the analyst queue | 268 | 206 |
| False positives in the queue | 81 | 19 |
| Real attacks kept | 187 of 187 | 187 of 187 |

* **76.5% fewer false positives** (62 of 81 benign alerts closed automatically).
* **100% recall**: no attack was closed.
* About 6 seconds and 4,700 input tokens per alert on average.

![Before and after triage](img/results.svg)

## 1. The confidence gate is what kept recall at 100%

The model called **6 real attacks benign**. All six were the same rule,
"External Remote SMB Logon from Public IP", firing on `pgustavo` logging on
over Kerberos from 172.18.39.5, the attacker's foothold during the PsExec, WMI
and scheduled-task recordings.

The model's reasoning was correct as far as it went: 172.18.39.5 is a private
address, so the rule's "public IP" premise is false, and a type 3 Kerberos
logon by a domain user looks like ordinary traffic. What it could not see is
that this host and user were the attacker's, because each alert is triaged on
its own.

It answered `benign` with **medium** confidence in all six cases, and one of
them says so directly: *"The alert alone does not rule out lateral movement
with valid credentials, so confidence is medium rather than high."* Only
`benign` + `high` closes an alert, so all six stayed in the queue.

**Lesson:** an LLM triager should not be the only control between an alert
and the bin. The suppression policy has to be stricter than the model.

## 2. The model is good at spotting broken rule logic

28 of the 34 SMB logon alerts were computer accounts (`MORDORDC$`, `WEC$`)
from loopback, IPv6 link-local or 172.18.x.x. The rule's exclusions miss
IPv6 and the whole 172.16.0.0/12 range. The model noticed this every time
and recommended the same tuning fix, which is the real value for a detection
engineer: the verdicts point at the rule to fix, not just the alert to close.

## 3. Where it stayed cautious

19 of the 50 "Alternate PowerShell Hosts" alerts are benign (the Desired State
Configuration agent running `Get-Module` inside `wmiprvse.exe` as SYSTEM). The
model recognised the pattern but gave medium confidence, so they stayed in the
queue. That costs analyst time, but it is the right failure direction:
`wmiprvse.exe` spawning PowerShell is also how WMI lateral movement looks.

## 4. Malicious alerts were easy

181 of 187 malicious alerts were called `true_positive` with high confidence:
Empire launchers, AMSI bypasses, LSASS dumps through `comsvcs.dll`, SAM copies
with `esentutl`, UAC bypass through `fodhelper`, PsExec-style services. These
rules already have strong signal; the model mostly adds an explanation and an
ATT&CK mapping.

## What changes next

1. **Human label review**, then re-score.
2. **Host and user context** for logon alerts: give the model the other
   alerts on the same host and user in the same time window, so a logon from
   a host that is already running an Empire agent is judged in that light.
   Target: move the 6 lateral-movement logons to `true_positive`.
3. **Prompt iteration** on the DSC pattern, measured, without loosening the
   gate.
4. **Local model comparison** (Ollama) on the same 268 alerts: accuracy, time
   and cost against the API model.

## Reproduce

```bash
pip install -e '.[dev]'
triage-lab score                                   # needs data/ from a run
triage-lab showcase results/2026-12-20-claude-opus-5-5   # results page + chart
```
