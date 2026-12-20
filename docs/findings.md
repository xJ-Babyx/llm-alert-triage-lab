# Findings from the first triage run

This write-up covers the run in `results/2026-12-20-claude-opus-5-5`, where 268
Sigma alerts from 10 public OTRF recordings were each sent to the model in a
single call.

> **About the labels.** Every number here is scored against the reviewed labels
> in `datasets/labels.csv`. They were first suggested from each recording's
> documented attack ([method](labelling.md)), and the review below confirmed all
> 268 of them, so the re-score gave the same results.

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

## 2. Why the model missed the six logons

Looking back at the six verdicts, I think the miss comes down to how the alert
reached the model rather than to poor reasoning.

**It only ever saw one logon.** A 4624 event has no Sysmon process behind it, so
the process ancestry and the same-process activity in the evidence bundle were
both empty. The attack is obvious once you put the logon beside the alerts
around it (the WmiPrvSE child on WORKSTATION6 58 milliseconds earlier, or the
Updater service installed 2 milliseconds later), but those sit in other alerts
and the model triages each one on its own. Nothing in the bundle told it that
172.18.39.5 was a workstation already running an Empire agent.

**The rule's framing pulled it towards the wrong question.** The rule asks
whether the source is a public IP, and the model answered that question
correctly, since 172.18.39.5 is private. It then treated a broken premise as
proof of benign activity, when an internal logon by a compromised user is
exactly what lateral movement looks like. My own prompt probably reinforced
this, because it tells the model that private ranges are internal, not public,
and that line reads like a reason to close.

It also didn't follow its own doubt. Each verdict admits that lateral movement
can't be ruled out, and the prompt says to choose `needs_review` when in doubt,
yet it still answered `benign`. The medium confidence is what saved recall, and
I'd rather it had said `needs_review` outright, so that is the calibration gap
I want the next prompt to close.

## 3. The model is good at spotting broken rule logic

Of the 34 SMB logon alerts, 28 were computer accounts (`MORDORDC$` and `WEC$`)
logging on from loopback, IPv6 link-local or 172.18.x.x addresses. The rule's
exclusions miss IPv6 and the whole 172.16.0.0/12 range, and the model noticed
this every time and recommended the same tuning fix. For a detection engineer
that is where the real value lies, because the verdicts point to the rule that
needs fixing rather than just the alert to close.

## 4. Where it stayed cautious

19 of the 50 "Alternate PowerShell Hosts" alerts are benign, caused by the
Desired State Configuration agent running `Get-Module` inside `wmiprvse.exe` as
SYSTEM. The model recognised the pattern but only gave it medium confidence, so
those alerts stayed in the queue. That costs analyst time, but it fails in the
right direction, because `wmiprvse.exe` spawning PowerShell is also exactly how
WMI lateral movement looks.

## 5. Malicious alerts were the easy part

181 of the 187 malicious alerts were called `true_positive` with high
confidence, from Empire launchers and AMSI bypasses through to LSASS dumps via
`comsvcs.dll`, SAM copies with `esentutl` and the `fodhelper` UAC bypass. These
rules already carry a strong signal, so the model mostly adds an explanation and
an ATT&CK mapping on top.

## How the labels were reviewed

I grouped the 268 alerts by recording, Sigma rule and suggested label, which
gives 90 groups, and reviewed them on a sheet built by `triage-lab review-sheet`
([how](label-review.md)). Each row showed the triggering event, the process
ancestry, the same process's activity and the documented attack, but not the
model's verdict beyond a flag on the disagreements, so the review couldn't lean
on the result it was meant to test. I also ran the sheet past a second LLM from
a different provider as a second opinion, which reached the same decision on
every group.

I spent most of the time on the rows that could move the score. The six
lateral-movement logons hold up as malicious, because each one matches the
attacker's user, source and target to within milliseconds of an attack action
on the same host. The 19 benign alerts left in the queue are the domain
controller's Desired State Configuration checks, and the one line that looks
alarming (`Remove-WindowsFeature`) only defines an alias. One `whoami /user`
alert in the Mimikatz recording was briefly in doubt, until its
`ParentProcessId` of 1648 matched the documented Empire agent, the same process
that opens LSASS 10 seconds later.

No label changed, so the re-score matches the first run exactly. The six
`benign` verdicts on malicious logons are still the model's only real errors.

## What comes next

1. **Host and user context for logon alerts.** I want to give the model the
   other alerts on the same host and user within the same time window, so a
   logon from a host that is already running an Empire agent is judged in that
   light. The target is to move the six lateral-movement logons to
   `true_positive`, or at least `needs_review`.
2. **Prompt iteration on the DSC pattern**, measured run by run and without
   loosening the gate.
3. **A local model comparison** with Ollama on the same 268 alerts, looking at
   accuracy and cost against the API model.

## Reproduce

```bash
pip install -e '.[dev]'
triage-lab score                                   # needs data/ from a run
triage-lab showcase results/2026-12-20-claude-opus-5-5   # results page and chart
```
