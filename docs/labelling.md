# How I labelled the alerts

I labelled alerts from the recordings and their documentation, not from the triage model’s verdicts. The labels and the reasons behind them are in `datasets/labels.csv`. I reviewed all 268 on 20 December 2026 and didn’t change any. See [Label review](label-review.md) for that second pass.

## What counts as malicious?

An alert is `malicious` if it came from the simulated attack. That includes the attacker’s process tree and direct effects such as logons, services, registry changes and files. A side effect can still count even if it would be a low-priority alert in a SOC.

An alert is `benign` if it came from ordinary lab activity, such as a computer-account logon, the monitoring agent or a domain controller configuration script. An alert firing during an attack recording doesn’t make it part of the attack.

## What I checked

The OTRF recording metadata describes the attack and, where available, records the operator’s view. I matched the details in that documentation against the alert: process and parent IDs, user, source host, target host or the object involved. For example, in the Mimikatz recording, the documented PowerShell process on `WORKSTATION5` gave me a way to check whether a child process belonged to the attack.

## How I applied the labels

1. I grouped alerts by recording and Sigma rule. That gave me 55 rules across 87 groups.
2. I checked the fields that distinguished attack activity from background activity within each group.
3. I split groups when the same rule caught both. The SMB logon rule was the only one that needed this split.
4. I put those decisions and their reasons in `datasets/labelling_rules.yml`. `triage-lab prelabel` applies the matching rules in order and writes the reason to `notes`.
5. A row is `suggested` until it’s checked. Once it’s `reviewed`, `prelabel` won’t overwrite it.

The final split was 187 malicious and 81 benign alerts. The later review used 90 groups because it grouped by suggested label as well as recording and rule.

## Limits

These are short recordings built around attacks, so they don’t have the same mix of background noise as a production queue. One rule, “Alternate PowerShell Hosts,” accounts for 50 of the 81 benign alerts, and detection is capped at 50 hits per rule. That’s why the report shows the breakdown by rule as well as the headline number.

The labelling rules cover what fired with the pinned Sigma commit and the current dataset list. If either changes, review the new alerts before scoring them.
