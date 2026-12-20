# How the ground truth was labelled

Scoring a triage model only means something if the labels are independent of
that model. The labels in `datasets/labels.csv` don't come from the triage
model's output. They come from the public documentation of each recording,
checked against the fields of each alert, and every row has since been
reviewed ([how](label-review.md)).

## What a label means

* **malicious:** the alert was caused by the simulated attack. That covers the
  attacker's process tree and anything it directly created, such as logons,
  services, registry keys and files.
* **benign:** the alert was caused by normal background activity in the lab,
  for example computer-account logons, the monitoring agent or the domain
  controller's own configuration scripts.

Side effects of attacker processes count as malicious, for example the VSS
registry writes made by the attacker's `esentutl.exe`, because a SOC would want
to see them even if they would be a low priority.

## Evidence used

Each OTRF recording has a metadata file (`datasets/atomic/_metadata/SDWIN-*.yaml`
in the OTRF repository) with a description and an `adversary_view`, which is the
operator's console output, including the attacker's agent names, process IDs,
user, source host and target host. The Mimikatz recording, for instance, names
agent `B7Y8G4XC` as `powershell.exe` PID 1648 on WORKSTATION5, running as the
user `pgustavo`. An alert is labelled malicious when its process, parent
process, logon or created object traces back to those documented details.

## Method

1. Alerts were grouped by recording and Sigma rule, which gives 55 rules in 87
   groups.
2. Each group was reviewed on the fields that tell its alerts apart, such as the
   image, command line, parent, user, host, target object or source IP.
3. Where a group mixed attack and background activity, it was split on a field.
   So far the only case is "External Remote SMB Logon from Public IP", where
   computer accounts (`MORDORDC$` and `WEC$`) logging on from loopback or
   link-local addresses are benign, while `pgustavo` logging on from the
   attacker's foothold (172.18.39.5) is malicious.
4. These decisions are written as ordered matching rules, each with a reason,
   in `datasets/labelling_rules.yml`, and `triage-lab prelabel` applies them.
   Every row in `labels.csv` carries its reason in the `notes` column.
5. `label_source` stays `suggested` until a row has been checked by hand, when
   it becomes `reviewed`, and `prelabel` never overwrites a reviewed row.

## Current split

The 268 alerts break down into 187 malicious and 81 benign. All 268 were
reviewed on 20 December 2026, and the review confirmed every suggested label.

## Known limitations

* The recordings are short and heavy on attacks, so the benign share is lower
  than it would be in a production SOC. Adding longer benign-only recordings is
  on the roadmap.
* Detection is capped at 50 hits per rule, so one noisy rule (Alternate
  PowerShell Hosts) makes up 50 of the 81 benign alerts, which is why the report
  also breaks results down by rule.
* The rules in `labelling_rules.yml` cover the Sigma rules that fired at the
  pinned commit. If the Sigma commit or the dataset list changes, any new
  alerts have to be reviewed again before scoring.
