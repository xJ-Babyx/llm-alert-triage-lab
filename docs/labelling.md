# How the ground truth was labelled

Scoring a triage model is only meaningful if the labels are independent of
the model. The labels in `datasets/labels.csv` were **not** produced by any
LLM. They come from the public documentation of each recording, checked
against the fields of each alert.

## What a label means

* **malicious**: the alert was caused by the simulated attack. That covers the
  attacker's process tree and anything it directly created: logons, services,
  registry keys, files.
* **benign**: the alert was caused by normal background activity in the lab,
  such as computer-account logons, the monitoring agent, or the domain
  controller's own configuration scripts.

Side effects of attacker processes, for example the VSS registry writes made
by the attacker's `esentutl.exe`, count as malicious. A SOC would want to see
them, even if they would be low priority.

## Evidence used

Each OTRF recording has a metadata file (`datasets/atomic/_metadata/SDWIN-*.yaml`
in the OTRF repository) with a description and an `adversary_view`: the
operator's console output, including the attacker's agent names, process IDs,
user, source host and target host. For example, the Mimikatz recording names
agent `B7Y8G4XC`, `powershell.exe` PID 1648 on WORKSTATION5 as user
`pgustavo`. Alerts were labelled malicious when their process, parent process,
logon or created object traces back to those documented details.

## Method

1. Alerts were grouped by recording and Sigma rule (55 rules, 87 groups).
2. Each group was reviewed by its distinguishing fields: image, command line,
   parent, user, host, target object or source IP.
3. Where a group mixed attack and background activity, it was split on a field.
   The one case so far is "External Remote SMB Logon from Public IP": computer
   accounts (`MORDORDC$`, `WEC$`) from loopback or link-local addresses are
   benign, while `pgustavo` logging on from the attacker's foothold
   (172.18.39.5) is malicious.
4. The decisions are written as ordered matching rules with a reason in
   `datasets/labelling_rules.yml`, and applied with `triage-lab prelabel`.
   Every row in `labels.csv` carries the reason in its `notes` column.
5. `label_source` is `suggested` until a human has checked the row, then
   `reviewed`. `prelabel` never overwrites a reviewed row.

## Current split

268 alerts: 187 malicious, 81 benign.

## Known limitations

* The recordings are short and attack-heavy, so the benign share is lower than
  in a production SOC. Adding longer benign-only recordings is on the roadmap.
* Detection caps at 50 hits per rule, so one noisy rule (Alternate PowerShell
  Hosts) makes up 50 of the 81 benign alerts. Results are also reported per
  rule for this reason.
* The dataset-wide rules in `labelling_rules.yml` cover the Sigma rules that
  fired at the pinned commit. If the Sigma commit or the dataset list changes,
  new alerts must be reviewed again before scoring.
