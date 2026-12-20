# Phase 4: live lab plan

The replay pipeline answers "does triage work on known recordings?". The live
lab adds fresh telemetry where the ground truth is known because we ran the
attacks ourselves.

## Hosts

* Windows Server domain controller (Microsoft evaluation ISO, 180 days)
* Windows 11 workstation joined to the domain (evaluation ISO)
* Optional Linux host for Elastic Agent Fleet Server

Roughly 8 GB RAM for the two Windows VMs plus 4 GB for Elastic.

## Telemetry

* Sysmon with a public config ([sysmon-modular](https://github.com/olafhartong/sysmon-modular)
  or [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config))
* Windows Security auditing: process creation with command line, logon, object access on LSASS
* Shipped with Elastic Agent (Windows integration) into the same stack

## Ground truth

* **Malicious:** [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
  tests, each run logged with a start and end time so alerts in that window
  from the test's process tree are labelled malicious automatically.
* **Benign:** scripted admin activity (software installs, GPO updates, scheduled
  maintenance, PowerShell admin scripts) run in separate, logged windows.

## Still to decide

* Hypervisor (VirtualBox, Hyper-V or VMware) depends on the host machine.
* Field mapping: Elastic Agent writes ECS fields, so rules will need the
  `ecs_windows` pySigma pipeline instead of the replay pipeline.
