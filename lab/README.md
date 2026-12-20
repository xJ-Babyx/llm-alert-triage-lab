# Phase 4: live lab plan

The replay pipeline answers the question "does triage work on known
recordings?". The live lab goes a step further and adds fresh telemetry where I
know the ground truth because I ran the attacks myself.

## Hosts

* A Windows Server domain controller (Microsoft evaluation ISO, 180 days)
* A Windows 11 workstation joined to the domain (evaluation ISO)
* An optional Linux host for the Elastic Agent Fleet Server

The two Windows VMs need roughly 8 GB of RAM between them, plus another 4 GB for
Elastic.

## Telemetry

* Sysmon with a public config ([sysmon-modular](https://github.com/olafhartong/sysmon-modular)
  or [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config))
* Windows Security auditing, covering process creation with command lines,
  logons and object access on LSASS
* Elastic Agent (Windows integration) to ship it all into the same stack

## Ground truth

* **Malicious:** [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
  tests, with every run logged with a start and end time, so that alerts from
  the test's process tree within that window are labelled malicious
  automatically.
* **Benign:** scripted admin activity, such as software installs, GPO updates
  and PowerShell admin scripts, run in separate logged windows.

## Still to decide

* The hypervisor (VirtualBox, Hyper-V or VMware) depends on the host machine.
* Elastic Agent writes ECS fields, so the rules will need the `ecs_windows`
  pySigma pipeline in place of the replay pipeline.
