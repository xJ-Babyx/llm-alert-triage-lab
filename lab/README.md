# Phase 4: live lab plan

The replay lab tells me how triage handles existing recordings. For the next phase, I want fresh Windows telemetry and a record of what generated it, so I can check the labels without relying on the triage verdict.

## Hosts

- Windows Server domain controller using the 180-day Microsoft evaluation ISO
- Domain-joined Windows 11 workstation using the evaluation ISO
- Optional Linux host for Elastic Agent Fleet Server

Allow roughly 8 GB of RAM for the two Windows VMs and another 4 GB for Elastic.

## Telemetry

Use Sysmon with a public configuration such as [sysmon-modular](https://github.com/olafhartong/sysmon-modular) or [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config). Collect Windows Security events for process creation, including command lines, logons and LSASS object access. Use Elastic Agent’s Windows integration to send the events to the same stack.

## Labels

Keep separate logs for approved security validation and routine admin work. Record the start and end of each run, then check whether an alert traces back to the test or to ordinary activity such as a software install, GPO update or admin script. A timestamp helps narrow the search; it doesn’t establish the label on its own.

## Still to decide

I haven’t picked a hypervisor. The choice between VirtualBox, Hyper-V and VMware depends on the host. Elastic Agent writes ECS fields, so the live lab will need the `ecs_windows` pySigma pipeline instead of the replay pipeline.
