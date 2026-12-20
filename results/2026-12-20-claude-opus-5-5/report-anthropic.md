# Triage results: Claude Opus 5.5

This run scored 268 alerts against reviewed labels: 187 malicious and 81 benign. An alert only left the queue if the model called it `benign` with `high` confidence.

| Metric | Before triage | After triage |
|---|---:|---:|
| Alerts to review | 268 | 206 |
| False positives in the queue | 81 | 19 |
| False-positive reduction | — | 76.5% |
| Malicious alerts kept | 187 of 187 | 187 of 187 |
| Malicious alerts closed | 0 | 0 |

## What the model said

| Reviewed label | `true_positive` | `needs_review` | `benign` |
|---|---:|---:|---:|
| Malicious | 181 | 0 | 6 |
| Benign | 0 | 0 | 81 |

The six malicious alerts marked `benign` came from the SMB logon rule. All six were medium confidence, so none were closed. The gate kept queue recall at 100% even though the model got six verdicts wrong.

## By rule

| Rule | Malicious | Benign | Suppressed |
|---|---:|---:|---:|
| Suspicious PowerShell Invocations - Generic - PowerShell Module | 50 | 0 | 0 |
| Alternate PowerShell Hosts - PowerShell Module | 0 | 50 | 31 |
| Esentutl Volume Shadow Copy Service Keys | 37 | 0 | 0 |
| External Remote SMB Logon from Public IP | 6 | 28 | 28 |
| Registry Tampering by Potentially Suspicious Processes | 8 | 0 | 0 |
| Local Accounts Discovery | 7 | 0 | 0 |
| HackTool - Empire PowerShell Launch Parameters | 6 | 0 | 0 |
| Non Interactive PowerShell Process Spawned | 6 | 0 | 0 |
| Suspicious Execution of Powershell with Base64 | 5 | 0 | 0 |
| Potentially Suspicious AccessMask Requested From LSASS | 5 | 0 | 0 |
| AMSI Bypass Pattern Assembly GetType | 4 | 0 | 0 |
| Net WebClient Casing Anomalies | 4 | 0 | 0 |
| Suspicious PowerShell Invocations - Specific | 4 | 0 | 0 |
| Suspicious SYSTEM User Process Creation | 2 | 2 | 2 |
| LSASS Access From Non System Account | 2 | 0 | 0 |
| Lsass Memory Dump via Comsvcs DLL | 2 | 0 | 0 |
| Group Membership Reconnaissance Via Whoami.EXE | 2 | 0 | 0 |
| Suspicious PowerShell Invocation From Script Engines | 1 | 0 | 0 |
| LSASS Dump Keyword In CommandLine | 1 | 0 | 0 |
| LSASS Process Memory Dump Files | 1 | 0 | 0 |
| Potential Credential Dumping Activity Via LSASS | 1 | 0 | 0 |
| Potentially Suspicious Rundll32 Activity | 1 | 0 | 0 |
| Process Memory Dump Via Comsvcs.DLL | 1 | 0 | 0 |
| MSHTA Execution with Suspicious File Extensions | 1 | 0 | 0 |
| Suspicious MSHTA Child Process | 1 | 0 | 0 |
| Suspicious PowerShell Parent Process | 1 | 0 | 0 |
| Wscript Shell Run In CommandLine | 1 | 0 | 0 |
| Abused Debug Privilege by Arbitrary Parent Processes | 1 | 0 | 0 |
| Cmd Launched with Hidden Start Flags to Suspicious Targets | 1 | 0 | 0 |
| CobaltStrike Service Installations - Security | 1 | 0 | 0 |
| Malicious PowerShell Commandlets - PoshModule | 1 | 0 | 0 |
| Potential CobaltStrike Service Installations - Registry | 1 | 0 | 0 |
| PowerShell Scripts Installed as Services - Security | 1 | 0 | 0 |
| PowerShell as a Service in Registry | 1 | 0 | 0 |
| SCM Database Handle Failure | 1 | 0 | 0 |
| Whoami.EXE Execution From Privileged Process | 1 | 0 | 0 |
| CurrentVersion Autorun Keys Modification | 1 | 0 | 0 |
| Suspicious PowerShell In Registry Run Keys | 1 | 0 | 0 |
| Copying Sensitive Files with Credential Data | 1 | 0 | 0 |
| Legitimate Application Writing Files In Uncommon Location | 1 | 0 | 0 |
| Potential SAM Database Dump | 1 | 0 | 0 |
| Suspicious Volume Shadow Copy VSS_PS.dll Load | 1 | 0 | 0 |
| Scheduled Task Creation Via Schtasks.EXE | 1 | 0 | 0 |
| Schtasks Creation Or Modification With SYSTEM Privileges | 1 | 0 | 0 |
| Suspicious Command Patterns In Scheduled Task Creation | 1 | 0 | 0 |
| Suspicious Schtasks Schedule Type With High Privileges | 1 | 0 | 0 |
| Bypass UAC Using DelegateExecute | 1 | 0 | 0 |
| Bypass UAC via Fodhelper.exe | 1 | 0 | 0 |
| HackTool - Empire PowerShell UAC Bypass | 1 | 0 | 0 |
| Removal of Potential COM Hijacking Registry Keys | 1 | 0 | 0 |
| Shell Open Registry Keys Manipulation | 1 | 0 | 0 |
| Suspicious PowerShell Invocations - Generic | 1 | 0 | 0 |
| Password Policy Discovery With Get-AdDefaultDomainPasswordPolicy | 0 | 1 | 1 |
| Potential WMI Lateral Movement WmiPrvSE Spawned PowerShell | 1 | 0 | 0 |
| WmiPrvSE Spawned A Process | 1 | 0 | 0 |

## Time and token use

The run averaged 6.3 seconds per alert. It used 1,252,790 input tokens and 159,789 output tokens.
