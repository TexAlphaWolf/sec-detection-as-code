# Rules against recorded attacks

dac 1.0.0. Data: Security-Datasets (OTRF) d9d40ef, Windows atomic. Rule sets: pack (/rules), sigmahq-r2026-07-01 (/in/sigma/rules/windows).

121 archives of host events, 121 with events, 817,024 events in all; 110 have ATT&CK metadata (54 techniques; 2 of them revoked since and compared as their ATT&CK 20.1 replacement: T1562.002 as T1685.001, T1562.004 as T1686). Read and evaluated in 3.6 min with 12 processes (3,811 events a second), every rule also run by pySigma's SQLite backend.

## Rule set: pack

| What | Value |
|---|---|
| Rules loaded | 25 (of 25 files) |
| With a Windows log source mapped here | 25 |
| With an ATT&CK technique | 25 |
| Events in the scope of at least one rule | 463,973 |
| Rules that fired at least once | 18 |
| Alerts (matched events) | 238 |
| Datasets with at least one alert | 63 |
| Recorded attacks detected by a rule of their technique | 22 of 110 (20.0%) |

Unmapped log sources: none.

Rules that fired, by level: critical 2, high 8, medium 7, low 1, informational 0.

### Detection by tactic folder

| Folder | Detected | Datasets |
|---|---|---|
| collection | 0 | 1 |
| credential_access | 10 | 21 |
| defense_evasion | 4 | 40 |
| discovery | 0 | 9 |
| execution | 0 | 4 |
| lateral_movement | 3 | 26 |
| persistence | 5 | 7 |
| privilege_escalation | 0 | 2 |

### Rules that fire in the most datasets

| Rule | Level | Datasets | Alerts |
|---|---|---|---|
| Security event log cleared | high | 27 | 27 |
| PowerShell downloads code and runs it in memory | medium | 14 | 15 |
| LSASS memory opened for reading by an unexpected process | high | 12 | 26 |
| PowerShell started with an encoded command | medium | 12 | 23 |
| Registry hives with credentials saved by reg.exe | high | 4 | 8 |
| WMI event subscription created | high | 3 | 8 |
| Scheduled task created from the command line | low | 3 | 6 |
| Run key pointing to a user-writable folder or a script host | medium | 3 | 3 |
| Thread started in another process by a script host or proxy binary | high | 2 | 89 |
| Directory replication requested by an account that is not a domain controller | critical | 2 | 6 |

pySigma converted 25 of 25 rules (refused 0). On the 93 rule-dataset pairs where either evaluator found something, both found the same events on 93 (238 matches here, 238 for pySigma).

### Datasets

| Dataset | Techniques | Events | Rules fired | Alerts | Detected by |
|---|---|---|---|---|---|
| MSF Record Mic | T1123 | 6,202 | 0 | 0 | - |
| Dumping NTDS.dit using NTDSutil | T1003.003 | 11,184 | 1 | 2 | Active Directory database copied with ntdsutil |
| Lsass Memory Dump via Syscalls | T1003.001 | 118 | 2 | 3 | LSASS memory opened for reading by an unexpected process |
| Psexec Reg LSA Secrets Dump | T1003.004 | 286 | 3 | 11 | - |
| SAM Copy via Esentutl VSS | T1003.002 | 915 | 1 | 1 | - |
| Covenant DCSync | T1003.006 | 869 | 1 | 3 | Directory replication requested by an account that is not a domain controller |
| Empire DCSync | T1003.006 | 8,465 | 1 | 3 | Directory replication requested by an account that is not a domain controller |
| Empire Mimikatz Backup Keys | T1003 | 7,887 | 0 | 0 | - |
| Empire Mimikatz Extract Kerberos Keys | T1003.004 | 13,199 | 0 | 0 | - |
| Empire Mimikatz LogonPasswords | T1003.001 | 6,026 | 1 | 1 | LSASS memory opened for reading by an unexpected process |
| Empire Mimikatz Lsadump LSA Patch | T1003.001 | 6,982 | 1 | 1 | LSASS memory opened for reading by an unexpected process |
| Empire Mimikatz SAM Extract Hashes | T1003.002 | 12,349 | 0 | 0 | - |
| Dumping NTDS.dit using NinjaCopy | T1003.003 | 13,969 | 2 | 3 | - |
| Empire Over-Pass-The-Hash | T1550.002 | 10,271 | 2 | 2 | Logon with new credentials through seclogo (overpass-the-hash) |
| Empire Powerdump Extract Hashes | T1003.002 | 1,182 | 1 | 1 | - |
| Empire Reg Dump SAM Hive | T1003.002 | 738 | 1 | 2 | Registry hives with credentials saved by reg.exe |
| Rubeus Elevated ASKTGT CreateNetOnly | T1003.003 | 3,590 | 1 | 1 | - |
| Rubeus Userland ASKTGT PTT | T1003.003 | 1,179 | 0 | 0 | - |
| UI Prompt For Credentials Function | T1056.002 | 163 | 1 | 1 | - |
| Lsass Memory Dump via Comsvcs.dll | T1003.001 | 184 | 3 | 5 | LSASS memory opened for reading by an unexpected process; LSASS dump through comsvcs.dll MiniDump |
| Windows Vault Web Credentials | T1055 | 120 | 1 | 1 | - |
| RDP TaskManager LSASS Dump | T1003.001 | 5,489 | 1 | 3 | LSASS memory opened for reading by an unexpected process |
| Disabling Windows Event Logging via Audit Policy Modification | T1562.002 | 13,645 | 0 | 0 | - |
| Bitsadmin Download Malicious File | T1197 | 424 | 1 | 1 | - |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 7,491 | 0 | 0 | - |
| Mshta Javascript GetObject Sct | T1218.005 | 1,151 | 1 | 1 | - |
| Mshta VBScript Execute PowerShell | T1218.005 | 1,127 | 1 | 1 | - |
| Netsh Open FW Proxy Ports | T1562.004 | 2,366 | 1 | 1 | - |
| Process Herpaderping Mimikatz | T1055 | 282 | 1 | 1 | - |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 12,704 | 0 | 0 | - |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 7,511 | 0 | 0 | - |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 16,010 | 0 | 0 | - |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 5,778 | 0 | 0 | - |
| Modifying Security Event Log File Path via Modification of Log Configuration | T1562.002 | 25,208 | 0 | 0 | - |
| Covenant ShellCmd InstallUtil | T1218.004 | 1,730 | 0 | 0 | - |
| Covenant Wuauclt CreateRemoteThread Execution | T1218 | 1,326 | 0 | 0 | - |
| Empire Invoke DLLInjection | T1055.001 | 12,200 | 1 | 1 | Thread started in another process by a script host or proxy binary |
| Empire Enable RDP | T1112 | 2,668 | 0 | 0 | - |
| Empire Regsvr32 Execution | T1218.010 | 2,390 | 3 | 5 | Remote scriptlet run by regsvr32 |
| Empire Invoke InternalMonologue | T1112 | 1,635 | 0 | 0 | - |
| Empire Powerview Add-DomainObjectAcl | T1222.001 | 9,002 | 0 | 0 | - |
| Empire PSInject | T1055.003 | 5,898 | 2 | 89 | Thread started in another process by a script host or proxy binary |
| Empire WDigest Downgrade | T1112 | 2,710 | 0 | 0 | - |
| Empire Remote WMIC Add User | T1047 | 12,278 | 1 | 2 | Process started on another computer through WMI |
| CMSTP Proxy Execution | T1218.003 | 1,166 | 1 | 1 | - |
| Control Panel Execution | T1218.002 | 1,291 | 1 | 1 | - |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 6,563 | 0 | 0 | - |
| HH Execution of Local Compiled HTML Payload | T1218.001 | 1,221 | 1 | 1 | - |
| Mavinject Process DLL Injection | T1055 | 509 | 1 | 1 | - |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 10,854 | 0 | 0 | - |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 24,252 | 0 | 0 | - |
| Mshta HTML Application (HTA) Execution | T1218.005 | 1,553 | 1 | 1 | - |
| Register-CimProvider Execute Dll | T1218 | 1,316 | 1 | 1 | - |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 8,285 | 0 | 0 | - |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 6,367 | 0 | 0 | - |
| PurpleSharp PE Injection CreateRemoteThread | T1055.002 | 692 | 1 | 1 | - |
| Disabling Process Command Line Logging via Registry Modification | T1562.002 | 8,705 | 0 | 0 | - |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 3,872 | 0 | 0 | - |
| Disabling Process Command Line Logging via Registry Modification | T1562.002 | 12,752 | 0 | 0 | - |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 4,923 | 0 | 0 | - |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 6,133 | 0 | 0 | - |
| WMIC Remote XSL Jscript Execution | T1220 | 1,364 | 1 | 1 | - |
| Internet Explorer Version Discovery | T1518 | 68 | 1 | 1 | - |
| Seatbelt Group User Discovery | T1012 | 451 | 1 | 1 | - |
| Covenant GetDomainGroup Domain Admins | T1069.002 | 619 | 0 | 0 | - |
| Empire Find Local Admin Access | T1069.001 | 4,570 | 0 | 0 | - |
| Empire Remote Get Session | T1049 | 5,047 | 0 | 0 | - |
| Empire Net Local Users | T1087.001 | 1,907 | 0 | 0 | - |
| Empire Net Local Administrators Group | T1069.001 | 884 | 0 | 0 | - |
| Empire Shell Net Domain Admins | T1069.002 | 1,749 | 0 | 0 | - |
| Empire Net Domain Users | T1087.002 | 633 | 0 | 0 | - |
| SharpView PCRE.NET | T1059 | 267 | 1 | 1 | - |
| Empire VBS Execution | T1059.005 | 2,067 | 2 | 3 | - |
| PowerShell HTTP Listener | T1059.001 | 110 | 1 | 1 | - |
| Python HTTP Server | T1059 | 2,395 | 1 | 1 | - |
| Export ADFS Database Configuration Remotely | T0000 | 285 | 0 | 0 | - |
| Covenant Remote File Copy | T1021.002 | 506 | 0 | 0 | - |
| DCOM ExecuteExcel4macro | T1021.003 | 8,121 | 0 | 0 | - |
| Covenant Remote DCOM Iertutil DLL Hijacking | T1021.003 | 37,814 | 0 | 0 | - |
| DCOM RegisterXLL | T1021.003 | 5,504 | 0 | 0 | - |
| Covenant PowerShell Remoting Command | T1021.006 | 4,284 | 1 | 9 | - |
| Covenant SC.exe Utility Query | T1021.002 | 629 | 0 | 0 | - |
| Covenant SharpSC Create | T1021.002 | 3,390 | 0 | 0 | - |
| Covenant SharpSC Query | T1021.002 | 349 | 0 | 0 | - |
| Covenant SharpSC Start | T1021.002 | 6,046 | 0 | 0 | - |
| Covenant SharpSC Stop Service | T1021.002 | 1,264 | 0 | 0 | - |
| Covenant SharpWMI Exec | T1047 | 2,343 | 0 | 0 | - |
| Covenant Remote WMI Eventing ActiveScriptEventConsumers | T1047 | 3,719 | 1 | 2 | - |
| Covenant Remote WMI Wbemcomn DLL Hijacking | T1047 | 8,947 | 1 | 1 | - |
| Empire Invoke DCOM ShellWindows | T1021.003 | 32,706 | 4 | 5 | - |
| Empire Invoke Execute MSBuild | T1047 | 4,559 | 2 | 3 | - |
| Empire Invoke PsExec | T1021 | 4,348 | 3 | 4 | - |
| Empire Invoke PSRemoting | T1021.006 | 2,744 | 2 | 3 | - |
| IKEEXT Remote Service DLL Hijack | T1574.001 | 6,349 | 0 | 0 | - |
| Empire Invoke SMBExec | T1021.002 | 7,504 | 4 | 5 | - |
| Empire Invoke WMI | T1047 | 6,383 | 2 | 3 | - |
| Empire Remote WMIC Add User | T1047 | 12,278 | 1 | 2 | Process started on another computer through WMI |
| Mimikatz Netlogon Unauthenticated NetrServerAuthenticate2 | T1210 | 790 | 0 | 0 | - |
| PurpleSharp Active Directory Playbook I | T1021.006 T1110.003 T1135 T1558.003 | 25,993 | 1 | 5 | Kerberos service ticket requested with RC4 encryption |
| Remote Scheduled Task Creation | T1053.005 | 1,041 | 1 | 2 | Scheduled task created from the command line |
| Remote Scheduled Task Modification | T1053.005 | 2,657 | 0 | 0 | - |
| Logon Scripts via UserInitMprLogonScript | T1037.001 | 122 | 1 | 1 | - |
| Empire Elevated Registry Run Keys | T1547.001 | 657 | 1 | 1 | Run key pointing to a user-writable folder or a script host |
| Empire Userland Registry Run Keys | T1547.001 | 40,569 | 4 | 5 | Run key pointing to a user-writable folder or a script host |
| Empire Elevated Scheduled Tasks | T1053.005 | 59,399 | 2 | 4 | Scheduled task created from the command line |
| Empire Userland Scheduled Tasks | T1053.005 | 1,297 | 1 | 2 | Scheduled task created from the command line |
| Empire Elevated WMI Eventing | T1546.003 | 79,896 | 4 | 9 | WMI event subscription created |
| Exchange ProxyLogon SSRF RCE Vuln POC | T1505.003 | 10,487 | 0 | 0 | - |
| Service Modification Fax | T1543.003 | 437 | 1 | 1 | - |
| Invoke BypassUAC FodHelper | T1548.002 | 4,139 | 2 | 3 | - |

## Rule set: sigmahq-r2026-07-01

| What | Value |
|---|---|
| Rules loaded | 2,403 (of 2,403 files) |
| With a Windows log source mapped here | 2,353 |
| With an ATT&CK technique | 2,155 |
| Events in the scope of at least one rule | 785,724 |
| Rules that fired at least once | 258 |
| Alerts (matched events) | 6,305 |
| Datasets with at least one alert | 115 |
| Recorded attacks detected by a rule of their technique | 67 of 110 (60.9%) |

Unmapped log sources: category 9, service 40, the logsource names neither a category nor a service 1.

Rules that fired, by level: critical 11, high 122, medium 89, low 30, informational 6.

### Detection by tactic folder

| Folder | Detected | Datasets |
|---|---|---|
| collection | 1 | 1 |
| credential_access | 15 | 21 |
| defense_evasion | 23 | 40 |
| discovery | 3 | 9 |
| execution | 1 | 4 |
| lateral_movement | 15 | 26 |
| persistence | 7 | 7 |
| privilege_escalation | 2 | 2 |

### Rules that fire in the most datasets

| Rule | Level | Datasets | Alerts |
|---|---|---|---|
| User Logoff Event | informational | 87 | 931 |
| Suspicious High IntegrityLevel Conhost Legacy Option | informational | 34 | 41 |
| New PowerShell Instance Created | informational | 30 | 43 |
| Security Eventlog Cleared | high | 26 | 26 |
| Important Windows Eventlog Cleared | high | 25 | 36 |
| Local Accounts Discovery | low | 21 | 49 |
| Non Interactive PowerShell Process Spawned | low | 19 | 43 |
| Alternate PowerShell Hosts - PowerShell Module | medium | 18 | 2,575 |
| PSScriptPolicyTest Creation By Uncommon Process | medium | 17 | 35 |
| Suspicious WSMAN Provider Image Loads | medium | 17 | 26 |

pySigma converted 2,353 of 2,403 rules (refused 0). On the 901 rule-dataset pairs where either evaluator found something, both found the same events on 901 (6,305 matches here, 6,305 for pySigma).

### Datasets

| Dataset | Techniques | Events | Rules fired | Alerts | Detected by |
|---|---|---|---|---|---|
| MSF Record Mic | T1123 | 6,202 | 5 | 27 | Processes Accessing the Microphone and Webcam |
| Dumping NTDS.dit using NTDSutil | T1003.003 | 11,184 | 12 | 259 | NTDS.DIT Created; Invocation of Active Directory Diagnostic Tool (ntdsutil.exe); Suspicious Process Patterns NTDS.DIT Exfil |
| Lsass Memory Dump via Syscalls | T1003.001 | 118 | 7 | 10 | Hacktool Execution - Imphash; Potentially Suspicious AccessMask Requested From LSASS; Potential Credential Dumping Activity Via LSASS |
| Psexec Reg LSA Secrets Dump | T1003.004 | 286 | 12 | 16 | Dumping of Sensitive Hives Via Reg.EXE |
| SAM Copy via Esentutl VSS | T1003.002 | 915 | 9 | 47 | Potential SAM Database Dump; Esentutl Volume Shadow Copy Service Keys; Copying Sensitive Files with Credential Data |
| Covenant DCSync | T1003.006 | 869 | 3 | 11 | Active Directory Replication from Non Machine Account; Mimikatz DC Sync |
| Empire DCSync | T1003.006 | 8,465 | 4 | 14 | Active Directory Replication from Non Machine Account; Mimikatz DC Sync |
| Empire Mimikatz Backup Keys | T1003 | 7,887 | 4 | 11 | DPAPI Domain Backup Key Extraction |
| Empire Mimikatz Extract Kerberos Keys | T1003.004 | 13,199 | 3 | 4 | - |
| Empire Mimikatz LogonPasswords | T1003.001 | 6,026 | 4 | 15 | Potentially Suspicious AccessMask Requested From LSASS; LSASS Access From Non System Account |
| Empire Mimikatz Lsadump LSA Patch | T1003.001 | 6,982 | 7 | 18 | Potentially Suspicious AccessMask Requested From LSASS; Potential Credential Dumping Activity Via LSASS; LSASS Access From Non System Account |
| Empire Mimikatz SAM Extract Hashes | T1003.002 | 12,349 | 4 | 17 | - |
| Dumping NTDS.dit using NinjaCopy | T1003.003 | 13,969 | 15 | 65 | - |
| Empire Over-Pass-The-Hash | T1550.002 | 10,271 | 12 | 182 | Successful Overpass the Hash Attempt; Pass the Hash Activity 2; Outgoing Logon with New Credentials |
| Empire Powerdump Extract Hashes | T1003.002 | 1,182 | 6 | 20 | - |
| Empire Reg Dump SAM Hive | T1003.002 | 738 | 2 | 3 | Dumping of Sensitive Hives Via Reg.EXE |
| Rubeus Elevated ASKTGT CreateNetOnly | T1003.003 | 3,590 | 10 | 17 | HackTool - Rubeus Execution |
| Rubeus Userland ASKTGT PTT | T1003.003 | 1,179 | 4 | 12 | HackTool - Rubeus Execution |
| UI Prompt For Credentials Function | T1056.002 | 163 | 2 | 2 | - |
| Lsass Memory Dump via Comsvcs.dll | T1003.001 | 184 | 9 | 15 | Potentially Suspicious AccessMask Requested From LSASS; Potential Credential Dumping Activity Via LSASS; Process Memory Dump Via Comsvcs.DLL |
| Windows Vault Web Credentials | T1055 | 120 | 1 | 1 | - |
| RDP TaskManager LSASS Dump | T1003.001 | 5,489 | 6 | 20 | Potential Credential Dumping Activity Via LSASS; LSASS Process Memory Dump Creation Via Taskmgr.EXE; LSASS Access From Non System Account |
| Disabling Windows Event Logging via Audit Policy Modification | T1562.002 | 13,645 | 8 | 103 | Audit Policy Tampering Via Auditpol; Windows Event Auditing Disabled; Important Windows Event Auditing Disabled |
| Bitsadmin Download Malicious File | T1197 | 424 | 6 | 11 | File Download Via Bitsadmin To A Suspicious Target Folder; File With Suspicious Extension Downloaded Via Bitsadmin; Suspicious Download From File-Sharing Website Via Bitsadmin |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 7,491 | 3 | 3 | - |
| Mshta Javascript GetObject Sct | T1218.005 | 1,151 | 7 | 21 | Legitimate Application Writing Files In Uncommon Location; Suspicious JavaScript Execution Via Mshta.EXE; Remotely Hosted HTA File Executed Via Mshta.EXE |
| Mshta VBScript Execute PowerShell | T1218.005 | 1,127 | 10 | 23 | Suspicious MSHTA Child Process; MSHTA Execution with Suspicious File Extensions |
| Netsh Open FW Proxy Ports | T1562.004 | 2,366 | 4 | 6 | Firewall Rule Deleted Via Netsh.EXE; New Firewall Rule Added Via Netsh.EXE |
| Process Herpaderping Mimikatz | T1055 | 282 | 3 | 4 | - |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 12,704 | 6 | 17 | - |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 7,511 | 5 | 6 | - |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 16,010 | 6 | 6 | Security Event Logging Disabled via MiniNt Registry Key - Registry Set; Disable Security Events Logging Adding Reg Key MiniNt |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 5,778 | 6 | 6 | Security Event Logging Disabled via MiniNt Registry Key - Process; Security Event Logging Disabled via MiniNt Registry Key - Registry Set; Disable Security Events Logging Adding Reg Key MiniNt |
| Modifying Security Event Log File Path via Modification of Log Configuration | T1562.002 | 25,208 | 6 | 7 | Potential EventLog File Location Tampering; EVTX Created In Uncommon Location; Suspicious Eventlog Clearing or Configuration Change Activity |
| Covenant ShellCmd InstallUtil | T1218.004 | 1,730 | 4 | 19 | - |
| Covenant Wuauclt CreateRemoteThread Execution | T1218 | 1,326 | 5 | 16 | Proxy Execution Via Wuauclt.EXE |
| Empire Invoke DLLInjection | T1055.001 | 12,200 | 12 | 464 | - |
| Empire Enable RDP | T1112 | 2,668 | 0 | 0 | - |
| Empire Regsvr32 Execution | T1218.010 | 2,390 | 15 | 25 | Potentially Suspicious Regsvr32 HTTP IP Pattern; Potentially Suspicious Child Process Of Regsvr32; Potentially Suspicious Regsvr32 HTTP/FTP Pattern |
| Empire Invoke InternalMonologue | T1112 | 1,635 | 4 | 88 | NetNTLM Downgrade Attack; NetNTLM Downgrade Attack - Registry |
| Empire Powerview Add-DomainObjectAcl | T1222.001 | 9,002 | 4 | 44 | - |
| Empire PSInject | T1055.003 | 5,898 | 11 | 201 | Remote Thread Creation In Uncommon Target Image; Network Connection Initiated Via Notepad.EXE |
| Empire WDigest Downgrade | T1112 | 2,710 | 0 | 0 | - |
| Empire Remote WMIC Add User | T1047 | 12,278 | 10 | 32 | Process Creation Attempt via Wmic.EXE; WMIC Remote Command Execution; WmiPrvSE Spawned A Process |
| CMSTP Proxy Execution | T1218.003 | 1,166 | 10 | 14 | CMSTP Execution Process Access; CMSTP UAC Bypass via COM Object Access; CMSTP Execution Registry Event |
| Control Panel Execution | T1218.002 | 1,291 | 7 | 9 | Control Panel Items |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 6,563 | 10 | 29 | - |
| HH Execution of Local Compiled HTML Payload | T1218.001 | 1,221 | 8 | 12 | Legitimate Application Writing Files In Uncommon Location; HTML Help HH.EXE Suspicious Child Process; HH.EXE Execution |
| Mavinject Process DLL Injection | T1055 | 509 | 7 | 9 | Mavinject Inject DLL Into Running Process; Remote Thread Creation In Uncommon Target Image; Uncommon Process Access Rights For Target Image |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 10,854 | 11 | 38 | - |
| Stopping Event Log Service after Stopping Depending Services | T1562.002 | 24,252 | 11 | 30 | - |
| Mshta HTML Application (HTA) Execution | T1218.005 | 1,553 | 12 | 25 | Suspicious MSHTA Child Process; Windows Shell/Scripting Processes Spawning Suspicious Programs |
| Register-CimProvider Execute Dll | T1218 | 1,316 | 5 | 10 | - |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 8,285 | 12 | 32 | Disable Security Events Logging Adding Reg Key MiniNt |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 6,367 | 11 | 31 | Disable Security Events Logging Adding Reg Key MiniNt |
| PurpleSharp PE Injection CreateRemoteThread | T1055.002 | 692 | 8 | 16 | - |
| Disabling Process Command Line Logging via Registry Modification | T1562.002 | 8,705 | 3 | 4 | - |
| Stopping Event Log Service via Modification of Start Up Type | T1562.002 | 3,872 | 2 | 2 | - |
| Disabling Process Command Line Logging via Registry Modification | T1562.002 | 12,752 | 2 | 4 | - |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 4,923 | 3 | 3 | Disable Security Events Logging Adding Reg Key MiniNt |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562.002 | 6,133 | 3 | 3 | Disable Security Events Logging Adding Reg Key MiniNt |
| WMIC Remote XSL Jscript Execution | T1220 | 1,364 | 4 | 7 | WMIC Loading Scripting Libraries; Potential Remote SquiblyTwo Technique Execution |
| Internet Explorer Version Discovery | T1518 | 68 | 3 | 4 | Detected Windows Software Discovery |
| Seatbelt Group User Discovery | T1012 | 451 | 2 | 3 | - |
| Covenant GetDomainGroup Domain Admins | T1069.002 | 619 | 2 | 3 | - |
| Empire Find Local Admin Access | T1069.001 | 4,570 | 4 | 77 | Malicious PowerShell Commandlets - PoshModule |
| Empire Remote Get Session | T1049 | 5,047 | 6 | 307 | - |
| Empire Net Local Users | T1087.001 | 1,907 | 2 | 7 | Local Accounts Discovery |
| Empire Net Local Administrators Group | T1069.001 | 884 | 2 | 8 | - |
| Empire Shell Net Domain Admins | T1069.002 | 1,749 | 3 | 16 | - |
| Empire Net Domain Users | T1087.002 | 633 | 2 | 6 | - |
| SharpView PCRE.NET | T1059 | 267 | 6 | 10 | PCRE.NET Package Temp Files; PCRE.NET Package Image Load |
| Empire VBS Execution | T1059.005 | 2,067 | 10 | 17 | - |
| PowerShell HTTP Listener | T1059.001 | 110 | 1 | 1 | - |
| Python HTTP Server | T1059 | 2,395 | 2 | 5 | - |
| Export ADFS Database Configuration Remotely | T0000 | 285 | 0 | 0 | - |
| Covenant Remote File Copy | T1021.002 | 506 | 2 | 3 | SMB Create Remote File Admin Share |
| DCOM ExecuteExcel4macro | T1021.003 | 8,121 | 5 | 21 | - |
| Covenant Remote DCOM Iertutil DLL Hijacking | T1021.003 | 37,814 | 17 | 45 | Potential DCOM InternetExplorer.Application DLL Hijack; DCOM InternetExplorer.Application Iertutil DLL Hijack - Security; Potential DCOM InternetExplorer.Application DLL Hijack - Image Load |
| DCOM RegisterXLL | T1021.003 | 5,504 | 6 | 202 | - |
| Covenant PowerShell Remoting Command | T1021.006 | 4,284 | 14 | 149 | Remote PowerShell Session Host Process (WinRM); Remote LSASS Process Access Through Windows Remote Management; Potential Remote PowerShell Session Initiated |
| Covenant SC.exe Utility Query | T1021.002 | 629 | 1 | 3 | - |
| Covenant SharpSC Create | T1021.002 | 3,390 | 1 | 16 | - |
| Covenant SharpSC Query | T1021.002 | 349 | 1 | 5 | - |
| Covenant SharpSC Start | T1021.002 | 6,046 | 8 | 200 | - |
| Covenant SharpSC Stop Service | T1021.002 | 1,264 | 3 | 9 | - |
| Covenant SharpWMI Exec | T1047 | 2,343 | 4 | 19 | WmiPrvSE Spawned A Process |
| Covenant Remote WMI Eventing ActiveScriptEventConsumers | T1047 | 3,719 | 6 | 33 | WMI Event Consumer Created Named Pipe |
| Covenant Remote WMI Wbemcomn DLL Hijacking | T1047 | 8,947 | 22 | 217 | Wmiprvse Wbemcomn DLL Hijack - File; Wmiprvse Wbemcomn DLL Hijack; WMIC Remote Command Execution |
| Empire Invoke DCOM ShellWindows | T1021.003 | 32,706 | 13 | 30 | - |
| Empire Invoke Execute MSBuild | T1047 | 4,559 | 18 | 40 | WmiPrvSE Spawned A Process |
| Empire Invoke PsExec | T1021 | 4,348 | 23 | 40 | CobaltStrike Service Installations - System; Potential CobaltStrike Service Installations - Registry; CobaltStrike Service Installations - Security |
| Empire Invoke PSRemoting | T1021.006 | 2,744 | 15 | 33 | Remote PowerShell Session Host Process (WinRM); Potential Remote PowerShell Session Initiated |
| IKEEXT Remote Service DLL Hijack | T1574.001 | 6,349 | 15 | 221 | Potential DLL Sideloading Of Non-Existent DLLs From System Folders; Creation Of Non-Existent System DLL |
| Empire Invoke SMBExec | T1021.002 | 7,504 | 23 | 44 | CobaltStrike Service Installations - System; Potential CobaltStrike Service Installations - Registry; CobaltStrike Service Installations - Security |
| Empire Invoke WMI | T1047 | 6,383 | 15 | 321 | Potential WMI Lateral Movement WmiPrvSE Spawned PowerShell; WmiPrvSE Spawned A Process |
| Empire Remote WMIC Add User | T1047 | 12,278 | 10 | 32 | Process Creation Attempt via Wmic.EXE; WMIC Remote Command Execution; WmiPrvSE Spawned A Process |
| Mimikatz Netlogon Unauthenticated NetrServerAuthenticate2 | T1210 | 790 | 3 | 10 | - |
| PurpleSharp Active Directory Playbook I | T1021.006 T1110.003 T1135 T1558.003 | 25,993 | 21 | 551 | Suspicious Kerberos RC4 Ticket Encryption; Remote PowerShell Session Host Process (WinRM); Potential Remote PowerShell Session Initiated |
| Remote Scheduled Task Creation | T1053.005 | 1,041 | 6 | 11 | Suspicious Schtasks Schedule Type With High Privileges; Schtasks Creation Or Modification With SYSTEM Privileges; Scheduled Task Creation Via Schtasks.EXE |
| Remote Scheduled Task Modification | T1053.005 | 2,657 | 4 | 5 | - |
| Logon Scripts via UserInitMprLogonScript | T1037.001 | 122 | 6 | 7 | Potential Persistence Via Logon Scripts - CommandLine; Potential Persistence Via Logon Scripts - Registry |
| Empire Elevated Registry Run Keys | T1547.001 | 657 | 3 | 7 | CurrentVersion Autorun Keys Modification; Suspicious PowerShell In Registry Run Keys |
| Empire Userland Registry Run Keys | T1547.001 | 40,569 | 35 | 293 | CurrentVersion Autorun Keys Modification; Suspicious PowerShell In Registry Run Keys |
| Empire Elevated Scheduled Tasks | T1053.005 | 59,399 | 27 | 295 | Suspicious Schtasks Schedule Type With High Privileges; Schtasks Creation Or Modification With SYSTEM Privileges; Scheduled Task Creation Via Schtasks.EXE |
| Empire Userland Scheduled Tasks | T1053.005 | 1,297 | 5 | 15 | Scheduled Task Creation Via Schtasks.EXE; Suspicious Command Patterns In Scheduled Task Creation |
| Empire Elevated WMI Eventing | T1546.003 | 79,896 | 35 | 379 | WMI Persistence - Command Line Event Consumer; WMI Persistence; WMI Event Subscription |
| Exchange ProxyLogon SSRF RCE Vuln POC | T1505.003 | 10,487 | 7 | 32 | Suspicious Process By Web Server Process |
| Service Modification Fax | T1543.003 | 437 | 8 | 14 | Suspicious Service Path Modification; Potential Persistence Attempt Via Existing Service Tampering |
| Invoke BypassUAC FodHelper | T1548.002 | 4,139 | 19 | 139 | Shell Open Registry Keys Manipulation; HackTool - Empire PowerShell UAC Bypass; Bypass UAC Using DelegateExecute |
