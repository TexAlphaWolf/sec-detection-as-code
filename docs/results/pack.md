# Rule pack

25 rules, 64 test events (each checked by this evaluator and by pySigma), 0 failed cases, 0 lint findings; 23 ATT&CK techniques.

| Rule | Techniques | Level | Tests |
|---|---|---|---|
| File downloaded with certutil | T1105 | high | 3 |
| LSASS memory opened for reading by an unexpected process | T1003.001 | high | 4 |
| LSASS dump through comsvcs.dll MiniDump | T1003.001 | critical | 3 |
| Locked credential stores copied with esentutl | T1003.002 T1003.003 | high | 3 |
| Active Directory database copied with ntdsutil | T1003.003 | high | 2 |
| Registry hives with credentials saved by reg.exe | T1003.002 | high | 4 |
| Directory replication requested by an account that is not a domain controller | T1003.006 | critical | 3 |
| Kerberos service ticket requested with RC4 encryption | T1558.003 | medium | 3 |
| Microsoft Defender protection turned off from PowerShell | T1685 | high | 3 |
| Security event log cleared | T1685.005 | high | 2 |
| Named pipe of a remote service execution tool | T1021.002 T1569.002 | medium | 2 |
| PowerShell started with an encoded command | T1059.001 | medium | 4 |
| Office application starts a shell or script host | T1204.002 T1566.001 | high | 3 |
| Process started on another computer through WMI | T1047 | medium | 2 |
| PowerShell downloads code and runs it in memory | T1059.001 T1105 | medium | 2 |
| Shadow copies or backup catalog deleted | T1490 | high | 3 |
| Logon with new credentials through seclogo (overpass-the-hash) | T1550.002 | medium | 2 |
| Service created with sc.exe | T1543.003 | medium | 2 |
| Scheduled task created from the command line | T1053.005 | low | 2 |
| Run key pointing to a user-writable folder or a script host | T1547.001 | medium | 2 |
| Account added to the local Administrators group | T1098 | medium | 2 |
| Service installed with a command shell or a user-writable path | T1543.003 T1569.002 | high | 2 |
| WMI event subscription created | T1546.003 | high | 2 |
| Thread started in another process by a script host or proxy binary | T1055 | high | 2 |
| Remote scriptlet run by regsvr32 | T1218.010 | high | 2 |
