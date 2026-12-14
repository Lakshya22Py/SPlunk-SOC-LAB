# Incident 02: Payload run from a shadow copy and scheduled (public sample data)

| | |
|---|---|
| Host | IEWIN7 |
| Time | 2019-05-27 15:12:38 to 15:12:59 |
| Detection | #2 Scheduled task creation (T1053.005) |
| Verdict | **True positive** |
| Severity | **High** |

## What happened
All of this was started by `cmd.exe` processes whose parent was **`notepad.exe`**, a text editor that should never launch a command shell. That suggests code running inside the Notepad process.

| Time | Action |
|---|---|
| 15:12:38 | `whoami /groups` checks the user's privileges |
| 15:12:43 | `wmic` checks whether the Volume Shadow Copy service is running |
| 15:12:46 | Notepad writes `C:\Windows\Temp\svhost64.exe`. The name imitates `svchost.exe` |
| 15:12:47 | `wmic shadowcopy call create` creates a shadow copy of the C: drive |
| 15:12:48 | `vssadmin list shadows` confirms it |
| 15:12:54 | `wmic process call create` runs the file from `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\...`, a path inside the shadow copy |
| 15:12:59 | `schtasks /create /sc minute /mo 1` creates task `eyNQLDvUSuvVPg` to run it every minute |

![Incident 02 search results](Screenshots/incident-02.png)

## Why it is malicious
- A shell launched by Notepad.
- A fake system file name in Temp.
- Running the file from a shadow copy, a path that some security tools do not watch closely (likely the purpose, though the sample does not say).
- A random task name running every minute.

## Possible link to incident 01
Same host, same date, about 14 hours apart. The sample shows no direct link, so I treat them as possibly related.

## MITRE ATT&CK
T1036.005 Masquerading, T1047 WMI, T1053.005 Scheduled task, T1059.003 Windows command shell

## Recommended actions
Isolate the host, delete the scheduled task, remove the shadow copy and the file, capture memory and the Notepad process for analysis, find how Notepad was compromised, and check for the same task name on other hosts.

## Investigation search
```
index=soc_lab Computer="IEWIN7" earliest="05/27/2019:15:12:30" latest="05/27/2019:15:13:10" | table _time EventID ParentImage Image CommandLine TargetFilename | sort _time
```
