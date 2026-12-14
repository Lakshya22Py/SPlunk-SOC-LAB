# Incident 01: Malicious PowerShell launched by IIS (public sample data)

| | |
|---|---|
| Host | IEWIN7 |
| First event | 2019-05-27 01:28:42 |
| Detection | #1 Suspicious PowerShell (T1059.001) |
| Verdict | **True positive** |
| Severity | **High** |

## What happened
1. `w3wp.exe` (the IIS web server process, running as `IIS APPPOOL\DefaultAppPool`) started `powershell.exe -nop -noni -enc ...`. A web server has little reason to do this.
2. I decoded the Base64 text (UTF-16LE) in CyberChef. The script reads two files from `C:\Windows\Temp`, decrypts them with an XOR key hardcoded in the script, runs the result in memory with `iex`, then deletes one of the files.
3. Seconds later PowerShell ran dozens of `appcmd.exe` commands. They listed the website folders and application pools, then requested each pool's `processmodel.username` and `processmodel.password`.
4. Some responses were configuration errors that mentioned insufficient permissions, so the password theft may not have succeeded.

![Incident 01 search results](Screenshots/incident-01.png)

## Why it is malicious
A web server process spawning encoded PowerShell, loading a hidden encrypted payload from Temp and then enumerating credentials is not normal IIS behaviour.

## Likely entry point
A web shell or a vulnerable web application. This is a hypothesis, as the sample has no web logs to confirm it.

## Investigation searches
```
index=soc_lab EventID=1 ParentImage="*\\w3wp.exe" Image="*\\powershell.exe"
index=soc_lab Computer="IEWIN7*" Image="*\\appcmd.exe" earliest="05/27/2019:01:28:00" latest="05/27/2019:01:34:00" | table _time ParentImage CommandLine | sort _time
```

## MITRE ATT&CK
T1059.001 PowerShell, T1027 Obfuscated files or information, T1070.004 File deletion, T1552 Unsecured credentials

## Recommended actions
Isolate the server, preserve the Temp files and IIS logs, look for a web shell in the website folders, reset application pool passwords and any account that may have used them, then review the site for the vulnerability.
