# Detections

All searches run on `index=soc_lab` with the time range set to All time. Sysmon Event ID 1 = process created, 10 = process accessed, 13 = registry value set.

## 1. Suspicious PowerShell (T1059.001)

![Detection 1 results](Screenshots/detection-1.png)

```
index=soc_lab EventID=1 Image="*\\powershell.exe" (CommandLine="* -enc*" OR CommandLine="*-nop*" OR CommandLine="*hidden*" OR CommandLine="*DownloadString*")
| table _time Computer User ParentImage CommandLine
```
**Why:** attackers hide or encode commands. **Result:** 5 events. One was PowerShell started by the IIS worker process, which is investigated in [incident-01](incident-01.md). **Limits:** admin scripts also use these flags, so the parent process matters.

## 2. Scheduled task creation (T1053.005)

![Detection 2 results](Screenshots/detection-2.png)

```
index=soc_lab EventID=1 Image="*\\schtasks.exe" CommandLine="*/create*"
| table _time Computer User ParentImage CommandLine
```
**Why:** scheduled tasks give an attacker persistence. **Result:** 3 events, all suspicious: (a) a task named MSOFFICE_ run hourly to fetch a remote payload through mshta.exe; (b) a task running `svhost64.exe` every minute from a shadow copy ([incident-02](incident-02.md)); (c) a task created from `elevator.xml` by python.exe from a user's Temp folder. **Limits:** in a real network, software installers and admins create tasks too, so I would exclude known parents and task names.

## 3. Suspicious access to LSASS (T1003.001)

![Detection 3 results](Screenshots/detection-3.png)

```
index=soc_lab EventID=10 TargetImage="*\\lsass.exe" GrantedAccess IN ("0x001fffff","0x00001010","0x00001410","0x0000143a")
| where NOT SourceImage IN ("C:\\Windows\\System32\\services.exe","C:\\Windows\\system32\\services.exe")
| stats count by Computer SourceImage GrantedAccess
| sort - count
```
**Why:** credential dumping tools read LSASS memory. **Result:** the sample holds 26 LSASS access events from 5 hosts. After tuning, 20 events remain (13 rows after grouping), from tools such as procdump, mimikatz, PPLdump and Dumpert, plus rundll32.exe and PowerShell. **Tuning:** services.exe also reads LSASS with 0x1410 during normal operation, so it is excluded. **Limits:** security products also access LSASS, so a real environment needs an allow list.

## 4. Autostart registry keys (T1547.001)

![Detection 4 results](Screenshots/detection-4.png)

```
index=soc_lab EventID=13 TargetObject="*\\CurrentVersion\\Run*"
| table _time Computer Image TargetObject Details
```
**Why:** Run keys start a program at every logon. **Result:** 3 events, including one launching `rundll32.exe a.dll, DllMain` and one setting a Run value to `c:\windows\tasks\taskhost.exe`, a name that imitates a Windows file in an unusual folder. **Limits:** many legitimate programs write Run keys, so I would prioritise values pointing to Temp, Public or Tasks folders.

## 5. Event logs cleared (T1070.001)

![Detection 5 results](Screenshots/detection-5.png)

```
index=soc_lab ((EventID=1102 Channel="Security") OR (EventID=104 Channel="System"))
| table _time Computer EventID Channel
```
**Why:** attackers clear logs to hide their actions. **Result:** 23 events across 8 hosts. **Tuning:** my first version used only `EventID=1102 OR EventID=104` and returned 44 events. 21 of the extra hits were Event ID 104 from the Remote Desktop Services log, which is an unrelated event with the same number. Filtering on the Channel field removed them. **Limits:** admins clear logs sometimes, so each hit needs a check of who did it and why.
