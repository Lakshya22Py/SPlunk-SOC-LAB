# Windows Attack Detection Lab (Splunk)

Detection engineering and incident investigation in Splunk Enterprise, using public Windows attack logs.

## Data
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) by sbousseaden: 4,633 events from Sysmon and Windows Security logs recorded while attack techniques were run in a lab. Loaded from `evtx_data.csv` into an index named `soc_lab`.

## Setup notes
- Source type `evtx_csv` (CSV) with `TIMESTAMP_FIELDS = SystemTime` and `MAX_DAYS_AGO = 10000`. Without these, Splunk stamped every event with the upload time and the 2019-2021 data was unusable for investigation.
- Search with the time range set to **All time**.

## Contents
| File | What it holds |
|---|---|
| [detections.md](detections.md) | Five SPL detections mapped to MITRE ATT&CK, with results and tuning notes |
| [incident-01.md](incident-01.md) | Encoded PowerShell launched by IIS |
| [incident-02.md](incident-02.md) | Payload run from a shadow copy, then scheduled for persistence |
| `screenshots/` | Splunk results for each detection and incident |

## Results
| Detection | Technique | Result in the sample |
|---|---|---|
| 1. Suspicious PowerShell | T1059.001 | 5 events |
| 2. Scheduled task creation | T1053.005 | 3 events |
| 3. LSASS access | T1003.001 | 20 events (after tuning) |
| 4. Autostart registry keys | T1547.001 | 3 events |
| 5. Event logs cleared | T1070.001 | 23 events |

![Detection 1: suspicious PowerShell](Screenshots/detection-1.png)

![Incident 01: PowerShell launched by IIS](Screenshots/incident-01.png)

The other screenshots are in [detections.md](detections.md) and the incident reports.

## Limitations
The data is a public set of attack samples, so the detections have not been tested against normal business activity. In a real environment they would need tuning to cut false positives, and the sample hosts do not represent a full network.
