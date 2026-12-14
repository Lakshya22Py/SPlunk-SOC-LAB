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
| `screenshots/` | Splunk results for each detection |

## Limitations
The data is a public set of attack samples, so the detections have not been tested against normal business activity. In a real environment they would need tuning to cut false positives, and the sample hosts do not represent a full network.
