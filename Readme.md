# Cisco Meraki Sentinel Connector

A Cisco Meraki Security Events connector written in the style of real Azure Sentinel
Function App connectors. Used to validate **CARE (Connector Automated Repair Engine)**
— a tool that detects API schema drift and automatically patches connector code.

---


## How It Mirrors Real Azure Sentinel Connectors

This connector is written in the exact same pattern as connectors in the
[Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) repo
(e.g. `Solutions/Box/Data Connectors/AzureFunctionBox/main.py`):

| Real Connector Pattern | This File |
|---|---|
| `azure.functions` timer trigger | `main(mytimer: func.TimerRequest)` |
| `StateManager` blob checkpoint | saves/restores `last_event_ts` |
| `AzureSentinelConnector` class | same import and flush pattern as Box |
| `logAnalyticsUri` regex validation | identical check |
| Paginated fetch with time guard | `get_events()` + `check_if_time_is_over()` |
| `event.get('fieldName')` extraction | `parse_event()` ← **CARE patches here** |

---

## CARE Patch Target

The `parse_event()` function in `meraki_connector.py` is where all API field
references live:

```python
def parse_event(event: dict) -> dict:
    return {
        'Timestamp_t':   event.get('ts'),
        'EventType_s':   event.get('eventType'),   # ← CARE patches this string
        'ClientName_s':  event.get('clientName'),
        'SrcIp_s':       event.get('srcIp'),
        ...
    }
```

When the API renames `eventType` → `event_type`, CARE:
1. Reads `baseline_schema.json` (v1 field names)
2. Calls the mock API to get v2 field names
3. Diffs v1 vs v2 — finds `eventType` removed, `event_type` added
4. Finds `event.get('eventType')` in `parse_event()`
5. Patches it to `event.get('event_type')`
6. Raises a PR on this repo.

---

## Source Data

Sample data sourced from the Azure Sentinel repo:
`Sample Data/CiscoMeraki-RestAPI.json`

**v1 Baseline response (what the connector was written against):**

```json
[
  {
    "ts": "2020-03-20T16:00:10.144989Z",
    "eventType": "File Scanned",
    "clientName": "COMPUTER-M-V78J",
    "clientMac": "10:dd:b1:eb:88:f8",
    "clientIp": "192.168.128.2",
    "srcIp": "192.168.128.2",
    "destIp": "119.192.233.48",
    "protocol": "http",
    "uri": "http://www.favorite-icons.com/program/FavoriteIconsUninstall.exe",
    "canonicalName": "PUA.Win.Dropper.Kraddare::1201",
    "destinationPort": 80,
    "fileHash": "3ec1b9a95fe62aa25fc959643a0f227b76d253094681934daaf628d3574b3463",
    "fileType": "MS_EXE",
    "fileSizeBytes": 193688,
    "disposition": "Malicious",
    "action": "Blocked"
  },
  {
    "ts": "2018-02-11T00:00:00.090210Z",
    "eventType": "IDS Alert",
    "deviceMac": "00:18:0a:01:02:03",
    "clientMac": "A1:B2:C3:D4:E5:F6",
    "srcIp": "1.2.3.4:34195",
    "destIp": "10.20.30.40:80",
    "protocol": "tcp/ip",
    "priority": "2",
    "classification": "4",
    "blocked": true,
    "message": "SERVER-WEBAPP JBoss JMX console access attempt",
    "signature": "1:21516:9",
    "sigSource": "",
    "ruleId": "meraki:intrusion/snort/GID/1/SID/26267"
  }
]
```

---

## Simulating Schema Drift (v2)

To trigger a drift detection, rename any field in `meraki_mock_api.py`.

**Example — rename `eventType` to `event_type`:**

```python
# In mock_api/meraki_mock_api.py
# Change in Pydantic model:
eventType: str   →   event_type: str

# Change in EVENTS_V1 (all records):
"eventType": "File Scanned"   →   "event_type": "File Scanned"
"eventType": "IDS Alert"      →   "event_type": "IDS Alert"
```

**Expected CARE behaviour after drift:**

| Field | v1 | v2 | CARE patch |
|---|---|---|---|
| `eventType` | ✅ present | ❌ removed | `event.get('eventType')` → `event.get('event_type')` |

---

## Running Locally

```bash
pip install -r requirements.txt

# Start mock API (v1 baseline)
uvicorn mock_api.meraki_mock_api:app --reload --port 8000

# Point connector at mock
export MERAKI_API_URL=http://localhost:8000
export AzureSentinelWorkspaceId=mock-workspace
export AzureSentinelSharedKey=mock-key
export MerakiApiKey=mock-meraki-key
export AzureWebJobsStorage=mock-storage
```

---

## Environment Variables

| Variable | Description |
|---|---|
| `MERAKI_API_URL` | Base URL of Meraki API (set to `http://localhost:8000` for mock) |
| `MerakiApiKey` | Cisco Meraki API key |
| `AzureSentinelWorkspaceId` | Azure Sentinel workspace ID |
| `AzureSentinelSharedKey` | Azure Sentinel shared key |
| `AzureWebJobsStorage` | Azure storage connection string for state manager |
| `logAnalyticsUri` | Optional — override Log Analytics endpoint |