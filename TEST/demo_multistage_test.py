import time
import requests
from datetime import datetime, timezone

BASE_URL = "http://127.0.0.1:8000/api/v1/ingest"
AGENT_ID = "AGT-25AC90A110"
HEADERS = {"Content-Type": "application/json", "X-Agent-ID": AGENT_ID}

stages = [
    (4624, "Security", "Initial Access: User logon Type 10", {"LogonType": 10, "TargetUserName": "svc_admin"}, "Initial Access", "T1078"),
    (4104, "Microsoft-Windows-PowerShell/Operational", "Execution: Encoded command executed via PowerShell", {"ScriptBlockText": "powershell.exe -enc SQBFAFgA"}, "Execution", "T1059.001"),
    (4720, "Security", "Persistence: Backdoor account 'backdoor_svc' created", {"TargetUserName": "backdoor_svc"}, "Persistence", "T1098"),
    (4732, "Security", "Privilege Escalation: 'backdoor_svc' added to local Administrators", {"TargetUserName": "backdoor_svc", "GroupName": "Administrators"}, "Privilege Escalation", "T1078"),
    (1102, "Security", "Defense Evasion: Security audit log purged", {"SubjectUserName": "backdoor_svc"}, "Defense Evasion", "T1070.001")
]

print("\nStarting Multi-Stage Attack Simulation...")
for eid, channel, raw, data, tactic, tid in stages:
    payload = {
        "events": [{
            "channel": channel,
            "event_id": eid,
            "record_id": int(time.time() * 1000) % 10000000,
            "source": "Microsoft-Windows-Security-Auditing",
            "computer": "Beast",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "raw_message": raw,
            "message_data": data,
            "mitre_tactic": tactic,
            "mitre_technique_id": tid,
            "mitre_technique_name": tactic
        }]
    }
    res = requests.post(BASE_URL, json=payload, headers=HEADERS)
    print(f"[*] Stage [{tactic}] Event {eid} sent -> HTTP {res.status_code}")
    time.sleep(1.2)

print("\nAll stages sent. Refresh http://127.0.0.1:8000/dashboard/dashboard.html to verify the live correlated attack progression.")