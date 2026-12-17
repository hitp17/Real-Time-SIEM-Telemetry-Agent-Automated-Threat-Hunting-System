import time
import requests
from datetime import datetime, timezone, timedelta

BASE_URL = "http://127.0.0.1:8000/api/v1"
HEADERS = {"Content-Type": "application/json", "X-Agent-ID": "AGT-25AC90A110"}

def emit_event(eid, desc, minutes_offset, raw=""):
    ts = (datetime.now(timezone.utc) + timedelta(minutes=minutes_offset)).isoformat()
    payload = {
        "events": [{
            "channel": "Security",
            "event_id": eid,
            "record_id": int(time.time() * 1000) % 10000000,
            "computer": "Beast",
            "source": "Microsoft-Windows-Security-Auditing",
            "timestamp": ts,
            "raw_message": raw or desc,
            "message_data": {"event_id": eid}
        }]
    }
    requests.post(f"{BASE_URL}/ingest", json=payload, headers=HEADERS)

print("=== Phase 7 Incident Correlation & Forensic Timeline Simulation ===")

# Ingest sequential stages
print("[*] Ingesting multi-stage intrusion sequence...")
emit_event(4625, "Failed logon attempt (Brute Force)", -5)
emit_event(4625, "Failed logon attempt (Brute Force)", -4)
emit_event(4624, "Successful logon with valid account", -3)
emit_event(4672, "Administrative special privileges assigned", -2)
emit_event(4720, "Backdoor account provisioned", -1)
emit_event(1102, "Security audit log wiped to evade detection", 0)

time.sleep(2)

# Query Incidents
res = requests.get(f"{BASE_URL}/incidents/").json()
if not res:
    print("[-] No incident created.")
    exit(1)

incident = res[0]
inc_id = incident["id"]

print(f"\n[+] Incident #{inc_id} Created Successfully:")
print(f"    Title: {incident['title']}")
print(f"    Host: {incident['host']}")
print(f"    Severity: {incident['severity'].upper()}")
print(f"    Risk Score: {incident['risk_score']}/100")

# 30. MITRE Attack Path
print(f"\n[+] 30. Correlated MITRE Attack Path:")
for step in incident["attack_path"]:
    print(f"    ↓ {step}")

# 29. Forensic Timeline
timeline_res = requests.get(f"{BASE_URL}/incidents/{inc_id}/timeline").json()
print(f"\n[+] 29. Forensic Incident Timeline Sequence:")
for item in timeline_res["timeline"]:
    print(f"    {item['timestamp']} → Event {item['event_id']} ({item['event_type']}) [{item['mitre_tactic']}]")