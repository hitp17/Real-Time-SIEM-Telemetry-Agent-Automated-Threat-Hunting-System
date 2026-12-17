# Demo/demo_phase5_risk.py
import time
import requests
from datetime import datetime, timezone

BASE_URL = "http://127.0.0.1:8000/api/v1/ingest"
AGENT_ID = "AGT-25AC90A110"
HEADERS = {"Content-Type": "application/json", "X-Agent-ID": AGENT_ID}

def send_event(eid, desc, channel="Security", raw=""):
    payload = {
        "events": [{
            "channel": channel,
            "event_id": eid,
            "record_id": int(time.time() * 1000) % 10000000,
            "source": "Microsoft-Windows-Security-Auditing",
            "computer": "Beast",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "raw_message": raw or desc,
            "message_data": {"event_id": eid, "TargetUserName": "admin"}
        }]
    }
    r = requests.post(BASE_URL, json=payload, headers=HEADERS)
    print(f"[*] Sent {eid} [{desc}] -> HTTP {r.status_code}")

print("=== Phase 5 Dynamic Risk Escalation Test ===")

# Test 1: Single Failed Logon (Low Risk)
print("\n--- Test 1: Single 4625 Failed Logon ---")
send_event(4625, "Failed logon attempt for admin")
time.sleep(2)

# Test 2: Burst of Failed Logons (Dynamic Escalation)
print("\n--- Test 2: Injecting Burst of 4625 Failed Logons ---")
for i in range(1, 12):
    send_event(4625, f"Failed password attempt #{i}")
    time.sleep(0.3)

time.sleep(2)

# Test 3: Burst Followed by Successful Logon (4624)
print("\n--- Test 3: 4625 Burst Followed by 4624 Success ---")
send_event(4624, "Successful logon for admin after password spray")
time.sleep(2)

# Test 4: Elevation of Privilege (4672)
print("\n--- Test 4: 4672 Special Privilege Assigned ---")
send_event(4672, "Special administrative privileges assigned to admin")

print("\n[✓] Simulation completed. Open the dashboard to see the Host Threat Level and Risk Score dynamically escalate from LOW to CRITICAL.") 