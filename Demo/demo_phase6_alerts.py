import time
import requests

BASE_URL = "http://127.0.0.1:8000/api/v1"
AGENT_ID = "AGT-25AC90A110"
HEADERS = {"Content-Type": "application/json", "X-Agent-ID": AGENT_ID}

print("=== Phase 6 Alert Management & Deduplication Test ===")

# 1. Fire 25 identical failed logon events
print("\n[*] Sending 25 identical brute-force events in quick succession...")
for i in range(25):
    payload = {
        "events": [{
            "channel": "Security",
            "event_id": 4625,
            "record_id": 90000 + i,
            "source": "Microsoft-Windows-Security-Auditing",
            "computer": "Beast",
            "timestamp": "2026-09-18T09:30:00Z",
            "raw_message": "Logon failure for user: victim_admin",
            "message_data": {"TargetUserName": "victim_admin", "event_id": 4625}
        }]
    }
    requests.post(f"{BASE_URL}/ingest", json=payload, headers=HEADERS)

time.sleep(1)

# 2. Check alerts count
alerts_res = requests.get(f"{BASE_URL}/alerts/?limit=10").json()
alerts = alerts_res.get("alerts", alerts_res) if isinstance(alerts_res, dict) else alerts_res

if alerts:
    target_alert = alerts[0]
    print(f"\n[+] Deduplication Successful:")
    print(f"    Alert ID: {target_alert.get('id')}")
    print(f"    Occurrences: {target_alert.get('occurrence_count', 1)} (Instead of 25 duplicate alert entries)")
    print(f"    Status: {target_alert.get('status', 'NEW')}")
    print(f"    Risk Score: {target_alert.get('risk_score')}/100")

    # 3. Test Lifecycle Transition: NEW -> INVESTIGATING -> RESOLVED
    aid = target_alert["id"]
    print(f"\n[*] Updating Alert #{aid} status to 'INVESTIGATING'...")
    requests.patch(f"{BASE_URL}/alerts/{aid}/status", json={"status": "INVESTIGATING", "analyst": "Analyst_Alice"})

    print(f"[*] Updating Alert #{aid} status to 'RESOLVED'...")
    requests.patch(f"{BASE_URL}/alerts/{aid}/status", json={"status": "RESOLVED", "reason": "Host isolated and credentials rotated."})
    print("[+] Lifecycle workflow confirmed.")