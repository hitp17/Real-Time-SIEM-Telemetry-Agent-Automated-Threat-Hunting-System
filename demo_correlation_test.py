# demo_correlation_test.py
import time
import requests
from datetime import datetime, timezone

BASE_URL = "http://127.0.0.1:8000/api/v1/events/ingest"
AGENT_ID = "Beast"
HEADERS = {"Content-Type": "application/json", "X-Agent-ID": AGENT_ID}


def send_event(event_id, channel, raw_message, message_data):
    payload = {
        "events": [
            {
                "channel": channel,
                "event_id": event_id,
                "record_id": int(time.time() * 1000) % 10000000,
                "source": "Microsoft-Windows-Security-Auditing",
                "computer": AGENT_ID,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "raw_message": raw_message,
                "message_data": message_data,
            }
        ]
    }
    r = requests.post(BASE_URL, json=payload, headers=HEADERS)
    print(f"[*] Sent Event {event_id} - HTTP {r.status_code}")
    time.sleep(1.2)


def run_tests():
    print("\n=== TEST 1: Task 18 - Benign 4624 -> 4672 (Should NOT trigger Critical) ===")
    send_event(4624, "Security", "Successful Logon admin", {"TargetUserName": "admin"})
    send_event(4672, "Security", "Special Privileges Assigned admin", {"TargetUserName": "admin"})

    print("\n=== TEST 2: Task 17 - Persistence: 4720 -> 4732 (Backdoor Escalation) ===")
    send_event(4720, "Security", "A user account was created: evil_backdoor", {"TargetUserName": "evil_backdoor"})
    send_event(4732, "Security", "Member added to Administrators: evil_backdoor", {"TargetUserName": "evil_backdoor"})

    print("\n=== TEST 3: Task 19 - Defense Evasion: Suspicious Execution -> 1102 (Log Wipe) ===")
    send_event(4104, "Microsoft-Windows-PowerShell/Operational", "Invoke-Expression -EncodedCommand AAAA", {"ScriptBlockText": "IEX(New-Object Net.WebClient)"})
    send_event(1102, "Security", "The audit log was cleared by Administrator", {"SubjectUserName": "Administrator"})

    print("\n=== Complete! Check your Dashboard live at http://127.0.0.1:8000/dashboard/dashboard.html ===")


if __name__ == "__main__":
    run_tests()