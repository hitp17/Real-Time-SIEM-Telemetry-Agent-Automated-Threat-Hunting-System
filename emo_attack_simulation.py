import time
import uuid
import requests
from datetime import datetime, timezone

BASE_URL = "http://127.0.0.1:8000/api/v1"
EVENTS_ENDPOINT = f"{BASE_URL}/events/ingest"
AGENT_ID = "Beast"

HEADERS = {
    "Content-Type": "application/json",
    "X-Agent-ID": "Beast"
}

def generate_base_event(event_id: int, message_details: str):
    record_id = int(time.time() * 1000) % 10000000 + int(uuid.uuid4().int % 1000)
    return {
        "channel": "Security",
        "event_id": event_id,
        "record_id": record_id,
        "source": "Microsoft-Windows-Security-Auditing",
        "computer": "Beast",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "raw_message": message_details,
        "message_data": {"details": message_details}
    }

def run_simulation():
    print("=" * 60)
    print("DEMO ATTACK SCENARIO: Brute-Force to Account Compromise")
    print("=" * 60)

    events_to_send = [
        (4625, "Failed login attempt by user 'admin' #1"),
        (4625, "Failed login attempt by user 'admin' #2"),
        (4625, "Failed login attempt by user 'admin' #3"),
        (4625, "Failed login attempt by user 'admin' #4"),
        (4625, "Failed login attempt by user 'admin' #5"),
        (4624, "Successful logon by user 'admin' after repeated failures"),
    ]

    accepted_count = 0

    for event_id, msg in events_to_send:
        event = generate_base_event(event_id, msg)
        now_str = datetime.now().strftime("%H:%M:%S")

        try:
            # Send payload wrapped in {"events": [...]}
            response = requests.post(
                EVENTS_ENDPOINT,
                json={"events": [event]},
                headers=HEADERS,
                timeout=5
            )

            # Accept both 200 OK and 202 Accepted
            if response.status_code in (200, 202):
                accepted_count += 1
                print(f"[{now_str}] Sent Event ID {event_id} (Record: {event['record_id']}) -> Status: {response.status_code}")
                print(f"   └─ Response: {response.text}")
            else:
                print(f"[{now_str}] Failed Event ID {event_id} -> Status: {response.status_code}")
                print(f"   └─ Response: {response.text}")

        except Exception as e:
            print(f"[{now_str}] Connection error: {e}")

        time.sleep(1)

    print("=" * 60)
    print(f"Simulation complete: {accepted_count}/{len(events_to_send)} events accepted.")
    if accepted_count == len(events_to_send):
        print("Attack scenario executed successfully.")
    else:
        print("Attack simulation completed with errors.")
    print("=" * 60)

if __name__ == "__main__":
    run_simulation()