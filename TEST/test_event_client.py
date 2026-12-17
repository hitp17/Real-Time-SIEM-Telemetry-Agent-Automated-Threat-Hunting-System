from datetime import datetime, timedelta, timezone
import requests

from agent.authentication.api_key import Credentials


BASE_URL = "http://127.0.0.1:8000"


def main():
    print("=" * 60)
    print("BRUTE FORCE EVENT CLIENT TEST")
    print("=" * 60)

    # Load existing API key
    credentials = Credentials()

    if not credentials.api_key:
        print("API key is missing.")
        print("Events sent: False")
        print("=" * 60)
        return

    # Current time
    now = datetime.now(timezone.utc)

    # Create 5 failed Windows logon events
    events = []
    base_record_id = int(now.timestamp() * 1000)

    for i in range(5):

        # All events are within the 5-minute detection window
        event_time = now - timedelta(seconds=4 - i)

        events.append(
            {
                "channel": "Security",
                "event_id": 4625,
                "record_id": int(now.timestamp() * 1000) + i,

                # API schema expects INTEGER
                "event_type": 0,

                "source": "Microsoft-Windows-Security-Auditing",
                "computer": "TEST-PC",
                "timestamp": event_time.isoformat(),

                # API schema expects LIST
                "message_data": [
                    "target_username=testuser",
                    "source_ip=192.168.1.100",
                    "test=Brute force detection test",
                ],
            }
        )

    # Request headers
    headers = {
        "Authorization": f"Bearer {credentials.api_key}",
        "Content-Type": "application/json",
    }

    payload = {
        "events": events
    }

    # Send events
    try:
        response = requests.post(
            f"{BASE_URL}/api/v1/agents/events",
            json=payload,
            headers=headers,
            timeout=15,
        )

        print(f"Status Code: {response.status_code}")

        if response.status_code == 200:
            print(f"Response: {response.json()}")
            print("Events sent: True")
        else:
            print(
                f"Event submission failed: "
                f"HTTP {response.status_code} - "
                f"{response.text}"
            )
            print("Events sent: False")

    except requests.RequestException as exc:
        print(f"Request failed: {exc}")
        print("Events sent: False")

    print("=" * 60)


if __name__ == "__main__":
    main()