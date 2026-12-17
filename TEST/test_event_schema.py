from datetime import datetime, timezone

from server.schemas.event import (
    EventData,
    EventIngestRequest,
)


def main():

    event = EventData(
        channel="Security",
        event_id=4624,
        event_type=8,
        source="Microsoft-Windows-Security-Auditing",
        computer="TEST-PC",
        timestamp=datetime.now(timezone.utc),
        message_data=[
            "test event"
        ],
    )

    request = EventIngestRequest(
        events=[event]
    )

    print("=" * 60)
    print("EVENT SCHEMA TEST")
    print("=" * 60)

    print(
        f"Channel    : {event.channel}"
    )

    print(
        f"Event ID   : {event.event_id}"
    )

    print(
        f"Computer   : {event.computer}"
    )

    print(
        f"Timestamp  : {event.timestamp}"
    )

    print(
        f"Events     : {len(request.events)}"
    )

    print("=" * 60)
    print("Event schema validation successful.")
    print("=" * 60)


if __name__ == "__main__":
    main()