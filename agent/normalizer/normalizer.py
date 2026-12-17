import logging

from agent.normalizer.schema import (
    NORMALIZED_EVENT_FIELDS,
)

logger = logging.getLogger(__name__)


class EventNormalizer:
    """
    Converts raw Windows events into a
    consistent SOC event format.
    """

    EVENT_TYPE_MAP = {
        4624: "successful_login",
        4625: "failed_login",
        4648: "explicit_credentials",
        4672: "special_privileges_assigned",
        1102: "security_log_cleared",
        4720: "user_created",
        4726: "user_deleted",
        4732: "group_member_added",
    }

    SEVERITY_MAP = {
        4624: "low",
        4625: "medium",
        4648: "medium",
        4672: "medium",
        1102: "high",
        4720: "medium",
        4726: "high",
        4732: "high",
    }

    def normalize(
        self,
        event: dict,
    ) -> dict:
        """
        Normalize one raw Windows event.
        """

        if not isinstance(event, dict):
            logger.warning("Cannot normalize non-dictionary event.")
            return {}

        event_id = event.get("event_id")

        normalized_event = {
            "channel": event.get(
                "channel",
                "unknown",
            ),
            "event_id": event_id,
            "record_id": event.get(
                "record_id",
            ),
            "event_type": self.EVENT_TYPE_MAP.get(
                event_id,
                "unknown",
            ),
            "source": event.get(
                "source",
                "unknown",
            ),
            "computer": event.get(
                "computer",
                "unknown",
            ),
            "timestamp": event.get(
                "timestamp",
            ),

            # Server requires message_data
            "message_data": event.get(
                "message_data",
                [],
            ),

            # Extra normalized SOC fields
            "severity": self.SEVERITY_MAP.get(
                event_id,
                "low",
            ),
            "username": "unknown",
            "domain": "unknown",
            "source_ip": None,
            "logon_type": None,
        }

        self._extract_event_fields(
            event,
            normalized_event,
        )

        return normalized_event

    def _extract_event_fields(
        self,
        event: dict,
        normalized_event: dict,
    ) -> None:
        """
        Extract fields according to Windows Event ID.
        """

        event_id = event.get("event_id")

        message_data = event.get(
            "message_data",
            [],
        )

        if not isinstance(message_data, list):
            message_data = []

        if event_id == 4624:
            self._extract_4624(
                message_data,
                normalized_event,
            )

        elif event_id == 4625:
            self._extract_4625(
                message_data,
                normalized_event,
            )

        elif event_id == 4672:
            self._extract_4672(
                message_data,
                normalized_event,
            )

    def _extract_4624(
        self,
        data: list,
        event: dict,
    ) -> None:
        """
        Extract fields from Event ID 4624.
        Successful logon.
        """

        if len(data) > 18:
            event["username"] = data[5]
            event["domain"] = data[6]
            event["logon_type"] = data[8]
            event["source_ip"] = data[18]

    def _extract_4625(
        self,
        data: list,
        event: dict,
    ) -> None:
        """
        Extract fields from Event ID 4625.
        Failed logon.
        """

        if len(data) > 19:
            event["username"] = data[5]
            event["domain"] = data[6]
            event["logon_type"] = data[10]
            event["source_ip"] = data[19]

    def _extract_4672(
        self,
        message_data: list,
        normalized_event: dict,
    ) -> None:
        """
        Extract fields from Event ID 4672.
        Special privileges assigned to new logon.
        """

        if len(message_data) >= 1:
            normalized_event["username"] = (
                message_data[1] if len(message_data) > 1 else "unknown"
            )

        if len(message_data) >= 3:
            normalized_event["domain"] = message_data[2]

    def print_events(
        self,
        events: list[dict],
    ) -> None:
        """
        Print normalized events in a readable format.
        """

        print("\n" + "=" * 70)
        print("          NORMALIZED WINDOWS SECURITY EVENTS")
        print("=" * 70)

        for number, event in enumerate(
            events,
            start=1,
        ):
            print(f"\nEVENT #{number}")
            print("-" * 70)
            print(f"Event ID     : {event.get('event_id')}")
            print(f"Event Type   : {event.get('event_type')}")
            print(f"Severity     : {event.get('severity')}")
            print(f"Channel      : {event.get('channel')}")
            print(f"Record ID    : {event.get('record_id')}")
            print(f"Timestamp    : {event.get('timestamp')}")
            print(f"Computer     : {event.get('computer')}")
            print(f"Source       : {event.get('source')}")

            print("\n[ USER INFORMATION ]")
            print(f"Username     : {event.get('username')}")
            print(f"Domain       : {event.get('domain')}")

            print("\n[ NETWORK / LOGON INFORMATION ]")
            print(f"Source IP    : {event.get('source_ip')}")
            print(f"Logon Type   : {event.get('logon_type')}")

            print("\n[ RAW DATA ]")
            print(
                f"Message Data : "
                f"{event.get('raw_event', {}).get('message_data', [])}"
            )

        print("\n" + "=" * 70)

    def normalize_many(
        self,
        events: list[dict],
    ) -> list[dict]:
        """
        Normalize multiple events.
        """

        normalized_events = []

        for event in events:
            normalized_event = self.normalize(event)

            if normalized_event:
                normalized_events.append(normalized_event)

        logger.info(
            "Normalized %s event(s).",
            len(normalized_events),
        )

        return normalized_events


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format=("%(asctime)s - %(levelname)s - %(message)s"),
    )

    normalizer = EventNormalizer()

    test_events = [
        {
            "channel": "Security",
            "event_id": 4624,
            "record_id": 1001,
            "source": "Microsoft-Windows-Security-Auditing",
            "computer": "Beast",
            "timestamp": "2026-08-15T13:30:00",
            "message_data": [
                "S-1-5-18",
                "BEAST$",
                "WORKGROUP",
                "0x3e7",
                "S-1-5-18",
                "Administrator",
                "BEAST",
                "0x123",
                "3",
                "NtLmSsp",
                "NTLM",
                "BEAST",
                "{00000000-0000-0000-0000-000000000000}",
                "-",
                "-",
                "0",
                "0x123",
                "C:\\Windows\\System32\\services.exe",
                "192.168.1.100",
            ],
        },
        {
            "channel": "Security",
            "event_id": 4672,
            "record_id": 1002,
            "source": "Microsoft-Windows-Security-Auditing",
            "computer": "Beast",
            "timestamp": "2026-08-15T13:31:00",
            "message_data": [
                "S-1-5-18",
                "SYSTEM",
                "NT AUTHORITY",
            ],
        },
    ]

    normalized_events = normalizer.normalize_many(test_events)

    normalizer.print_events(normalized_events)