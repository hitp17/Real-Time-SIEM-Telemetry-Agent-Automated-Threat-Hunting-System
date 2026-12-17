import win32evtlog

from agent.event_logs.state.event_checkpoint import EventCheckpoint


MONITORED_EVENT_IDS = {
    4624,
    4625,
    4648,
    4672,
    1102,
    4720,
    4726,
    4732,
}


class WindowsEventCollector:
    """
    Collect monitored Windows Security events.
    """

    def __init__(self):
        self.channel = "Security"
        self.checkpoint = EventCheckpoint()

    def collect_all(
        self,
        max_events_per_channel: int = 50,
    ) -> list[dict]:
        """
        Collect new monitored events from all supported
        Windows event channels.

        Currently supports the Security channel.
        """

        return self.collect_security_events(
            limit=max_events_per_channel
        )

    def collect_security_events(
        self,
        limit: int = 50,
    ) -> list[dict]:

        last_record_id = (
            self.checkpoint.get_last_record_id(
                self.channel
            )
        )

        handle = win32evtlog.OpenEventLog(
            None,
            self.channel,
        )

        flags = (
            win32evtlog.EVENTLOG_BACKWARDS_READ
            | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )

        events = []

        try:
            while len(events) < limit:

                records = win32evtlog.ReadEventLog(
                    handle,
                    flags,
                    0,
                )

                if not records:
                    break

                for event in records:

                    event_id = (
                        event.EventID & 0xFFFF
                    )

                    record_id = event.RecordNumber

                    # Events are read newest -> oldest.
                    # Everything from the checkpoint backwards
                    # was already processed.
                    if record_id <= last_record_id:
                        return events

                    # Ignore unsupported event IDs.
                    if event_id not in MONITORED_EVENT_IDS:
                        continue

                    events.append({
                        "channel": self.channel,
                        "event_id": event_id,
                        "record_id": record_id,
                        "event_type": event.EventType,
                        "source": event.SourceName,
                        "computer": event.ComputerName,
                        "timestamp": event.TimeGenerated.isoformat(),
                        "message_data": [
                            str(item)
                            for item in event.StringInserts
                        ] if event.StringInserts else [],
                    })

                    if len(events) >= limit:
                        break

        finally:
            win32evtlog.CloseEventLog(handle)

        return events


if __name__ == "__main__":

    collector = WindowsEventCollector()

    events = collector.collect_all(
        max_events_per_channel=10
    )

    print(
        f"\nNew monitored events collected: "
        f"{len(events)}\n"
    )

    if not events:
        print("No new monitored events found.")
    else:
        for event in events:
            print(event)