from agent.event_logs.windows_event_collector import (
    WindowsEventCollector,
)


def main():

    print("=" * 70)
    print("WINDOWS EVENT LOG COLLECTION TEST")
    print("=" * 70)

    collector = WindowsEventCollector()

    events = collector.collect_all(
        max_events_per_channel=5
    )

    print(
        f"\nTotal events collected: {len(events)}"
    )

    print("\nSample events:")
    print("-" * 70)

    for event in events[:10]:

        print(
            f"Channel   : {event['channel']}"
        )

        print(
            f"Event ID  : {event['event_id']}"
        )

        print(
            f"Source    : {event['source']}"
        )

        print(
            f"Computer  : {event['computer']}"
        )

        print(
            f"Timestamp : {event['timestamp']}"
        )

        print("-" * 70)


if __name__ == "__main__":
    main()
    