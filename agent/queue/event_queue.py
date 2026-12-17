import json
import logging
from pathlib import Path


logger = logging.getLogger(__name__)


class EventQueue:
    """
    Persistent local queue for security events.

    Events remain on disk until they are successfully
    processed by the server.

    Duplicate events are prevented using:
    channel + record_id
    """

    def __init__(self):
        self.file_path = (
            Path(__file__).parent / "pending_events.json"
        )

        self.events = self._load()

        # Build a set of existing event IDs for
        # fast duplicate detection.
        self.event_keys = {
            self._get_event_key(event)
            for event in self.events
            if self._get_event_key(event) is not None
        }

    def _get_event_key(
        self,
        event: dict,
    ) -> str | None:
        """
        Create a unique key for an event.

        Example:
        Security:2499700
        """

        channel = event.get("channel")
        record_id = event.get("record_id")

        if channel is None or record_id is None:
            return None

        return f"{channel}:{record_id}"

    def _load(self) -> list[dict]:
        """
        Load queued events from disk.
        """

        if not self.file_path.exists():
            return []

        try:

            with open(
                self.file_path,
                "r",
                encoding="utf-8",
            ) as file:

                data = json.load(file)

                if isinstance(data, list):
                    return data

                logger.warning(
                    "Queue file contains invalid data."
                )

                return []

        except (
            OSError,
            json.JSONDecodeError,
        ) as exc:

            logger.error(
                "Failed to load event queue: %s",
                exc,
            )

            return []

    def _save(self) -> None:
        """
        Save the queue to disk.
        """

        try:

            with open(
                self.file_path,
                "w",
                encoding="utf-8",
            ) as file:

                json.dump(
                    self.events,
                    file,
                    indent=4,
                )

        except OSError as exc:

            logger.error(
                "Failed to save event queue: %s",
                exc,
            )

    def add_events(
        self,
        events: list[dict],
    ) -> int:
        """
        Add new events to the persistent queue.

        Duplicate events are skipped.

        Returns:
            Number of events actually added.
        """

        if not events:
            return 0

        added_count = 0
        duplicate_count = 0

        for event in events:

            event_key = self._get_event_key(event)

            # Events without channel or record_id
            # cannot safely be deduplicated.
            if event_key is None:

                logger.warning(
                    "Skipping event without a valid "
                    "channel or record_id: %s",
                    event,
                )

                continue

            if event_key in self.event_keys:

                duplicate_count += 1

                continue

            self.events.append(event)

            self.event_keys.add(event_key)

            added_count += 1

        if added_count > 0:

            self._save()

        logger.info(
            "Added %s new event(s) to local queue. "
            "Duplicates skipped: %s. "
            "Queue size: %s",
            added_count,
            duplicate_count,
            len(self.events),
        )

        return added_count

    def get_events(
        self,
        limit: int = 50,
    ) -> list[dict]:
        """
        Return pending events from the queue.
        """

        return self.events[:limit]

    def remove_events(
        self,
        count: int,
    ) -> None:
        """
        Remove successfully processed events
        from the beginning of the queue.
        """

        if count <= 0:
            return

        removed_events = self.events[:count]

        self.events = self.events[count:]

        for event in removed_events:

            event_key = self._get_event_key(event)

            if event_key is not None:

                self.event_keys.discard(event_key)

        self._save()

        logger.info(
            "Removed %s event(s) from local queue. "
            "Remaining: %s",
            len(removed_events),
            len(self.events),
        )

    def size(self) -> int:
        """
        Return the number of pending events.
        """

        return len(self.events)

    def clear(self) -> None:
        """
        Clear all queued events.
        Useful for testing.
        """

        self.events = []
        self.event_keys = set()

        self._save()

        logger.warning(
            "Local event queue cleared."
        )

