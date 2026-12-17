import logging
import requests

from agent.authentication.api_key import Credentials
from agent.event_logs.windows_event_collector import (
    WindowsEventCollector,
)
from agent.event_logs.state.event_checkpoint import (
    EventCheckpoint,
)
from agent.queue.event_queue import EventQueue
from agent.queue.retry_manager import RetryManager
from agent.normalizer.normalizer import EventNormalizer

logger = logging.getLogger(__name__)


class EventClient:
    """
    Collects Windows security events, stores them
    in a persistent local queue, and sends them
    to the AI SOC server.
    """

    def __init__(self, server_url: str):
        self.server_url = server_url.rstrip("/")
        self.credentials = Credentials()
        self.collector = WindowsEventCollector()
        self.queue = EventQueue()
        self.checkpoint = EventCheckpoint()
        self.normalizer = EventNormalizer()

        self.retry_manager = RetryManager(
            max_retries=5,
            initial_delay=2,
            max_delay=30,
        )

    def collect_events_to_queue(
        self,
        max_events_per_channel: int = 50,
    ) -> int:
        """
        Collect new Windows events and add them
        to the persistent local queue.
        """
        events = self.collector.collect_all(
            max_events_per_channel=max_events_per_channel
        )

        if not events:
            logger.info("No new Windows events collected.")
            return 0

        # Normalize raw events before storing them
        events = self.normalizer.normalize_many(events)

        logger.info("Normalized %s event(s).", len(events))

        self.queue.add_events(events)

        logger.info(
            "Collected %s event(s) and added them to the local queue.",
            len(events),
        )

        return len(events)

    def send_queued_events(
        self,
        batch_size: int = 50,
    ) -> bool:
        # ------------------------------------------
        # Check API key
        # ------------------------------------------
        if not self.credentials.api_key:
            logger.error("API key is missing. Cannot send events.")
            return False

        # ------------------------------------------
        # Get queued events
        # ------------------------------------------
        events = self.queue.get_events(limit=batch_size)

        if not events:
            logger.info("No pending events in local queue.")
            return True

        logger.info(
            "Sending %s queued event(s) to server...",
            len(events),
        )

        # Reset retry state before a new send cycle
        self.retry_manager.reset()

        # ------------------------------------------
        # Retry loop
        # ------------------------------------------
        while True:
            try:
                headers = {
                    "Authorization": f"Bearer {self.credentials.api_key}",
                    "Content-Type": "application/json",
                }

                payload = {"events": events}

                response = requests.post(
                    f"{self.server_url}/api/v1/agents/events",
                    json=payload,
                    headers=headers,
                    timeout=15,
                )

                if response.status_code == 200:
                    result = response.json()
                    received_count = int(result.get("received_count", 0))

                    if received_count > 0:
                        logger.info(
                            "Server successfully processed %s new event(s).",
                            received_count,
                        )
                    else:
                        logger.info(
                            "Server acknowledged batch (all events were skipped as duplicates)."
                        )

                    # Remove the batch from the local queue so it isn't re-sent
                    self.queue.remove_events(len(events))

                    # Update checkpoint using the highest record_id in the sent batch
                    if events:
                        newest_record_id = max(
                            event.get("record_id", 0) for event in events
                        )
                        if newest_record_id > 0:
                            self.checkpoint.update("Security", newest_record_id)
                            logger.info(
                                "Checkpoint updated to record ID: %s",
                                newest_record_id,
                            )

                    self.retry_manager.reset()
                    return True

                # HTTP failure Handling
                logger.error(
                    "Event submission failed: HTTP %s - %s",
                    response.status_code,
                    response.text,
                )

                if not self.retry_manager.wait_before_retry():
                    logger.error("Events remain safely in the local queue.")
                    return False

            # Connection failure
            except requests.RequestException as exc:
                logger.error(
                    "Event submission connection error: %s",
                    exc,
                )
                if not self.retry_manager.wait_before_retry():
                    logger.error("Events remain safely in the local queue.")
                    return False

            # Invalid response JSON / parsing
            except (ValueError, TypeError) as exc:
                logger.error(
                    "Invalid server response: %s",
                    exc,
                )
                if not self.retry_manager.wait_before_retry():
                    logger.error("Events remain safely in the local queue.")
                    return False

    def process_events(
        self,
        max_events_per_channel: int = 50,
        batch_size: int = 50,
    ) -> bool:
        """
        Run one complete event processing cycle.
        """
        self.collect_events_to_queue(
            max_events_per_channel=max_events_per_channel
        )

        return self.send_queued_events(batch_size=batch_size)


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

    client = EventClient(server_url="http://127.0.0.1:8000")

    success = client.process_events(
        max_events_per_channel=10,
        batch_size=10,
    )

    print(f"\nEvent processing successful: {success}")