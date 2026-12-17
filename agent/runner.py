import logging
import time

from agent.event_logs.event_client import EventClient


SERVER_URL = "http://127.0.0.1:8000"

INTERVAL_SECONDS = 10


def main():
    logging.basicConfig(
        level=logging.INFO,
        format=(
            "%(asctime)s - "
            "%(levelname)s - "
            "%(message)s"
        ),
    )

    logger = logging.getLogger(__name__)

    logger.info(
        "Starting AI SOC Windows Event Agent..."
    )

    client = EventClient(
        server_url=SERVER_URL
    )

    try:
        while True:

            logger.info(
                "Checking for new Windows Security events..."
            )

            success = client.process_events(
                max_events_per_channel=50,
                batch_size=50,
            )

            if success:

                logger.info(
                    "Event processing cycle completed successfully."
                )

            else:

                logger.error(
                    "Event processing cycle failed."
                )

            logger.info(
                "Waiting %s seconds...",
                INTERVAL_SECONDS,
            )

            time.sleep(INTERVAL_SECONDS)

    except KeyboardInterrupt:

        logger.info(
            "AI SOC Windows Event Agent stopped by user."
        )


if __name__ == "__main__":
    main()