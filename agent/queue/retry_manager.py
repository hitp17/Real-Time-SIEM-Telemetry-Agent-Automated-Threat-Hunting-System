import logging
import time


logger = logging.getLogger(__name__)


class RetryManager:
    """
    Manages retry attempts for failed operations.

    Uses exponential backoff to avoid continuously
    sending requests when the server is unavailable.
    """

    def __init__(
        self,
        max_retries: int = 5,
        initial_delay: int = 2,
        max_delay: int = 60,
    ):
        self.max_retries = max_retries
        self.initial_delay = initial_delay
        self.max_delay = max_delay

        self.retry_count = 0

    def can_retry(self) -> bool:
        """
        Check whether another retry is allowed.
        """

        return self.retry_count < self.max_retries

    def get_delay(self) -> int:
        """
        Calculate exponential backoff delay.

        Example:
        Retry 1 -> 2 seconds
        Retry 2 -> 4 seconds
        Retry 3 -> 8 seconds
        Retry 4 -> 16 seconds
        Retry 5 -> 32 seconds
        """

        delay = (
            self.initial_delay
            * (2 ** self.retry_count)
        )

        return min(delay, self.max_delay)

    def wait_before_retry(self) -> bool:
        """
        Wait before the next retry.

        Returns False when the maximum number
        of retries has been reached.
        """

        if not self.can_retry():

            logger.error(
                "Maximum retry limit reached: %s",
                self.max_retries,
            )

            return False

        delay = self.get_delay()

        self.retry_count += 1

        logger.warning(
            "Request failed. Retry %s/%s in %s seconds...",
            self.retry_count,
            self.max_retries,
            delay,
        )

        time.sleep(delay)

        return True

    def reset(self) -> None:
        """
        Reset retry counter after a successful operation.
        """

        if self.retry_count > 0:

            logger.info(
                "Retry counter reset after successful operation."
            )

        self.retry_count = 0

