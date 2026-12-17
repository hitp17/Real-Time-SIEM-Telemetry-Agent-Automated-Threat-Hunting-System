import json
import logging
from pathlib import Path


logger = logging.getLogger(__name__)


class EventCheckpoint:
    """
    Stores the last processed Windows Event Log
    record ID for each channel.
    """

    def __init__(self):
        self.file_path = (
            Path(__file__).parent / "event_checkpoint.json"
        )

        self.checkpoints = self._load()

    def _load(self) -> dict:
        """
        Load saved checkpoints from disk.
        """

        if not self.file_path.exists():

            return {}

        try:

            with open(
                self.file_path,
                "r",
                encoding="utf-8",
            ) as file:

                data = json.load(file)

                if isinstance(data, dict):
                    return data

                return {}

        except (
            OSError,
            json.JSONDecodeError,
        ) as exc:

            logger.error(
                "Failed to load event checkpoints: %s",
                exc,
            )

            return {}

    def get_last_record_id(
        self,
        channel: str,
    ) -> int:
        """
        Return the last processed record ID
        for a channel.
        """

        return int(
            self.checkpoints.get(channel, 0)
        )

    def update(
        self,
        channel: str,
        record_id: int,
    ) -> None:
        """
        Save the newest processed record ID
        for a channel.
        """

        current_record_id = (
            self.get_last_record_id(channel)
        )

        if record_id <= current_record_id:

            return

        self.checkpoints[channel] = record_id

        self._save()

    def _save(self) -> None:
        """
        Save checkpoints to disk.
        """

        try:

            with open(
                self.file_path,
                "w",
                encoding="utf-8",
            ) as file:

                json.dump(
                    self.checkpoints,
                    file,
                    indent=4,
                )

        except OSError as exc:

            logger.error(
                "Failed to save event checkpoints: %s",
                exc,
            )

    def reset(self) -> None:
        """
        Reset all checkpoints.
        Useful for testing.
        """

        self.checkpoints = {}

        self._save()