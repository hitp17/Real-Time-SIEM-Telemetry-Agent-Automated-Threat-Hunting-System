import time
import socket
import logging

import requests

from agent.authentication.api_key import Credentials


logger = logging.getLogger(__name__)


class HeartbeatClient:

    def __init__(
        self,
        server_url: str,
        interval: int = 30,
    ):
        self.server_url = server_url.rstrip("/")
        self.interval = interval

        self.credentials = Credentials()

    def get_hostname(self) -> str:
        return socket.gethostname()

    def get_ip_address(self) -> str:

        try:
            hostname = socket.gethostname()

            return socket.gethostbyname(
                hostname
            )

        except Exception:

            return "127.0.0.1"

    def send_heartbeat(self) -> bool:

        if not self.credentials.api_key:

            logger.error(
                "API key is missing."
            )

            return False

        headers = {
            "Authorization": (
                f"Bearer {self.credentials.api_key}"
            )
        }

        payload = {
            "hostname": self.get_hostname(),
            "ip_address": self.get_ip_address(),
            "status": "online",
        }

        try:

            response = requests.post(
                f"{self.server_url}/api/v1/agents/heartbeat",
                json=payload,
                headers=headers,
                timeout=10,
            )

            if response.status_code == 200:

                logger.info(
                    "Heartbeat successful: %s",
                    response.json(),
                )

                return True

            logger.error(
                "Heartbeat failed: HTTP %s",
                response.status_code,
            )

            return False

        except requests.RequestException as exc:

            logger.error(
                "Heartbeat connection error: %s",
                exc,
            )

            return False

    def run(self):

        logger.info(
            "Starting heartbeat client."
        )

        logger.info(
            "Heartbeat interval: %s seconds",
            self.interval,
        )

        while True:

            self.send_heartbeat()

            time.sleep(
                self.interval
            )
