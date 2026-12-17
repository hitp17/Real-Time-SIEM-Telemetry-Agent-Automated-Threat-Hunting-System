import logging

import requests

from agent.authentication.api_key import Credentials
from agent.system_info.collector import SystemInfoCollector


logger = logging.getLogger(__name__)


class SystemInfoClient:
    """
    Collects local system information and sends it
    to the AI SOC server.
    """

    def __init__(self, server_url: str):
        self.server_url = server_url.rstrip("/")
        self.credentials = Credentials()

    def send_system_info(self) -> bool:
        """
        Collect and send system information.
        """

        if not self.credentials.api_key:
            logger.error(
                "API key is missing. Cannot send system information."
            )
            return False

        # ---------------------------------------------
        # Collect real machine information
        # ---------------------------------------------

        system_info = SystemInfoCollector.collect()

        # ---------------------------------------------
        # Authentication
        # ---------------------------------------------

        headers = {
            "Authorization": (
                f"Bearer {self.credentials.api_key}"
            ),
            "Content-Type": "application/json",
        }

        # ---------------------------------------------
        # Send to SOC server
        # ---------------------------------------------

        try:

            response = requests.post(
                f"{self.server_url}/api/v1/agents/system-info",
                json=system_info,
                headers=headers,
                timeout=10,
            )

            if response.status_code == 200:

                logger.info(
                    "System information sent successfully."
                )

                return True

            logger.error(
                "System information failed: HTTP %s - %s",
                response.status_code,
                response.text,
            )

            return False

        except requests.RequestException as exc:

            logger.error(
                "System information connection error: %s",
                exc,
            )

            return False