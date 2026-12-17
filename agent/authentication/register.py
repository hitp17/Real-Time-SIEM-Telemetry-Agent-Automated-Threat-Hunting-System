import requests

from agent.authentication.api_key import Credentials
from agent.config import settings
from agent.system_info import SystemInfo


class RegisterAgent:

    def register(self):

        url = (
            settings.SERVER_URL
            + "/api/v1/agents/register"
        )

        # --------------------------------------------------
        # Collect Endpoint Information
        # --------------------------------------------------

        system_info = SystemInfo.collect()

        # --------------------------------------------------
        # Create Registration Payload
        # --------------------------------------------------

        payload = {
            "machine_guid": system_info["machine_guid"],

            "hostname": system_info["hostname"],

            "username": system_info["username"],

            "os_name": system_info["os_name"],

            "os_version": system_info["os_version"],

            "os_release": system_info["os_release"],

            "architecture": system_info["architecture"],

            "ip_address": system_info["ip_address"],

            "mac_address": system_info["mac_address"],

            "cpu_count": system_info["cpu_count"],

            "agent_version": settings.AGENT_VERSION
        }

        try:

            response = requests.post(
                url,
                json=payload,
                timeout=10
            )

            response.raise_for_status()

            data = response.json()

            # --------------------------------------------------
            # Save Credentials
            # --------------------------------------------------

            credentials = Credentials()

            credentials.agent_id = data["agent_id"]

            credentials.api_key = data["api_key"]

            credentials.registered = True

            credentials.save()

            print("Registration Successful")

            print(
                f"Agent ID: {data['agent_id']}"
            )

            return True

        except requests.RequestException as error:

            print(
                f"Registration failed: {error}"
            )

            return False