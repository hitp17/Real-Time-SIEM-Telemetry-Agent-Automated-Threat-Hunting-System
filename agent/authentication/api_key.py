import json
from pathlib import Path


class Credentials:

    def __init__(self):
        self.file_path = (
            Path(__file__).parent / "credentials.json"
        )

        self.load()

    def load(self):
        with open(self.file_path, "r", encoding="utf-8") as file:
            data = json.load(file)

        self.agent_id = data.get("agent_id", "")
        self.api_key = data.get("api_key", "")
        self.registered = data.get("registered", False)

    def save(self):

        data = {
            "agent_id": self.agent_id,
            "api_key": self.api_key,
            "registered": self.registered
        }

        with open(self.file_path, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=4)

    def is_registered(self):

        return self.registered