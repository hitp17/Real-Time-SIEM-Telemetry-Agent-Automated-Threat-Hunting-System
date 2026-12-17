import uuid

# NEW / CORRECT
from server.database.models.agent import Agent  # or AGENTS, depending on what class/variable is exported
from server.database.repositories.agent_repository import AgentRepository


class AgentService:

    @staticmethod
    def register(data):

        agent_id = str(uuid.uuid4())
        return AgentRepository.register(data)
        AGENTS[agent_id] = {

            "hostname": data.hostname,

            "os_name": data.os_name,

            "os_version": data.os_version,

            "ip_address": data.ip_address,

            "mac_address": data.mac_address,

            "username": data.username,

            "agent_version": data.agent_version

        }

        return agent_id