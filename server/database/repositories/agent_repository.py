import uuid

from server.database.models.agent import Agent
from server.database.session import SessionLocal

from server.security.api_key import generate_api_key
from server.security.api_key import hash_api_key


class AgentRepository:

    @staticmethod
    def register(data):

        db = SessionLocal()

        try:

            # Generate the credential.
            api_key = generate_api_key()

            agent = Agent()

            # --------------------------------------------------
            # Agent Identity
            # --------------------------------------------------

            agent.agent_id = (
                "AGT-"
                + uuid.uuid4().hex[:10].upper()
            )

            # --------------------------------------------------
            # Store ONLY the hash
            # --------------------------------------------------

            agent.api_key_hash = hash_api_key(api_key)

            # --------------------------------------------------
            # Endpoint Identity
            # --------------------------------------------------

            agent.machine_guid = data.machine_guid

            agent.hostname = data.hostname

            agent.username = data.username

            # --------------------------------------------------
            # Operating System
            # --------------------------------------------------

            agent.os_name = data.os_name

            agent.os_version = data.os_version

            agent.os_release = data.os_release

            agent.architecture = data.architecture

            # --------------------------------------------------
            # Network
            # --------------------------------------------------

            agent.ip_address = data.ip_address

            agent.mac_address = data.mac_address

            # --------------------------------------------------
            # Hardware
            # --------------------------------------------------

            agent.cpu_count = data.cpu_count

            # --------------------------------------------------
            # Agent Software
            # --------------------------------------------------

            agent.agent_version = data.agent_version

            # --------------------------------------------------
            # Status
            # --------------------------------------------------

            agent.status = "Online"

            agent.is_active = True

            db.add(agent)

            db.commit()

            db.refresh(agent)

            # IMPORTANT:
            # Return the plaintext key ONLY once.
            return agent, api_key

        except Exception:

            db.rollback()

            raise

        finally:

            db.close()