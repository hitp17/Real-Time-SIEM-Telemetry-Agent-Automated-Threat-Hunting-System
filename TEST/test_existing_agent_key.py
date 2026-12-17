import sys
from pathlib import Path

# Add project root directory (E:\AI-SOC-Analyst) to Python path
sys.path.append(str(Path(__file__).resolve().parent.parent))

from agent.authentication.api_key import Credentials



from agent.authentication.api_key import Credentials
from server.database.models.agent import Agent
from server.database.session import SessionLocal
from server.security.api_key import verify_api_key


def main():

    credentials = Credentials()

    print("=" * 60)
    print("API KEY VERIFICATION TEST")
    print("=" * 60)

    print(f"Agent ID: {credentials.agent_id}")
    print(f"Registered: {credentials.registered}")

    if not credentials.agent_id:
        print("ERROR: Agent ID is missing.")
        return

    if not credentials.api_key:
        print("ERROR: API key is missing.")
        return

    db = SessionLocal()

    try:

        agent = (
            db.query(Agent)
            .filter(
                Agent.agent_id == credentials.agent_id
            )
            .first()
        )

        if agent is None:

            print("ERROR: Agent not found in database.")
            return

        print("Agent found in database.")

        print(
            f"API key hash exists: "
            f"{bool(agent.api_key_hash)}"
        )

        if not agent.api_key_hash:

            print("ERROR: api_key_hash is empty.")
            return

        result = verify_api_key(
            credentials.api_key,
            agent.api_key_hash
        )

        print(
            f"API key verification: {result}"
        )

    finally:

        db.close()

    print("=" * 60)


if __name__ == "__main__":
    main()