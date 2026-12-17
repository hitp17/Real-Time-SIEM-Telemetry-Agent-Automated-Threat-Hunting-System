import secrets

from sqlalchemy import text

from server.database.session import SessionLocal
from server.security.api_key import hash_api_key


AGENT_ID = "AGT-8E5D4452D2"


def rotate():

    db = SessionLocal()

    try:

        # --------------------------------------------------
        # Generate a new secure API key
        # --------------------------------------------------

        api_key = secrets.token_urlsafe(48)

        # --------------------------------------------------
        # Hash the new API key
        # --------------------------------------------------

        api_key_hash = hash_api_key(api_key)

        # --------------------------------------------------
        # Update database
        # --------------------------------------------------

        result = db.execute(
            text(
                """
                UPDATE agents
                SET api_key_hash = :api_key_hash
                WHERE agent_id = :agent_id
                """
            ),
            {
                "agent_id": AGENT_ID,
                "api_key_hash": api_key_hash,
            },
        )

        if result.rowcount != 1:

            raise RuntimeError(
                f"Agent not found: {AGENT_ID}"
            )

        db.commit()

        print("=" * 60)
        print("API KEY ROTATION SUCCESSFUL")
        print("=" * 60)

        print(f"Agent ID: {AGENT_ID}")
        print()
        print("NEW API KEY:")
        print(api_key)
        print()
        print("IMPORTANT:")
        print("Save this key in the agent credentials file.")
        print("=" * 60)

    except Exception:

        db.rollback()

        raise

    finally:

        db.close()


if __name__ == "__main__":
    rotate()