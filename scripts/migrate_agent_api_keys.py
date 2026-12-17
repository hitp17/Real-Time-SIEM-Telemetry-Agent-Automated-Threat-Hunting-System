from sqlalchemy import text

from server.database.session import SessionLocal
from server.security.api_key import hash_api_key


def migrate():

    db = SessionLocal()

    try:

        rows = db.execute(
            text(
                """
                SELECT id, agent_id, api_key
                FROM agents
                WHERE api_key IS NOT NULL
                  AND api_key_hash IS NULL
                """
            )
        ).fetchall()

        print(
            f"Agents requiring migration: {len(rows)}"
        )

        for row in rows:

            api_key_hash = hash_api_key(
                row.api_key
            )

            db.execute(
                text(
                    """
                    UPDATE agents
                    SET api_key_hash = :api_key_hash
                    WHERE id = :id
                    """
                ),
                {
                    "id": row.id,
                    "api_key_hash": api_key_hash,
                },
            )

            print(
                f"Migrated: {row.agent_id}"
            )

        db.commit()

        print("API-key migration completed.")

    except Exception:

        db.rollback()

        raise

    finally:

        db.close()


if __name__ == "__main__":
    migrate()