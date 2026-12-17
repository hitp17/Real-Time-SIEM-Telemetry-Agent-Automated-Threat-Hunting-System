from server.database.models.security_event import SecurityEvent
from server.database.session import SessionLocal


EVENT_TYPE_MAP = {
    # Authentication
    4624: "successful_login",
    4625: "failed_login",

    # Privileges
    4672: "special_privileges_assigned",

    # Account Management
    4720: "account_created",
    4726: "account_deleted",

    # Security Group Changes
    4732: "security_group_modified",

    # Audit / Log Events
    1102: "audit_log_cleared",
}


def is_old_numeric_event_type(value):
    """
    Check whether event_type is an old numeric value.
    """

    if value is None:
        return False

    return str(value).strip().isdigit()


def fix_event_types():

    db = SessionLocal()

    updated_count = 0
    skipped_count = 0

    try:

        events = (
            db.query(SecurityEvent)
            .order_by(SecurityEvent.id)
            .all()
        )

        print(f"Checking {len(events)} security events...\n")

        for event in events:

            # Only fix old numeric event_type values
            if not is_old_numeric_event_type(event.event_type):
                continue

            # Find correct normalized type using Event ID
            new_event_type = EVENT_TYPE_MAP.get(
                event.event_id
            )

            # Unknown Event ID
            if new_event_type is None:

                skipped_count += 1

                print(
                    f"SKIPPED | "
                    f"Database ID={event.id} | "
                    f"Event ID={event.event_id} | "
                    f"Old Type={event.event_type}"
                )

                continue

            old_event_type = event.event_type

            # Update database object
            event.event_type = new_event_type

            updated_count += 1

            print(
                f"UPDATED | "
                f"Database ID={event.id} | "
                f"Event ID={event.event_id} | "
                f"{old_event_type} -> {new_event_type}"
            )

        # Save all changes
        db.commit()

        print("\n" + "=" * 60)
        print("EVENT TYPE FIX COMPLETED")
        print("=" * 60)
        print(f"Updated : {updated_count}")
        print(f"Skipped : {skipped_count}")

    except Exception as e:

        db.rollback()

        print(f"\nERROR: {e}")

        raise

    finally:

        db.close()


if __name__ == "__main__":
    fix_event_types()