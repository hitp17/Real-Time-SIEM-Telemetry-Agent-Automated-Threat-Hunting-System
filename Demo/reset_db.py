import os
import sys

# Ensure project root (E:\AI-SOC-Analyst) is in the Python search path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from sqlalchemy import text
from server.database.session import SessionLocal

def reset_soc_data():
    db = SessionLocal()
    
    # Tables to purge safely in sequence
    tables_to_truncate = [
        "alerts",
        "security_events",
        "investigations",
        "soar_executions",
        "soar_playbook_executions"
    ]

    print("[*] Purging historical attack alerts and telemetry events...")

    for table in tables_to_truncate:
        try:
            # Check if table exists before truncating to avoid transaction aborts
            check_stmt = text("""
                SELECT EXISTS (
                    SELECT FROM information_schema.tables 
                    WHERE table_schema = 'public' 
                    AND table_name = :tname
                );
            """)
            exists = db.execute(check_stmt, {"tname": table}).scalar()
            
            if exists:
                db.execute(text(f"TRUNCATE TABLE {table} CASCADE;"))
                db.commit()
                print(f"    [+] Cleared table: {table}")
        except Exception as e:
            db.rollback()
            print(f"    [-] Skipped table '{table}': {e}")

    # Reset agent status in a clean transaction
    try:
        db.execute(text("""
            UPDATE agents 
            SET status = 'online', 
                last_seen = NOW() 
            WHERE agent_id IN ('AGT-25AC90A110', 'Beast');
        """))
        db.commit()
        print("[+] Agent status reset to baseline 'online'.")
    except Exception as e:
        db.rollback()
        print(f"[-] Failed to update agent status: {e}")
    finally:
        db.close()

    print("\n[✓] Database reset complete. Dashboard metrics are now 0 and clean.")

if __name__ == "__main__":
    reset_soc_data()