# scripts/backfill_mitre.py
from server.database.session import SessionLocal
from server.database.models.security_event import SecurityEvent
from server.detection.rule_engine import RuleEngine

def backfill():
    db = SessionLocal()
    try:
        events = db.query(SecurityEvent).filter(SecurityEvent.mitre_technique_id == None).all()
        print(f"Found {len(events)} events to update...")
        
        for ev in events:
            analysis = RuleEngine.analyze_event(ev.event_id)
            if analysis.get("mitre_technique_id"):
                ev.mitre_tactic = analysis.get("mitre_tactic")
                ev.mitre_technique_id = analysis.get("mitre_technique_id")
                ev.mitre_technique_name = analysis.get("mitre_technique_name")
        
        db.commit()
        print("Backfill complete!")
    except Exception as e:
        db.rollback()
        print(f"Error: {e}")
    finally:
        db.close()

if __name__ == "__main__":
    backfill()