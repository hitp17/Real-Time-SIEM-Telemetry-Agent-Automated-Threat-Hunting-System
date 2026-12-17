# server/services/rule_engine.py
import logging

logger = logging.getLogger(__name__)

def process_event(raw_event: dict, db=None) -> dict:
    """
    Evaluates incoming raw Windows log events, normalizes them, 
    and checks against MITRE ATT&CK rules.
    """
    event_id = raw_event.get("event_id")
    computer = raw_event.get("computer", "Unknown Host")
    
    # Simple rule correlation logic
    is_suspicious = False
    mitre_id = None
    mitre_name = None
    severity = "INFO"
    reason = "Normal system activity."

    if event_id == 4625:
        is_suspicious = True
        severity = "HIGH"
        mitre_id = "T1110"
        mitre_name = "Brute Force"
        reason = "Multiple failed logon attempts detected."
    elif event_id == 4688:
        raw_msg = str(raw_event.get("raw_message", "")).lower()
        if "powershell" in raw_msg or "cmd.exe" in raw_msg:
            is_suspicious = True
            severity = "MEDIUM"
            mitre_id = "T1059.001"
            mitre_name = "PowerShell Execution"
            reason = "Suspicious process execution spawned."
    elif event_id == 4672:
        is_suspicious = True
        severity = "CRITICAL"
        mitre_id = "T1068"
        mitre_name = "Privilege Escalation"
        reason = "Special privileges assigned to logon context."

    return {
        "event_id": event_id,
        "computer": computer,
        "is_suspicious": is_suspicious,
        "severity": severity,
        "mitre_technique_id": mitre_id,
        "mitre_technique_name": mitre_name,
        "analysis_reason": reason,
        "timestamp": raw_event.get("timestamp")
    }