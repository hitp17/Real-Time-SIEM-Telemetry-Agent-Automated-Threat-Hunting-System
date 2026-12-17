# server/services/ai_analyst.py
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import or_, desc

from server.database.models.alert import Alert
from server.database.models.incident import Incident
from server.database.models.security_event import SecurityEvent

logger = logging.getLogger(__name__)


class AISOCAnalyst:
    """
    Automated Tier-2 SOC Analyst Engine:
    - Synthesizes alert evidence into structured forensic narratives.
    - Generates step-by-step containment recommendations.
    - Parses natural language analyst questions into telemetry lookups.
    """

    # ========================================================
    # 31. AI ALERT EXPLANATION
    # ========================================================
    @staticmethod
    def explain_alert(db: Session, alert_id: int) -> Dict[str, Any]:
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if not alert:
            raise ValueError(f"Alert #{alert_id} not found.")

        # Find underlying security event evidence
        evidence_events = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.computer == alert.host,
                SecurityEvent.received_at >= alert.first_seen - timedelta(minutes=10),
                SecurityEvent.received_at <= alert.last_seen + timedelta(minutes=5),
            )
            .order_by(SecurityEvent.event_timestamp.desc())
            .limit(10)
            .all()
        )

        users = set()
        processes = set()
        ips = set()
        event_ids = []

        for ev in evidence_events:
            event_ids.append(ev.event_id)
            data = ev.message_data or {}
            
            # Extract forensic artifacts safely
            user = (
                data.get("TargetUserName")
                or data.get("user_name")
                or data.get("SubjectUserName")
            )
            if user and user not in ("-", "SYSTEM", ""):
                users.add(user)

            proc = data.get("process_name") or data.get("Image") or data.get("ProcessName")
            if proc:
                processes.add(proc.split("\\")[-1])

            ip = data.get("source_ip") or data.get("IpAddress")
            if ip and ip not in ("-", "127.0.0.1", "::1"):
                ips.add(ip)

        primary_user = list(users)[0] if users else "SYSTEM / Unspecified"
        primary_proc = list(processes)[0] if processes else "System Kernel / Non-Process"
        network_source = list(ips)[0] if ips else "Local Workstation Endpoint"

        explanation = {
            "alert_id": alert.id,
            "title": alert.title,
            "host": alert.host,
            "user": primary_user,
            "process": primary_proc,
            "source_ip": network_source,
            "mitre": {
                "tactic": alert.mitre_tactic or "Execution",
                "technique_id": alert.mitre_technique_id or "T1059",
                "technique_name": alert.mitre_technique_name or "Command and Scripting Interpreter",
            },
            "what_happened": f"A high-risk alert '{alert.title}' was triggered on endpoint node '{alert.host}'.",
            "why_suspicious": (
                f"The detection engine recorded {alert.occurrence_count or 1} occurrences matching "
                f"tactical pattern '{alert.mitre_technique_name or 'Anomalous Behavior'}'. "
                f"Risk calculation scored this event at {alert.risk_score}/100."
            ),
            "evidence_support": [
                f"Observed {len(evidence_events)} correlated log events including Event IDs: {list(set(event_ids))}",
                f"Target user account tied to the activity: {primary_user}",
                f"Executing binary/process involved: {primary_proc}",
                f"Detection Rule Description: {alert.description or 'Anomalous telemetry threshold breached.'}",
            ],
        }
        return explanation

    # ========================================================
    # 32 & 33. AI INCIDENT SUMMARY & RECOMMENDATIONS
    # ========================================================
    @staticmethod
    def investigate_incident(db: Session, incident_id: int) -> Dict[str, Any]:
        incident = db.query(Incident).filter(Incident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Incident #{incident_id} not found.")

        # Reconstruct event sequence
        events = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.computer == incident.host,
                SecurityEvent.event_timestamp >= incident.created_at - timedelta(minutes=20),
                SecurityEvent.event_timestamp <= incident.updated_at + timedelta(minutes=5),
            )
            .order_by(SecurityEvent.event_timestamp.asc())
            .all()
        )

        observed_sequence = []
        for ev in events:
            time_str = ev.event_timestamp.strftime("%H:%M:%S") if ev.event_timestamp else "--:--:--"
            observed_sequence.append(f"{time_str} → Event ID {ev.event_id} ({ev.event_type})")

        # Dynamic Evidence Assessment
        eids = [ev.event_id for ev in events]
        findings = []
        if 4625 in eids and 4624 in eids:
            findings.append("Brute force authentication sequence transitioning into valid session.")
        if 4672 in eids:
            findings.append("Immediate privilege escalation or administrative entitlement activation.")
        if 4720 in eids:
            findings.append("Local backdoor user account provisioned.")
        if 1102 in eids:
            findings.append("Security audit log wiped to hinder incident response.")

        assessment = " | ".join(findings) if findings else "Anomalous multi-stage telemetry patterns detected."

        # 33. Recommended Investigation Playbook
        recommendations = [
            f"1. Isolate endpoint node '{incident.host}' if lateral movement is suspected.",
            "2. Review security log history for newly added administrative accounts (Event 4720/4732).",
            "3. Examine PowerShell ScriptBlock logs (Event 4104) executed during the incident window.",
            "4. Verify whether the logon source was internal or external via firewall/Sysmon 3 telemetry.",
            "5. If credentials were confirmed compromised, force-reset passwords and invalidate active Kerberos tickets.",
        ]

        return {
            "incident_id": incident.id,
            "host": incident.host,
            "severity": incident.severity.upper(),
            "risk_score": incident.risk_score,
            "observed_chronology": observed_sequence[-8:],  # Latest 8 forensic steps
            "assessment": assessment,
            "mitre_attack_path": incident.attack_path or ["Credential Access", "Privilege Escalation", "Defense Evasion"],
            "recommendations": recommendations,
        }

    # ========================================================
    # 34. NATURAL-LANGUAGE SOC QUERY PARSER
    # ========================================================
    @staticmethod
    def process_nl_query(db: Session, query: str) -> Dict[str, Any]:
        q = query.strip().lower()
        now = datetime.now(timezone.utc)

        # Query Type 1: Suspicious activity from today
        if "suspicious" in q or "today" in q:
            today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
            events = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.is_suspicious == True, SecurityEvent.received_at >= today_start)
                .order_by(SecurityEvent.event_timestamp.desc())
                .limit(10)
                .all()
            )
            return {
                "query": query,
                "intent": "TODAY_SUSPICIOUS_ACTIVITY",
                "answer": f"Found {len(events)} suspicious event(s) logged today.",
                "data": [
                    {
                        "time": ev.event_timestamp.strftime("%H:%M:%S") if ev.event_timestamp else "",
                        "event_id": ev.event_id,
                        "type": ev.event_type,
                        "host": ev.computer,
                        "reason": ev.analysis_reason,
                    }
                    for ev in events
                ],
            }

        # Query Type 2: PowerShell activity
        if "powershell" in q:
            events = (
                db.query(SecurityEvent)
                .filter(
                    or_(
                        SecurityEvent.event_id.in_([4103, 4104]),
                        SecurityEvent.event_type.ilike("%powershell%"),
                        SecurityEvent.raw_message.ilike("%powershell%"),
                    )
                )
                .order_by(SecurityEvent.event_timestamp.desc())
                .limit(10)
                .all()
            )
            return {
                "query": query,
                "intent": "POWERSHELL_SEARCH",
                "answer": f"Retrieved {len(events)} recent PowerShell execution record(s).",
                "data": [
                    {
                        "time": ev.event_timestamp.strftime("%H:%M:%S") if ev.event_timestamp else "",
                        "event_id": ev.event_id,
                        "host": ev.computer,
                        "details": ev.analysis_reason or ev.raw_message,
                    }
                    for ev in events
                ],
            }

        # Query Type 3: Brute-Force Activity
        if "brute" in q or "failed login" in q or "4625" in q:
            events = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.event_id == 4625)
                .order_by(SecurityEvent.event_timestamp.desc())
                .limit(15)
                .all()
            )
            return {
                "query": query,
                "intent": "BRUTE_FORCE_ANALYSIS",
                "answer": f"Found {len(events)} failed logon attempt(s) matching brute-force vectors.",
                "data": [
                    {
                        "time": ev.event_timestamp.strftime("%H:%M:%S") if ev.event_timestamp else "",
                        "host": ev.computer,
                        "description": ev.analysis_reason,
                    }
                    for ev in events
                ],
            }

        # Query Type 4: Activity on specific host (e.g. Beast)
        if "beast" in q or "host" in q:
            events = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.computer.ilike("%Beast%"))
                .order_by(SecurityEvent.event_timestamp.desc())
                .limit(10)
                .all()
            )
            return {
                "query": query,
                "intent": "HOST_TELEMETRY",
                "answer": f"Extracted the latest {len(events)} event(s) recorded on host 'Beast'.",
                "data": [
                    {
                        "time": ev.event_timestamp.strftime("%H:%M:%S") if ev.event_timestamp else "",
                        "event_id": ev.event_id,
                        "severity": ev.severity,
                        "verdict": ev.analysis_reason,
                    }
                    for ev in events
                ],
            }

        # Default Fallback: Recent high-severity telemetry overview
        recent = (
            db.query(SecurityEvent)
            .order_by(SecurityEvent.event_timestamp.desc())
            .limit(5)
            .all()
        )
        return {
            "query": query,
            "intent": "GENERAL_SUMMARY",
            "answer": "Here is an overview of the latest system telemetry:",
            "data": [
                {
                    "time": ev.event_timestamp.strftime("%H:%M:%S") if ev.event_timestamp else "",
                    "event_id": ev.event_id,
                    "host": ev.computer,
                    "type": ev.event_type,
                }
                for ev in recent
            ],
        }


AIAnalystService = AISOCAnalyst
ai_analyst = AISOCAnalyst()