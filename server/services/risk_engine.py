# server/services/risk_engine.py
import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Base risk per individual security event ID
EVENT_BASE_RISK: Dict[int, int] = {
    # Benign / Informational
    4624: 5,    # Successful Logon
    4634: 0,    # Logoff
    4688: 5,    # Process Creation
    1: 5,       # Sysmon Process Create
    3: 5,       # Sysmon Network Connect
    5156: 0,    # Firewall Allowed

    # Suspicious / Anomalous
    4625: 15,   # Single Failed Logon
    4672: 20,   # Special Privileges Assigned
    4798: 15,   # Reconnaissance / Group Enumeration
    4104: 25,   # PowerShell Script Block
    5157: 15,   # Firewall Blocked
    11: 20,     # Sysmon File Create (Executable/Script)

    # High-Risk / Attack Steps
    4720: 35,   # User Account Created
    4732: 40,   # Member Added to Local Admins
    1102: 50,   # Audit Log Cleared
    1100: 50,   # Event Log Service Shutdown
    5001: 50,   # Windows Defender Antivirus Disabled
    10: 45,     # Sysmon ProcessAccess (LSASS Dumping)
}

# Severity Score Boost
SEVERITY_WEIGHTS: Dict[str, int] = {
    "info": 0,
    "low": 5,
    "medium": 15,
    "high": 30,
    "critical": 50,
}

# MITRE ATT&CK Stage Multipliers
STAGE_SCORES: Dict[str, int] = {
    "Initial Access": 10,
    "Execution": 15,
    "Persistence": 20,
    "Privilege Escalation": 25,
    "Defense Evasion": 30,
    "Credential Access": 20,
    "Discovery": 10,
    "Command and Control": 25,
}

# Criticality multiplier by host name
HOST_CRITICALITY: Dict[str, float] = {
    "DomainController": 1.5,
    "PaymentServer": 1.4,
    "Beast": 1.0,  # Monitored primary workstation
}


class CentralRiskEngine:
    """
    Centralized risk-scoring and dynamic escalation engine.
    Maintains chronological rolling windows per host to escalate repeated 
    failures, burst events, and complex multi-event attack chains.
    """

    def __init__(self, window_minutes: int = 15):
        self.window = timedelta(minutes=window_minutes)
        # host -> deque of (timestamp, event_id, event_type)
        self.host_event_history: Dict[str, deque] = defaultdict(deque)

    def _clean_expired(self, host_key: str, now: datetime):
        cutoff = now - self.window
        history = self.host_event_history[host_key]
        while history and history[0]["timestamp"] < cutoff:
            history.popleft()

    def _calculate_frequency_and_chain_escalation(
        self, host_key: str, event_id: int, now: datetime
    ) -> Tuple[int, List[str]]:
        """
        Dynamically escalates risk for:
          1. Repeated events (e.g. 20x 4625 brute force)
          2. Sequential combinations (e.g. 4625 burst -> 4624 -> 4672 admin logon)
        """
        self._clean_expired(host_key, now)
        history = self.host_event_history[host_key]

        escalation_score = 0
        reasons = []

        recent_eids = [e["event_id"] for e in history]
        failed_logon_count = recent_eids.count(4625)

        # --------------------------------------------------------
        # Escalation Pattern 1: Repeated Activity / Bursts
        # --------------------------------------------------------
        if event_id == 4625:
            if failed_logon_count >= 20:
                escalation_score += 45
                reasons.append(f"Severe Brute-Force Burst (Count: {failed_logon_count + 1})")
            elif failed_logon_count >= 10:
                escalation_score += 30
                reasons.append(f"High Frequency Failed Logons (Count: {failed_logon_count + 1})")
            elif failed_logon_count >= 3:
                escalation_score += 15
                reasons.append(f"Repeated Failed Logons (Count: {failed_logon_count + 1})")

        # --------------------------------------------------------
        # Escalation Pattern 2: 4625 Burst + 4624 (Password Spray Success)
        # --------------------------------------------------------
        if event_id == 4624 and failed_logon_count >= 5:
            escalation_score += 40
            reasons.append(f"Brute-Force Compromise: Successful logon after {failed_logon_count} failed attempts")

        # --------------------------------------------------------
        # Escalation Pattern 3: 4625 Burst + 4624 + 4672 (Elevated Compromise)
        # --------------------------------------------------------
        if event_id == 4672 and failed_logon_count >= 3:
            escalation_score += 55
            reasons.append(f"Critical Account Takeover: Elevated administrative session following failed logon burst")

        # --------------------------------------------------------
        # Escalation Pattern 4: Account Creation (4720) + Group Escalation (4732)
        # --------------------------------------------------------
        if event_id == 4732 and 4720 in recent_eids:
            escalation_score += 45
            reasons.append("Backdoor Account Escalation: Newly provisioned user immediately added to local administrators")

        # --------------------------------------------------------
        # Escalation Pattern 5: Execution (1/4688) + Audit Purge (1102)
        # --------------------------------------------------------
        if event_id == 1102 and any(eid in recent_eids for eid in (1, 4688, 4104)):
            escalation_score += 50
            reasons.append("Anti-Forensic Defense Evasion: Audit log cleared immediately after script/process execution")

        return escalation_score, reasons

    def calculate_risk(
        self,
        event_dict: Dict[str, Any],
        host: str = "Beast"
    ) -> Dict[str, Any]:
        """
        Computes the final bounded risk score (0-100) and threat label.
        """
        now = datetime.now(timezone.utc)
        eid = int(event_dict.get("event_id") or 0)
        sev = str(event_dict.get("severity") or "info").lower()
        tactic = str(event_dict.get("mitre_tactic") or "").strip()

        # 1. Base Event Risk
        base_event_risk = EVENT_BASE_RISK.get(eid, 10)

        # 2. Severity Factor
        severity_risk = SEVERITY_WEIGHTS.get(sev, 0)

        # 3. MITRE ATT&CK Stage Factor
        stage_risk = STAGE_SCORES.get(tactic, 0)

        # 4. Dynamic Frequency and Attack Chain Escalation
        escalation_risk, escalation_reasons = self._calculate_frequency_and_chain_escalation(host, eid, now)

        # Record this event in the host's rolling history
        self.host_event_history[host].append({
            "event_id": eid,
            "event_type": event_dict.get("event_type"),
            "timestamp": now,
        })

        # 5. Host Importance Weight
        host_multiplier = HOST_CRITICALITY.get(host, 1.0)

        raw_score = (base_event_risk + severity_risk + stage_risk + escalation_risk) * host_multiplier
        final_score = int(min(100, max(0, round(raw_score))))

        # 6. Apply Defined Implementation Thresholds
        if final_score >= 80:
            threat_level = "CRITICAL"
        elif final_score >= 60:
            threat_level = "HIGH"
        elif final_score >= 30:
            threat_level = "MEDIUM"
        else:
            threat_level = "LOW"

        return {
            "risk_score": final_score,
            "threat_level": threat_level,
            "breakdown": {
                "base_event_risk": base_event_risk,
                "severity_risk": severity_risk,
                "mitre_stage_risk": stage_risk,
                "escalation_risk": escalation_risk,
                "host_multiplier": host_multiplier,
            },
            "escalation_reasons": escalation_reasons,
        }


risk_engine = CentralRiskEngine(window_minutes=15)