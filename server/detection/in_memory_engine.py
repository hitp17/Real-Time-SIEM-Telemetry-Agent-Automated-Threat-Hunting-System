# server/detection/in_memory_engine.py
import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Canonical MITRE Kill-Chain Stage Progression
KILL_CHAIN_STAGES = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Impact",
]


class AttackGraphEngine:
    """
    In-memory graph tracking chronological tactics per host to detect
    complex multi-stage adversary campaigns across the MITRE ATT&CK matrix.
    """

    def __init__(self, window_minutes: int = 60):
        self.window_minutes = window_minutes
        # host_key -> deque of event payloads
        self.host_timelines: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))

    def record_event(self, host_key: str, event_data: Dict[str, Any]):
        tactic = event_data.get("mitre_tactic")
        ts = event_data.get("timestamp") or datetime.now(timezone.utc)

        if isinstance(ts, str):
            try:
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except Exception:
                ts = datetime.now(timezone.utc)

        payload = {
            "event_id": event_data.get("event_id"),
            "mitre_tactic": tactic,
            "mitre_technique_id": event_data.get("mitre_technique_id"),
            "mitre_technique_name": event_data.get("mitre_technique_name"),
            "severity": event_data.get("severity", "info"),
            "timestamp": ts,
            "context": event_data.get("context", {}),
        }

        self.host_timelines[host_key].append(payload)

    def evaluate_attack_chains(self, host_key: str) -> Optional[Dict[str, Any]]:
        timeline = list(self.host_timelines[host_key])
        if not timeline:
            return None

        now = timeline[-1]["timestamp"]
        cutoff = now - timedelta(minutes=self.window_minutes)

        # Filter events within the active correlation window having a valid MITRE tactic
        active_events = [e for e in timeline if e["timestamp"] >= cutoff and e.get("mitre_tactic")]

        observed_tactics = set(e["mitre_tactic"] for e in active_events)

        # ----------------------------------------------------
        # Safe Filter for Benign 4624 -> 4672
        # If the only tactics are Credential Access/Defense Evasion and Privilege Escalation
        # consisting solely of normal logon 4624 and 4672, DO NOT trigger a critical chain.
        # ----------------------------------------------------
        unique_eids = set(e["event_id"] for e in active_events)
        if unique_eids == {4624, 4672}:
            return None

        # ----------------------------------------------------
        # Multi-Stage Pattern 1: Persistence -> Privilege Escalation
        # ----------------------------------------------------
        if "Persistence" in observed_tactics and "Privilege Escalation" in observed_tactics:
            return {
                "pattern": "multi_stage_privilege_persistence_chain",
                "severity": "critical",
                "mitre_tactic": "Persistence",
                "mitre_technique_id": "T1098",
                "mitre_technique_name": "Account Manipulation",
                "description": (
                    f"Multi-Stage Attack Path on {host_key}: Adversary established Persistence "
                    f"followed by Privilege Escalation within {self.window_minutes}m."
                ),
            }

        # ----------------------------------------------------
        # Multi-Stage Pattern 2: Execution -> Defense Evasion (Evidence Tampering)
        # ----------------------------------------------------
        if "Execution" in observed_tactics and "Defense Evasion" in observed_tactics:
            return {
                "pattern": "multi_stage_execution_evasion_chain",
                "severity": "critical",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique_id": "T1070",
                "mitre_technique_name": "Indicator Removal",
                "description": (
                    f"Multi-Stage Attack Path on {host_key}: Script/Binary Execution observed "
                    f"alongside Defense Evasion tactics."
                ),
            }

        # ----------------------------------------------------
        # Multi-Stage Pattern 3: Advanced Persistent Threat (>= 3 Distinct MITRE Tactics)
        # ----------------------------------------------------
        if len(observed_tactics) >= 3:
            tactic_chain = " -> ".join(sorted(observed_tactics))
            return {
                "pattern": "advanced_persistent_threat_campaign",
                "severity": "critical",
                "mitre_tactic": list(observed_tactics)[-1],
                "mitre_technique_id": "T1059",
                "mitre_technique_name": "Multi-Stage Attack Path",
                "description": (
                    f"High-Confidence Campaign Detected on host {host_key}: Spans {len(observed_tactics)} "
                    f"distinct MITRE Tactics: [{tactic_chain}]."
                ),
            }

        return None


attack_graph = AttackGraphEngine()

