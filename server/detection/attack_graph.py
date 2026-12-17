# server/detection/attack_graph.py
import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Complete Canonical Kill-Chain Order
CANONICAL_STAGES = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Command and Control",
]

STAGE_WEIGHTS = {
    "Initial Access": 10,
    "Execution": 15,
    "Persistence": 20,
    "Privilege Escalation": 20,
    "Defense Evasion": 25,
    "Credential Access": 20,
    "Discovery": 10,
    "Command and Control": 25,
}


class HostAttackGraph:
    """
    Maintains an in-memory temporal sliding window of MITRE tactics
    per host to detect sequential multi-stage attack paths in real time.
    """

    def __init__(self, window_minutes: int = 30):
        self.window = timedelta(minutes=window_minutes)
        self.nodes: Dict[str, deque] = defaultdict(deque)

    def _normalize_tactic(self, event_data: dict) -> Optional[str]:
        """Infers canonical kill-chain tactic from event metadata if mitre_tactic is absent."""
        tactic = event_data.get("mitre_tactic")
        if tactic and str(tactic).strip() and str(tactic).lower() != "none":
            return str(tactic).strip()

        eid = int(event_data.get("event_id") or 0)
        ev_type = str(event_data.get("event_type") or "").lower()

        if eid in (1100, 1102) or "clear" in ev_type:
            return "Defense Evasion"
        if eid in (4720, 4728) or "create" in ev_type and "account" in ev_type:
            return "Persistence"
        if eid in (4732, 4672) or "privilege" in ev_type:
            return "Privilege Escalation"
        if eid == 4625 or "failed" in ev_type or "brute" in ev_type:
            return "Credential Access"
        if eid in (1, 4688, 4103, 4104) or "process" in ev_type or "powershell" in ev_type:
            return "Execution"
        if eid == 4624:
            return "Initial Access"
        if eid in (3, 5156, 5157) or "network" in ev_type:
            return "Command and Control"
        if eid == 4798 or "discovery" in ev_type:
            return "Discovery"

        return None

    def add_event(self, host_key: str, event_data: dict):
        now = datetime.now(timezone.utc)
        cutoff = now - self.window
        host_timeline = self.nodes[host_key]

        # Evict events outside sliding correlation window
        while host_timeline and host_timeline[0]["timestamp"] < cutoff:
            host_timeline.popleft()

        tactic = self._normalize_tactic(event_data)
        if not tactic:
            return

        host_timeline.append({
            "event_id": event_data.get("event_id"),
            "event_type": event_data.get("event_type"),
            "tactic": tactic,
            "technique_id": event_data.get("mitre_technique_id") or "T1059",
            "technique_name": event_data.get("mitre_technique_name") or tactic,
            "severity": event_data.get("severity", "info"),
            "timestamp": now,
        })

    def evaluate_attack_chain(self, host_key: str) -> Optional[Dict[str, Any]]:
        timeline = list(self.nodes[host_key])
        if len(timeline) < 2:
            return None

        # Build chronological list of unique tactics observed
        observed_stages: List[str] = []
        for e in timeline:
            tac = e.get("tactic")
            if tac and (not observed_stages or observed_stages[-1] != tac):
                observed_stages.append(tac)

        # Exclude benign admin sequences (4624 -> 4672 only)
        unique_eids = {e["event_id"] for e in timeline}
        if unique_eids.issubset({4624, 4672}):
            return None

        # Dynamic Risk Scoring across stages
        unique_stages = set(observed_stages)
        risk_score = min(100, sum(STAGE_WEIGHTS.get(s, 10) for s in unique_stages))

        # Condition 1: 3 or more distinct chronological tactics (Comprehensive Multi-Stage Path)
        if len(unique_stages) >= 3:
            path_str = " -> ".join(observed_stages)
            logger.critical(f"[ATTACK GRAPH] Multi-stage attack chain confirmed on {host_key}: {path_str}")
            return {
                "kill_chain": "multi_stage_adversary_progression",
                "title": f"Attack Chain: Multi-Stage Intrusion Path ({len(unique_stages)} Tactics)",
                "severity": "critical" if risk_score >= 60 else "high",
                "mitre_tactic": observed_stages[-1],
                "mitre_technique_id": timeline[-1]["technique_id"],
                "mitre_technique_name": timeline[-1]["technique_name"],
                "risk_score": risk_score,
                "stages": observed_stages,
                "description": (
                    f"Corroborated chronological attack progression across {len(unique_stages)} stages: "
                    f"[{path_str}] on host '{host_key}'. Calculated Threat Risk Score: {risk_score}/100."
                ),
            }

        # Condition 2: High-Severity 2-Stage Chains (Credential Access -> Privilege Escalation)
        if "Credential Access" in observed_stages and "Privilege Escalation" in observed_stages:
            idx_cred = observed_stages.index("Credential Access")
            if "Privilege Escalation" in observed_stages[idx_cred:]:
                return {
                    "kill_chain": "credential_access_to_privilege_escalation",
                    "title": "Attack Chain: Credential Access leading to Privilege Escalation",
                    "severity": "critical",
                    "mitre_tactic": "Privilege Escalation",
                    "mitre_technique_id": "T1078.002",
                    "mitre_technique_name": "Valid Accounts: Elevated Session",
                    "risk_score": 75,
                    "stages": ["Credential Access", "Privilege Escalation"],
                    "description": (
                        f"Sequential attack pattern: Credential access brute-forcing was followed "
                        f"by privileged access elevation on host '{host_key}'."
                    ),
                }

        # Condition 3: Execution -> Persistence or Defense Evasion
        if "Execution" in observed_stages:
            idx_exec = observed_stages.index("Execution")
            post_exec = observed_stages[idx_exec:]
            if any(t in ("Defense Evasion", "Persistence") for t in post_exec):
                matched = [t for t in post_exec if t in ("Defense Evasion", "Persistence")]
                return {
                    "kill_chain": "execution_to_persistence_or_evasion",
                    "title": "Attack Chain: Execution with Persistence / Defense Evasion",
                    "severity": "critical",
                    "mitre_tactic": matched[-1],
                    "mitre_technique_id": "T1070.001" if matched[-1] == "Defense Evasion" else "T1098",
                    "mitre_technique_name": "Account Manipulation / Log Evasion",
                    "risk_score": 80,
                    "stages": ["Execution", matched[-1]],
                    "description": (
                        f"Host '{host_key}' showed execution followed immediately by "
                        f"{matched[-1]} modifications."
                    ),
                }

        return None


attack_graph_engine = HostAttackGraph(window_minutes=30)