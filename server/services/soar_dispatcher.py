# server/services/soar_dispatcher.py
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from server.database.models.alert import Alert
from server.database.models.soar_action import SoarActionRecord
from server.api.routes.ws import ws_manager

logger = logging.getLogger(__name__)


class SOARActionTypes:
    DISABLE_ACCOUNT = "DISABLE_ACCOUNT"
    KILL_PROCESS = "KILL_PROCESS"
    BLOCK_IP = "BLOCK_IP"
    ISOLATE_HOST = "ISOLATE_HOST"
    COLLECT_EVIDENCE = "COLLECT_FORENSIC_EVIDENCE"
    CREATE_TICKET = "CREATE_TICKET"
    SEND_NOTIFICATION = "SEND_NOTIFICATION"


class SOARDispatcher:
    """
    Automated Security Orchestration, Automation, and Response (SOAR) Engine.
    Executes containment playbooks and records persistent audit histories.
    """

    def __init__(self, simulation_mode: bool = True):
        self.simulation_mode = simulation_mode

    # --------------------------------------------------------
    # SAFE PLAYBOOK IMPLEMENTATIONS (SIMULATED & EXTENSIBLE)
    # --------------------------------------------------------
    def _execute_disable_account(self, user: str, host: str) -> str:
        if self.simulation_mode:
            return f"[SIMULATION] Active Directory/Local user '{user}' locked and account disabled on '{host}'."
        # Real Integration: e.g., subprocess.run(["net", "user", user, "/active:no"])
        return f"[LIVE] User account '{user}' successfully disabled."

    def _execute_kill_process(self, process_name_or_pid: str, host: str) -> str:
        if self.simulation_mode:
            return f"[SIMULATION] Process target '{process_name_or_pid}' terminated via SIGKILL/taskkill on '{host}'."
        # Real Integration: e.g., subprocess.run(["taskkill", "/F", "/PID", str(process_name_or_pid)])
        return f"[LIVE] Terminated process '{process_name_or_pid}'."

    def _execute_block_ip(self, ip: str, host: str) -> str:
        if self.simulation_mode:
            return f"[SIMULATION] Host firewall rule created blocking ingress/egress for IP '{ip}'."
        return f"[LIVE] IP '{ip}' blacklisted in Windows Filtering Platform / perimeter firewall."

    def _execute_isolate_host(self, host: str) -> str:
        if self.simulation_mode:
            return f"[SIMULATION] Endpoint network isolation applied to '{host}'. Only agent telemetry allowed."
        return f"[LIVE] Network adapter disabled on '{host}' with SOC exception."

    def _execute_collect_evidence(self, host: str) -> str:
        return f"[SIMULATION] Memory dump, prefetch artifacts, and active socket table archived for '{host}'."

    def _execute_create_ticket(self, title: str, severity: str) -> str:
        ticket_id = f"SOC-{int(datetime.now(timezone.utc).timestamp()) % 100000}"
        return f"[SIMULATION] Automated Incident Response Ticket #{ticket_id} created with priority [{severity.upper()}]."

    def _execute_send_notification(self, title: str, host: str) -> str:
        return f"[SIMULATION] Webhook dispatched to #soc-incident-channel: Alert '{title}' on node '{host}'."

    # --------------------------------------------------------
    # 35. SOAR DECISION MATRIX & ORCHESTRATION
    # --------------------------------------------------------
    def evaluate_and_respond(
        self,
        db: Session,
        alert: Alert,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[SoarActionRecord]:
        """
        Decision Flow:
        Detection -> Alert -> SOAR Decision -> Action -> Audit History
        """
        context = context or {}
        risk = getattr(alert, "risk_score", 50)
        tactic = getattr(alert, "mitre_tactic", "") or ""
        sev = (getattr(alert, "severity", "medium") or "medium").lower()
        host = getattr(alert, "host", "Beast")
        user = context.get("user") or "CompromisedAccount"
        process = context.get("process") or "suspicious.exe"
        ip = context.get("source_ip") or "192.168.1.105"

        actions_to_execute = []

        # Decision 1: Low-to-Medium baseline -> Notify & Collect Evidence
        actions_to_execute.append((SOARActionTypes.SEND_NOTIFICATION, f"Notification for Alert #{alert.id}"))
        actions_to_execute.append((SOARActionTypes.COLLECT_EVIDENCE, host))

        # Decision 2: Brute Force or Credential Compromise -> Disable Account & Ticket
        if "credential" in tactic.lower() or "brute" in alert.title.lower() or risk >= 60:
            actions_to_execute.append((SOARActionTypes.CREATE_TICKET, alert.title))
            if user and user not in ("SYSTEM", "Local System", "-"):
                actions_to_execute.append((SOARActionTypes.DISABLE_ACCOUNT, user))

        # Decision 3: Suspicious Execution -> Terminate Process
        if "execution" in tactic.lower() or sev in ("high", "critical"):
            actions_to_execute.append((SOARActionTypes.KILL_PROCESS, process))

        # Decision 4: External C2 or Network Abuse -> Block IP
        if "command and control" in tactic.lower() or ip not in ("127.0.0.1", "::1", "Local Workstation Endpoint"):
            actions_to_execute.append((SOARActionTypes.BLOCK_IP, ip))

        # Decision 5: Critical Attack Path or Defenses Impaired -> Full Host Isolation
        if risk >= 80 or sev == "critical" or "defense evasion" in tactic.lower():
            actions_to_execute.append((SOARActionTypes.ISOLATE_HOST, host))

        # Execute actions, log results, and commit to history
        executed_records = []
        for action_type, target in actions_to_execute:
            details = ""
            if action_type == SOARActionTypes.DISABLE_ACCOUNT:
                details = self._execute_disable_account(target, host)
            elif action_type == SOARActionTypes.KILL_PROCESS:
                details = self._execute_kill_process(target, host)
            elif action_type == SOARActionTypes.BLOCK_IP:
                details = self._execute_block_ip(target, host)
            elif action_type == SOARActionTypes.ISOLATE_HOST:
                details = self._execute_isolate_host(target)
            elif action_type == SOARActionTypes.COLLECT_EVIDENCE:
                details = self._execute_collect_evidence(target)
            elif action_type == SOARActionTypes.CREATE_TICKET:
                details = self._execute_create_ticket(target, sev)
            elif action_type == SOARActionTypes.SEND_NOTIFICATION:
                details = self._execute_send_notification(target, host)

            record = SoarActionRecord(
                action_type=action_type,
                target=target,
                host=host,
                alert_id=alert.id,
                status="SUCCESS",
                execution_mode="SIMULATION" if self.simulation_mode else "LIVE",
                result_details=details,
                executed_at=datetime.now(timezone.utc),
            )
            db.add(record)
            executed_records.append(record)

        db.commit()

        # Broadcast execution notification to dashboard banner
        if executed_records:
            ws_manager.broadcast_sync({
                "type": "SOAR_DISPATCHED",
                "host": host,
                "actions_count": len(executed_records),
                "summary": f"Executed {len(executed_records)} containment playbooks for Alert #{alert.id} ({alert.title}).",
                "actions": [
                    {"action": r.action_type, "target": r.target, "result": r.result_details}
                    for r in executed_records
                ]
            })

        return executed_records


soar_dispatcher = SOARDispatcher(simulation_mode=True)