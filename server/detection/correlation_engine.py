import logging
from datetime import timedelta
from typing import Any, Dict, Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from server.database.models.security_event import SecurityEvent
from server.detection.event_context import WindowsEventContext

logger = logging.getLogger(__name__)


class CorrelationEngine:
    """
    Multi-event attack-chain detector.

    IMPORTANT:
    Individual Windows events are signals.
    Correlation determines whether multiple signals
    form a stronger attack pattern.
    """

    # =========================================================
    # EVENT CONTEXT
    # =========================================================

    @staticmethod
    def get_event_context(
        event: SecurityEvent,
    ) -> Dict[str, Any]:
        """
        Extract useful Windows security fields from raw_message.
        """
        return WindowsEventContext.extract(
            event.raw_message
        )

    # =========================================================
    # MASTER CORRELATION DISPATCHER
    # =========================================================

    @classmethod
    def analyze(
        cls,
        db: Session,
        agent_id: str,
        event: SecurityEvent,
    ) -> Optional[Dict[str, Any]]:

        if not event.event_timestamp:
            return None

        # -----------------------------------------------------
        # CHAIN 1A
        # Multiple Failed Logons -> Brute Force
        # -----------------------------------------------------

        if event.event_id == 4625:

            result = cls.check_failed_login_burst(
                db=db,
                agent_id=agent_id,
                event=event,
            )

            if result:
                return result

        # -----------------------------------------------------
        # CHAIN 1B
        # Failed Logons -> Successful Logon
        # -----------------------------------------------------

        if event.event_id == 4624:

            result = cls.check_failed_login_then_success(
                db=db,
                agent_id=agent_id,
                event=event,
            )

            if result:
                return result

        # -----------------------------------------------------
        # CHAIN 2
        # Successful Logon -> Special Privileges (Task 18)
        # -----------------------------------------------------

        if event.event_id == 4672:

            result = cls.check_logon_to_privilege_escalation(
                db=db,
                agent_id=agent_id,
                event=event,
            )

            if result:
                return result

        # -----------------------------------------------------
        # CHAIN 3
        # Account Creation -> Group Addition (Task 17)
        # -----------------------------------------------------

        if event.event_id in (4728, 4732):

            result = cls.check_account_creation_to_group_escalation(
                db=db,
                agent_id=agent_id,
                event=event,
            )

            if result:
                return result

        # -----------------------------------------------------
        # CHAIN 4
        # Suspicious Activity -> Log Cleared (Task 19)
        # -----------------------------------------------------

        if event.event_id in (1100, 1102):

            result = cls.check_activity_then_log_cleared(
                db=db,
                agent_id=agent_id,
                event=event,
            )

            if result:
                return result

        return None

    # =========================================================
    # CHAIN 1
    #
    # Multiple Failed Logons + Successful Logon
    # MITRE: T1110 -> T1078
    # =========================================================

    @staticmethod
    def check_failed_login_then_success(
        db: Session,
        agent_id: str,
        event: SecurityEvent,
        window_minutes: int = 10,
        fail_threshold: int = 5,
    ) -> Optional[Dict[str, Any]]:

        if not event.event_timestamp:
            return None

        current_context = WindowsEventContext.extract(
            event.raw_message
        )

        target_account = current_context.get(
            "target_account"
        )

        source_ip = current_context.get(
            "source_ip"
        )

        window_start = (
            event.event_timestamp
            - timedelta(minutes=window_minutes)
        )

        failed_events = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.agent_id == agent_id,
                SecurityEvent.event_id == 4625,
                SecurityEvent.event_timestamp >= window_start,
                SecurityEvent.event_timestamp < event.event_timestamp,
            )
            .all()
        )

        matching_failures = []

        for failed_event in failed_events:

            failed_context = WindowsEventContext.extract(
                failed_event.raw_message
            )

            failed_account = failed_context.get(
                "target_account"
            )

            failed_source_ip = failed_context.get(
                "source_ip"
            )

            if (
                target_account
                and failed_account
                and target_account.lower() != failed_account.lower()
            ):
                continue

            if (
                source_ip
                and failed_source_ip
                and source_ip != failed_source_ip
            ):
                continue

            matching_failures.append(failed_event)

        failed_count = len(matching_failures)

        if failed_count < fail_threshold:
            return None

        logger.warning(
            "[CORRELATION] Possible account compromise: "
            "%d matching failed logons followed by "
            "successful login. account=%s source=%s host=%s",
            failed_count,
            target_account,
            source_ip,
            event.computer,
        )

        return {
            "pattern": "brute_force_success_compromise",
            "severity": "critical",
            "description": (
                f"{failed_count} failed logon attempts "
                f"for account '{target_account or 'unknown'}' "
                f"were followed by a successful logon "
                f"within {window_minutes} minutes."
                + (f" Source: {source_ip}." if source_ip else "")
                + " Possible account compromise."
            ),
            "mitre_tactic": "Credential Access",
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
        }

    # =========================================================
    # CHAIN 2 (TASK 18)
    #
    # Successful Logon -> Special Privileges (4624 -> 4672)
    #
    # Prevents normal 4624 -> 4672 from incorrectly alerting.
    # Alerts only if preceded by prior failed logons (4625).
    # =========================================================

    @staticmethod
    def check_logon_to_privilege_escalation(
        db: Session,
        agent_id: str,
        event: SecurityEvent,
        window_minutes: int = 15,
    ) -> Optional[Dict[str, Any]]:

        if not event.event_timestamp:
            return None

        current_context = WindowsEventContext.extract(
            event.raw_message
        )

        current_account = (
            current_context.get("target_account")
            or current_context.get("subject_account")
        )

        current_source_ip = current_context.get("source_ip")

        window_start = (
            event.event_timestamp
            - timedelta(minutes=window_minutes)
        )

        # Check for matching recent logon
        recent_logons = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.agent_id == agent_id,
                SecurityEvent.event_id == 4624,
                SecurityEvent.event_timestamp >= window_start,
                SecurityEvent.event_timestamp <= event.event_timestamp,
            )
            .order_by(desc(SecurityEvent.event_timestamp))
            .all()
        )

        if not recent_logons:
            return None

        matching_logon = None

        for logon in recent_logons:
            logon_context = WindowsEventContext.extract(
                logon.raw_message
            )

            logon_account = (
                logon_context.get("target_account")
                or logon_context.get("subject_account")
            )

            logon_source_ip = logon_context.get("source_ip")

            if (
                current_account
                and logon_account
                and current_account.lower() != logon_account.lower()
            ):
                continue

            if (
                current_source_ip
                and logon_source_ip
                and current_source_ip != logon_source_ip
            ):
                continue

            matching_logon = logon
            break

        if not matching_logon:
            return None

        # Check whether failed logons occurred prior to this elevation
        recent_failures = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.agent_id == agent_id,
                SecurityEvent.event_id == 4625,
                SecurityEvent.event_timestamp >= window_start,
                SecurityEvent.event_timestamp <= event.event_timestamp,
            )
            .count()
        )

        # If normal administrative logon without failed attempts, do not alert
        if recent_failures < 3:
            logger.info(
                "[CORRELATION] Benign admin session: "
                "4624 followed by 4672 with no failed login burst. "
                "account=%s host=%s",
                current_account,
                event.computer,
            )
            return None

        # Preceded by failed logins: escalate as a verified compromise
        logger.warning(
            "[CORRELATION] Compromised privileged session: "
            "%d failed logons followed by 4624 and 4672. "
            "account=%s source=%s host=%s",
            recent_failures,
            current_account,
            current_source_ip,
            event.computer,
        )

        return {
            "pattern": "credential_theft_privilege_escalation",
            "severity": "critical",
            "description": (
                f"Privilege Escalation following authentication failure: "
                f"Account '{current_account or 'unknown'}' gained special privileges (4672) "
                f"after {recent_failures} failed login attempt(s) within {window_minutes} minutes."
                + (f" Source: {current_source_ip}." if current_source_ip else "")
            ),
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique_id": "T1078",
            "mitre_technique_name": "Valid Accounts",
        }

    # =========================================================
    # CHAIN 3 (TASK 17)
    #
    # New Account -> Group Manipulation (4720 -> 4728 / 4732)
    # MITRE: T1136 -> T1098
    # =========================================================

    @staticmethod
    def check_account_creation_to_group_escalation(
        db: Session,
        agent_id: str,
        event: SecurityEvent,
        window_minutes: int = 30,
    ) -> Optional[Dict[str, Any]]:

        if not event.event_timestamp:
            return None

        current_context = WindowsEventContext.extract(
            event.raw_message
        )

        target_account = current_context.get(
            "target_account"
        ) or current_context.get("member_name")

        window_start = (
            event.event_timestamp
            - timedelta(minutes=window_minutes)
        )

        account_creations = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.agent_id == agent_id,
                SecurityEvent.event_id == 4720,
                SecurityEvent.event_timestamp >= window_start,
                SecurityEvent.event_timestamp <= event.event_timestamp,
            )
            .order_by(desc(SecurityEvent.event_timestamp))
            .all()
        )

        if not account_creations:
            return None

        matching_creation = None

        for creation in account_creations:
            creation_context = WindowsEventContext.extract(
                creation.raw_message
            )
            created_account = creation_context.get(
                "target_account"
            )

            if (
                target_account
                and created_account
                and target_account.lower() != created_account.lower()
            ):
                continue

            matching_creation = creation
            break

        if not matching_creation:
            return None

        logger.warning(
            "[CORRELATION] Backdoor account escalation: "
            "4720 followed by %d. account=%s host=%s",
            event.event_id,
            target_account,
            event.computer,
        )

        return {
            "pattern": "account_creation_group_escalation",
            "severity": "critical",
            "description": (
                f"Backdoor Account Persistence Escalation: User '{target_account or 'unknown'}' "
                f"was created (Event 4720) and added to a security-enabled group (Event {event.event_id}) "
                f"within {window_minutes} minutes."
            ),
            "mitre_tactic": "Persistence",
            "mitre_technique_id": "T1098",
            "mitre_technique_name": "Account Manipulation",
        }

    # =========================================================
    # CHAIN 1A
    #
    # Multiple Failed Logons -> Brute Force (4625 burst)
    # =========================================================

    @staticmethod
    def check_failed_login_burst(
        db: Session,
        agent_id: str,
        event: SecurityEvent,
        window_minutes: int = 10,
        fail_threshold: int = 5,
    ) -> Optional[Dict[str, Any]]:

        if not event.event_timestamp:
            return None

        current_context = WindowsEventContext.extract(
            event.raw_message
        )

        target_account = current_context.get(
            "target_account"
        )

        source_ip = current_context.get(
            "source_ip"
        )

        window_start = (
            event.event_timestamp
            - timedelta(minutes=window_minutes)
        )

        failed_events = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.agent_id == agent_id,
                SecurityEvent.event_id == 4625,
                SecurityEvent.event_timestamp >= window_start,
                SecurityEvent.event_timestamp <= event.event_timestamp,
            )
            .order_by(SecurityEvent.event_timestamp.asc())
            .all()
        )

        matching_failures = []

        for failed_event in failed_events:

            failed_context = WindowsEventContext.extract(
                failed_event.raw_message
            )

            failed_account = failed_context.get(
                "target_account"
            )

            failed_source_ip = failed_context.get(
                "source_ip"
            )

            if (
                target_account
                and failed_account
                and target_account.lower() != failed_account.lower()
            ):
                continue

            if (
                source_ip
                and failed_source_ip
                and source_ip != failed_source_ip
            ):
                continue

            matching_failures.append(failed_event)

        failed_count = len(matching_failures)

        if failed_count < fail_threshold:
            return None

        logger.warning(
            "[CORRELATION] Brute force detected: "
            "%d matching failed logons within %d minutes. "
            "account=%s source=%s host=%s",
            failed_count,
            window_minutes,
            target_account,
            source_ip,
            event.computer,
        )

        return {
            "pattern": "brute_force_failed_logons",
            "severity": "high",
            "description": (
                f"{failed_count} failed Windows logon "
                f"attempts were detected within "
                f"{window_minutes} minutes."
                + (f" Account: {target_account}." if target_account else "")
                + (f" Source: {source_ip}." if source_ip else "")
                + " Possible brute-force activity."
            ),
            "mitre_tactic": "Credential Access",
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
        }

    # =========================================================
    # CHAIN 4 (TASK 19)
    #
    # Suspicious Activity -> Security Log Cleared (1100 / 1102)
    # MITRE: T1070.001
    # =========================================================

    @staticmethod
    def check_activity_then_log_cleared(
        db: Session,
        agent_id: str,
        event: SecurityEvent,
        window_minutes: int = 30,
    ) -> Optional[Dict[str, Any]]:

        if not event.event_timestamp:
            return None

        window_start = (
            event.event_timestamp
            - timedelta(minutes=window_minutes)
        )

        prior_suspicious = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.agent_id == agent_id,
                SecurityEvent.is_suspicious.is_(True),
                SecurityEvent.event_id.notin_([1100, 1102]),
                SecurityEvent.event_timestamp >= window_start,
                SecurityEvent.event_timestamp < event.event_timestamp,
            )
            .count()
        )

        if prior_suspicious == 0:
            return None

        return {
            "pattern": "attack_activity_then_log_clear",
            "severity": "critical",
            "description": (
                f"{prior_suspicious} suspicious event(s) "
                "were detected before the Windows "
                "security/audit log was cleared. "
                "Possible evidence tampering."
            ),
            "mitre_tactic": "Defense Evasion",
            "mitre_technique_id": "T1070.001",
            "mitre_technique_name": "Clear Windows Event Logs",
        }