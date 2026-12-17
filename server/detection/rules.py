# server/detection/rules.py

DETECTION_RULES = {
    # -------------------------------------------------------------
    # Authentication & Access (Credential Access)
    # -------------------------------------------------------------
    4624: {
        "event_type": "successful_login",
        "severity": "info",
        "title": "Successful Logon",
        "description": "An account was successfully logged on.",
        "is_suspicious": False,
        "alert": False,
        "mitre_tactic": "Initial Access",
        "mitre_technique_id": "T1078",
        "mitre_technique_name": "Valid Accounts"
    },
    4625: {
        "event_type": "failed_login",
        "severity": "medium",
        "title": "Failed Logon Attempt",
        "description": "A Windows logon attempt failed.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1110",
        "mitre_technique_name": "Brute Force"
    },
    4648: {
        "event_type": "explicit_credentials",
        "severity": "medium",
        "title": "Explicit Credentials Used",
        "description": "A logon was attempted using explicit credentials (runas).",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1078",
        "mitre_technique_name": "Valid Accounts"
    },
    4771: {
        "event_type": "kerberos_preauth_failed",
        "severity": "medium",
        "title": "Kerberos Pre-Authentication Failed",
        "description": "Kerberos pre-authentication failed (potential AS-REP Roasting or brute force).",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1558.004",
        "mitre_technique_name": "AS-REP Roasting"
    },
    4776: {
        "event_type": "ntlm_auth_failed",
        "severity": "medium",
        "title": "NTLM Validation Failed",
        "description": "The domain controller failed to validate the credentials for an NTLM logon.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1110",
        "mitre_technique_name": "Brute Force"
    },

    # -------------------------------------------------------------
    # Process Execution & Tracking (Execution)
    # -------------------------------------------------------------
    4688: {
        "event_type": "process_creation",
        "severity": "info",
        "title": "New Process Created",
        "description": "A new process has been created.",
        "is_suspicious": False,
        "alert": False,
        "mitre_tactic": "Execution",
        "mitre_technique_id": "T1059",
        "mitre_technique_name": "Command and Scripting Interpreter"
    },
    4689: {
        "event_type": "process_termination",
        "severity": "info",
        "title": "Process Exited",
        "description": "A process has been terminated.",
        "is_suspicious": False,
        "alert": False,
        "mitre_tactic": None,
        "mitre_technique_id": None,
        "mitre_technique_name": None
    },

    # -------------------------------------------------------------
    # Account Management & Manipulation (Persistence)
    # -------------------------------------------------------------
    4720: {
        "event_type": "account_created",
        "severity": "high",
        "title": "User Account Created",
        "description": "A new user account was created.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Persistence",
        "mitre_technique_id": "T1136",
        "mitre_technique_name": "Create Account"
    },
    4726: {
        "event_type": "account_deleted",
        "severity": "medium",
        "title": "User Account Deleted",
        "description": "A user account was deleted.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Impact",
        "mitre_technique_id": "T1531",
        "mitre_technique_name": "Account Access Removal"
    },
    4732: {
        "event_type": "group_member_added",
        "severity": "high",
        "title": "Member Added to Security Group",
        "description": "A member was added to a security-enabled local group.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Persistence",
        "mitre_technique_id": "T1098",
        "mitre_technique_name": "Account Manipulation"
    },
    4728: {
        "event_type": "domain_group_member_added",
        "severity": "high",
        "title": "Member Added to Global Security Group",
        "description": "A member was added to a security-enabled global domain group.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Persistence",
        "mitre_technique_id": "T1098",
        "mitre_technique_name": "Account Manipulation"
    },
    4740: {
        "event_type": "account_locked",
        "severity": "medium",
        "title": "User Account Locked Out",
        "description": "A user account was locked out due to multiple failed logon attempts.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Impact",
        "mitre_technique_id": "T1531",
        "mitre_technique_name": "Account Access Removal"
    },

    # -------------------------------------------------------------
    # Privilege Escalation & Services
    # -------------------------------------------------------------
    4672: {
        "event_type": "special_privileges",
        "severity": "medium",
        "title": "Special Privileges Assigned",
        "description": "Special administrative privileges assigned to new logon.",
        "is_suspicious": False,
        "alert": False,
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique_id": "T1078",
        "mitre_technique_name": "Valid Accounts"
    },
    7045: {
        "event_type": "service_installed",
        "severity": "high",
        "title": "New System Service Created",
        "description": "A service was installed in the system.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Persistence",
        "mitre_technique_id": "T1543.003",
        "mitre_technique_name": "Windows Service"
    },
    4698: {
        "event_type": "scheduled_task_created",
        "severity": "high",
        "title": "Scheduled Task Created",
        "description": "A scheduled task was created.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Persistence",
        "mitre_technique_id": "T1053.005",
        "mitre_technique_name": "Scheduled Task"
    },

    # -------------------------------------------------------------
    # Defense Evasion
    # -------------------------------------------------------------
    1100: {
        "event_type": "logging_service_shutdown",
        "severity": "critical",
        "title": "Event Logging Service Shutdown",
        "description": "The Windows event logging service was shut down.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Defense Evasion",
        "mitre_technique_id": "T1562.002",
        "mitre_technique_name": "Disable Windows Event Logging"
    },
    1102: {
        "event_type": "audit_log_cleared",
        "severity": "critical",
        "title": "Security Audit Log Cleared",
        "description": "The Windows security audit log was explicitly cleared.",
        "is_suspicious": True,
        "alert": True,
        "mitre_tactic": "Defense Evasion",
        "mitre_technique_id": "T1070.001",
        "mitre_technique_name": "Clear Windows Event Logs"
    }
}