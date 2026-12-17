# server/services/log_category_service.py

from typing import Optional


class LogCategoryService:
    """
    Classifies security events into SOC investigation categories.
    """

    @staticmethod
    def get_category(
        event_id: Optional[int] = None,
        event_type: Optional[str] = None,
        channel: Optional[str] = None,
        source: Optional[str] = None,
        message: Optional[str] = None,
    ) -> str:
        """
        Determine the best category for a security event.
        """

        event_type_text = (event_type or "").lower()
        channel_text = (channel or "").lower()
        source_text = (source or "").lower()
        message_text = (message or "").lower()

        # ==================================================
        # 1. AUTHENTICATION
        # ==================================================

        authentication_event_ids = {
            4624,  # Successful logon
            4625,  # Failed logon
            4634,  # Logoff
            4647,  # User initiated logoff
            4648,  # Explicit credentials
            4672,  # Special privileges assigned
            4740,  # Account locked out
        }

        if event_id in authentication_event_ids:
            return "Authentication"

        if any(keyword in event_type_text for keyword in [
            "login",
            "logon",
            "authentication",
            "auth",
            "logout",
            "logoff",
        ]):
            return "Authentication"

        # ==================================================
        # 2. ACCOUNT MANAGEMENT
        # ==================================================

        account_event_ids = {
            4720,  # User account created
            4722,  # User account enabled
            4723,  # Password change attempt
            4724,  # Password reset attempt
            4725,  # User account disabled
            4726,  # User account deleted
            4738,  # User account changed
            4741,  # Computer account created
            4742,  # Computer account changed
            4743,  # Computer account deleted
        }

        if event_id in account_event_ids:
            return "Account Management"

        if any(keyword in event_type_text for keyword in [
            "account",
            "user_created",
            "user_deleted",
            "password",
            "group_membership",
        ]):
            return "Account Management"

        # ==================================================
        # 3. PROCESS / EXECUTION
        # ==================================================

        process_event_ids = {
            4688,  # Process creation
            4689,  # Process termination
        }

        if event_id in process_event_ids:
            return "Process / Execution"

        if any(keyword in event_type_text for keyword in [
            "process",
            "execution",
            "powershell",
            "command",
            "cmd",
            "script",
        ]):
            return "Process / Execution"

        if any(keyword in message_text for keyword in [
            "powershell.exe",
            "cmd.exe",
            "wscript",
            "cscript",
            "process creation",
            "new process",
        ]):
            return "Process / Execution"

        # ==================================================
        # 4. NETWORK
        # ==================================================

        network_event_ids = {
            5156,  # Windows Filtering Platform connection allowed
            5157,  # Windows Filtering Platform connection blocked
        }

        if event_id in network_event_ids:
            return "Network"

        if any(keyword in event_type_text for keyword in [
            "network",
            "firewall",
            "connection",
            "dns",
            "socket",
            "tcp",
            "udp",
            "ip",
        ]):
            return "Network"

        if any(keyword in source_text for keyword in [
            "firewall",
            "network",
            "dns",
        ]):
            return "Network"

        # ==================================================
        # 5. FILE / SYSTEM
        # ==================================================

        file_event_ids = {
            4656,  # Handle to object requested
            4663,  # Object access
            4670,  # Permissions changed
        }

        if event_id in file_event_ids:
            return "File / System"

        if any(keyword in event_type_text for keyword in [
            "file",
            "folder",
            "filesystem",
            "object_access",
            "registry",
            "system_change",
        ]):
            return "File / System"

        # ==================================================
        # 6. PRIVILEGE / ACCESS
        # ==================================================

        privilege_event_ids = {
            4672,  # Special privileges assigned
            4673,  # Privileged service called
            4674,  # Operation attempted on privileged object
        }

        if event_id in privilege_event_ids:
            return "Privilege / Access"

        if any(keyword in event_type_text for keyword in [
            "privilege",
            "privileged",
            "access",
            "permission",
            "elevation",
            "admin",
        ]):
            return "Privilege / Access"

        # ==================================================
        # 7. SECURITY
        # ==================================================

        if any(keyword in event_type_text for keyword in [
            "security",
            "antivirus",
            "edr",
            "malware",
            "threat",
            "suspicious",
            "detection",
        ]):
            return "Security"

        if any(keyword in source_text for keyword in [
            "defender",
            "antivirus",
            "edr",
            "security",
        ]):
            return "Security"

        # ==================================================
        # 8. EMAIL
        # ==================================================

        if any(keyword in event_type_text for keyword in [
            "email",
            "mail",
            "phishing",
            "spam",
        ]):
            return "Email"

        # ==================================================
        # 9. SYSTEM
        # ==================================================

        if any(keyword in event_type_text for keyword in [
            "system",
            "service",
            "startup",
            "shutdown",
            "boot",
        ]):
            return "System"

        # ==================================================
        # 10. CHANNEL BASED FALLBACK
        # ==================================================

        if "security" in channel_text:
            return "Security"

        if "system" in channel_text:
            return "System"

        # ==================================================
        # 11. UNKNOWN
        # ==================================================

        return "Other / Unknown"