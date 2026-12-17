# server/detection/mitre_mapper.py
from typing import Any, Dict, Optional

# Master MITRE ATT&CK Registry for Windows, Sysmon, Defender & PowerShell
MITRE_TECHNIQUE_CATALOG = {
    # Initial Access
    "T1078": {"tactic": "Initial Access", "id": "T1078", "name": "Valid Accounts"},
    "T1078.001": {"tactic": "Initial Access", "id": "T1078.001", "name": "Valid Accounts: Default Accounts"},
    "T1078.002": {"tactic": "Initial Access", "id": "T1078.002", "name": "Valid Accounts: Domain Accounts"},
    "T1078.003": {"tactic": "Initial Access", "id": "T1078.003", "name": "Valid Accounts: Local Accounts"},
    "T1190": {"tactic": "Initial Access", "id": "T1190", "name": "Exploit Public-Facing Application"},

    # Execution
    "T1059": {"tactic": "Execution", "id": "T1059", "name": "Command and Scripting Interpreter"},
    "T1059.001": {"tactic": "Execution", "id": "T1059.001", "name": "Command and Scripting Interpreter: PowerShell"},
    "T1059.003": {"tactic": "Execution", "id": "T1059.003", "name": "Command and Scripting Interpreter: Windows Command Shell"},
    "T1047": {"tactic": "Execution", "id": "T1047", "name": "Windows Management Instrumentation"},
    "T1053": {"tactic": "Execution", "id": "T1053", "name": "Scheduled Task/Job"},

    # Persistence
    "T1098": {"tactic": "Persistence", "id": "T1098", "name": "Account Manipulation"},
    "T1098.007": {"tactic": "Persistence", "id": "T1098.007", "name": "Account Manipulation: Privileged Group Modification"},
    "T1136": {"tactic": "Persistence", "id": "T1136", "name": "Create Account"},
    "T1136.001": {"tactic": "Persistence", "id": "T1136.001", "name": "Create Account: Local Account"},
    "T1547.001": {"tactic": "Persistence", "id": "T1547.001", "name": "Boot or Logon Autostart: Registry Run Keys"},
    "T1543.003": {"tactic": "Persistence", "id": "T1543.003", "name": "Create or Modify System Process: Windows Service"},

    # Privilege Escalation
    "T1548": {"tactic": "Privilege Escalation", "id": "T1548", "name": "Abuse Elevation Control Mechanism"},
    "T1548.002": {"tactic": "Privilege Escalation", "id": "T1548.002", "name": "Bypass User Account Control"},
    "T1078.elevated": {"tactic": "Privilege Escalation", "id": "T1078", "name": "Valid Accounts: Elevated Logon Privileges"},

    # Defense Evasion
    "T1070": {"tactic": "Defense Evasion", "id": "T1070", "name": "Indicator Removal"},
    "T1070.001": {"tactic": "Defense Evasion", "id": "T1070.001", "name": "Indicator Removal: Clear Windows Event Logs"},
    "T1562": {"tactic": "Defense Evasion", "id": "T1562", "name": "Impair Defenses"},
    "T1562.001": {"tactic": "Defense Evasion", "id": "T1562.001", "name": "Impair Defenses: Disable or Modify Tools"},
    "T1112": {"tactic": "Defense Evasion", "id": "T1112", "name": "Modify Registry"},

    # Credential Access
    "T1110": {"tactic": "Credential Access", "id": "T1110", "name": "Brute Force"},
    "T1110.001": {"tactic": "Credential Access", "id": "T1110.001", "name": "Brute Force: Password Guessing"},
    "T1110.003": {"tactic": "Credential Access", "id": "T1110.003", "name": "Brute Force: Password Spraying"},
    "T1003": {"tactic": "Credential Access", "id": "T1003", "name": "OS Credential Dumping"},
    "T1003.001": {"tactic": "Credential Access", "id": "T1003.001", "name": "OS Credential Dumping: LSASS Memory"},

    # Discovery
    "T1087": {"tactic": "Discovery", "id": "T1087", "name": "Account Discovery"},
    "T1087.001": {"tactic": "Discovery", "id": "T1087.001", "name": "Account Discovery: Local Account"},
    "T1082": {"tactic": "Discovery", "id": "T1082", "name": "System Information Discovery"},
    "T1083": {"tactic": "Discovery", "id": "T1083", "name": "File and Directory Discovery"},
    "T1049": {"tactic": "Discovery", "id": "T1049", "name": "System Network Connections Discovery"},

    # Command and Control
    "T1071": {"tactic": "Command and Control", "id": "T1071", "name": "Application Layer Protocol"},
    "T1071.001": {"tactic": "Command and Control", "id": "T1071.001", "name": "Web Protocols"},
    "T1571": {"tactic": "Command and Control", "id": "T1571", "name": "Non-Standard Port"},
}


class MitreMapper:
    """Enriches Windows, Sysmon, Defender, and PowerShell logs with accurate MITRE mappings."""

    @staticmethod
    def map_telemetry(
        event_id: int,
        channel: str = "",
        provider: str = "",
        message: str = "",
        message_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Optional[str]]:
        msg = (message or "").lower()
        chn = (channel or "").lower()
        prov = (provider or "").lower()
        data = message_data or {}
        img = str(data.get("process_path") or data.get("Image") or "").lower()
        cmd = str(data.get("command_line") or data.get("CommandLine") or "").lower()

        # ========================================================
        # 1. WINDOWS DEFENDER TELEMETRY (1116, 1117, 5001)
        # ========================================================
        if "defender" in chn or "defender" in prov or event_id in (1116, 1117, 5001):
            if event_id == 5001 or "antivirus disabled" in msg or "real-time protection" in msg:
                return MITRE_TECHNIQUE_CATALOG["T1562.001"]
            if event_id in (1116, 1117):
                return MITRE_TECHNIQUE_CATALOG["T1059"]

        # ========================================================
        # 2. SYSMON OPERATIONAL TELEMETRY
        # ========================================================
        if "sysmon" in chn or "sysmon" in prov:
            # Event 1: Process Creation
            if event_id == 1:
                if "powershell" in img or "pwsh" in img:
                    return MITRE_TECHNIQUE_CATALOG["T1059.001"]
                if "cmd.exe" in img:
                    return MITRE_TECHNIQUE_CATALOG["T1059.003"]
                if any(x in img for x in ["whoami.exe", "net.exe", "nltest.exe", "systeminfo.exe"]):
                    return MITRE_TECHNIQUE_CATALOG["T1082"]
                return MITRE_TECHNIQUE_CATALOG["T1059"]

            # Event 3: Network Connection
            if event_id == 3:
                dest_port = data.get("destination_port") or data.get("DestinationPort")
                if str(dest_port) in ("4444", "8080", "9001", "1337"):
                    return MITRE_TECHNIQUE_CATALOG["T1571"]
                return MITRE_TECHNIQUE_CATALOG["T1071"]

            # Event 10: ProcessAccess (Target: LSASS)
            if event_id == 10:
                target = str(data.get("TargetImage") or "").lower()
                if "lsass.exe" in target:
                    return MITRE_TECHNIQUE_CATALOG["T1003.001"]

            # Event 11: FileCreate
            if event_id == 11:
                target_file = str(data.get("TargetFilename") or "").lower()
                if any(ext in target_file for ext in [".exe", ".ps1", ".vbs", ".dll", ".bat"]):
                    return MITRE_TECHNIQUE_CATALOG["T1105"]  # Ingress Tool Transfer
                return MITRE_TECHNIQUE_CATALOG["T1083"]

            # Event 12, 13, 14: Registry Modifications
            if event_id in (12, 13, 14):
                reg_target = str(data.get("TargetObject") or "").lower()
                if "currentversion\\run" in reg_target or "services" in reg_target:
                    return MITRE_TECHNIQUE_CATALOG["T1547.001"]
                return MITRE_TECHNIQUE_CATALOG["T1112"]

        # ========================================================
        # 3. POWERSHELL LOGGING (4103, 4104)
        # ========================================================
        if event_id in (4103, 4104) or "powershell" in chn:
            return MITRE_TECHNIQUE_CATALOG["T1059.001"]

        # ========================================================
        # 4. WINDOWS SECURITY AUDITING
        # ========================================================
        if event_id == 4625:
            return MITRE_TECHNIQUE_CATALOG["T1110.001"]
        if event_id == 4624:
            logon_type = data.get("LogonType") or data.get("logon_type")
            if str(logon_type) in ("3", "10"):
                return MITRE_TECHNIQUE_CATALOG["T1078.002"]
            return MITRE_TECHNIQUE_CATALOG["T1078"]
        if event_id == 4672:
            return MITRE_TECHNIQUE_CATALOG["T1078.elevated"]
        if event_id == 4688:
            if "powershell" in cmd or "powershell" in img:
                return MITRE_TECHNIQUE_CATALOG["T1059.001"]
            return MITRE_TECHNIQUE_CATALOG["T1059"]
        if event_id in (4720, 4728):
            return MITRE_TECHNIQUE_CATALOG["T1136.001"]
        if event_id == 4732:
            return MITRE_TECHNIQUE_CATALOG["T1098.007"]
        if event_id in (1100, 1102):
            return MITRE_TECHNIQUE_CATALOG["T1070.001"]
        if event_id == 4798:
            return MITRE_TECHNIQUE_CATALOG["T1087.001"]
        if event_id in (5156, 5157):
            return MITRE_TECHNIQUE_CATALOG["T1071"]

        return {"tactic": None, "id": None, "name": None}


mitre_mapper = MitreMapper()