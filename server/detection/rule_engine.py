import json
import logging
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


def extract_text(value: Any) -> str:
    """Recursively extracts textual content from arbitrary data structures."""
    if value is None:
        return ""
    if isinstance(value, dict):
        parts = []
        for key, item in value.items():
            parts.append(str(key))
            parts.append(extract_text(item))
        return " ".join(parts)
    if isinstance(value, (list, tuple)):
        return " ".join(extract_text(item) for item in value)
    if isinstance(value, str):
        text = value
        try:
            parsed = json.loads(text)
            if isinstance(parsed, (dict, list)):
                return text + " " + extract_text(parsed)
        except (json.JSONDecodeError, TypeError, ValueError):
            pass
        return text
    return str(value)


# ---------------------------------------------------------------------------
# MODULAR HEURISTIC DETECTORS COVERING ALL 14 MITRE ATT&CK STAGES
# ---------------------------------------------------------------------------

def detect_stage1_reconnaissance(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 1: Reconnaissance (T1595 - Active Scanning / Pre-Attack Recon)"""
    recon_scanners = ["nmap", "masscan", "zgrab", "rustscan", "nikto", "sqlmap", "nessus", "dirsearch", "gobuster"]
    dest_port = str(msg_data.get("DestinationPort") or msg_data.get("DestPort") or "")
    if any(scanner in event_text for scanner in recon_scanners):
        return {
            "event_type": "reconnaissance_active_scan",
            "category": "network",
            "severity": "medium",
            "risk": 55,
            "is_suspicious": True,
            "description": "Network scanning tool signature or aggressive port sweep reconnaissance detected.",
            "mitre_tactic": "Reconnaissance",
            "mitre_technique_id": "T1595",
            "mitre_technique_name": "Active Scanning",
        }
    return None


def detect_stage2_resource_dev(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 2: Resource Development (T1588 / T1583 - Tor, Proxy, Tool Staging)"""
    staging_indicators = [
        "raw.githubusercontent.com", "pastebin.com", "transfer.sh", "file.io",
        "duckdns.org", "ngrok.io", "localtunnel.me", "ngrok", "tor.exe", "onion"
    ]
    if event_id in [3, 22, 5156] and any(ind in event_text for ind in staging_indicators):
        return {
            "event_type": "adversary_infrastructure_contact",
            "category": "network",
            "severity": "high",
            "risk": 70,
            "is_suspicious": True,
            "description": "Connection to known dynamic tunneling, staging domain, or adversary resource observed.",
            "mitre_tactic": "Resource Development",
            "mitre_technique_id": "T1588",
            "mitre_technique_name": "Obtain Capabilities: Tool Staging",
        }
    return None


def detect_stage3_initial_access(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 3: Initial Access (T1078 - Valid Accounts / Guest / External SMB entry)"""
    if event_id in [4624, 4625]:
        logon_type = str(msg_data.get("LogonType") or "")
        target_user = str(msg_data.get("TargetUserName") or "").lower()
        ip_addr = str(msg_data.get("IpAddress") or msg_data.get("SourceNetworkAddress") or "")
        is_external = ip_addr not in ["127.0.0.1", "::1", "-", ""]

        if (target_user in ["guest", "anonymous logon", "defaultaccount"]) or (logon_type == "3" and "ipc$" in event_text):
            return {
                "event_type": "initial_access_default_account",
                "category": "authentication",
                "severity": "high",
                "risk": 75,
                "is_suspicious": True,
                "description": f"Initial network access attempt via default/guest credential or IPC$ share from {ip_addr or 'remote'}.",
                "mitre_tactic": "Initial Access",
                "mitre_technique_id": "T1078",
                "mitre_technique_name": "Valid Accounts: Default Accounts",
            }
    return None


def detect_stage4_execution(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 4: Execution (T1059 / T1059.001 - Command & Scripting Interpreter / LOLBAS)"""
    if event_id in [4688, 1]:
        suspicious_tools = [
            "certutil.exe", "bitsadmin.exe", "mshta.exe", "cscript.exe",
            "wscript.exe", "regsvr32.exe", "rundll32.exe"
        ]
        matched_tools = [tool for tool in suspicious_tools if tool in event_text]
        if matched_tools:
            return {
                "event_type": "suspicious_process_execution",
                "category": "execution",
                "severity": "medium",
                "risk": 55,
                "is_suspicious": True,
                "description": f"Process execution invokes sensitive LOLBAS utility: {', '.join(matched_tools)}.",
                "mitre_tactic": "Execution",
                "mitre_technique_id": "T1059",
                "mitre_technique_name": "Command and Scripting Interpreter",
            }

    if event_id == 4104 or (event_id in [4688, 1] and "powershell" in event_text):
        suspicious_ps = [
            "-encodedcommand", " -enc ", "invoke-expression", "iex(", "iex (",
            "downloadstring", "downloadfile", "new-object net.webclient",
            "frombase64string", "reflection.assembly", "executionpolicy bypass"
        ]
        matched_ps = [p for p in suspicious_ps if p in event_text]
        if matched_ps:
            return {
                "event_type": "suspicious_powershell",
                "category": "powershell",
                "severity": "high",
                "risk": 80,
                "is_suspicious": True,
                "description": f"PowerShell execution contains evasion flags or obfuscation: {', '.join(matched_ps)}.",
                "mitre_tactic": "Execution",
                "mitre_technique_id": "T1059.001",
                "mitre_technique_name": "Command and Scripting Interpreter: PowerShell",
            }
    return None


def detect_stage5_persistence(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 5: Persistence (T1543.003 - Services / T1547.001 - Run Keys)"""
    if event_id in [7045, 4697]:
        image_path = str(msg_data.get("ImagePath") or msg_data.get("ServiceFileName") or "").lower()
        suspicious_paths = [r"\users\public", r"\temp", r"\appdata", r"\downloads", ".bat", ".ps1"]
        is_susp_path = any(p in image_path for p in suspicious_paths) or any(b in image_path for b in ["cmd.exe", "powershell.exe"])
        return {
            "event_type": "suspicious_service_installation" if is_susp_path else "service_installed",
            "category": "persistence",
            "severity": "high" if is_susp_path else "medium",
            "risk": 85 if is_susp_path else 60,
            "is_suspicious": True,
            "description": f"New Windows service installed (Persistence mechanism): {image_path or 'Service registered'}.",
            "mitre_tactic": "Persistence",
            "mitre_technique_id": "T1543.003",
            "mitre_technique_name": "Create or Modify System Process: Windows Service",
        }

    if event_id in [12, 13] and ("currentversion\run" in event_text or "currentversion\runonce" in event_text):
        return {
            "event_type": "persistence_registry_runkey",
            "category": "persistence",
            "severity": "high",
            "risk": 75,
            "is_suspicious": True,
            "description": "Windows Run/RunOnce autostart persistence key was modified.",
            "mitre_tactic": "Persistence",
            "mitre_technique_id": "T1547.001",
            "mitre_technique_name": "Boot or Logon Autostart Execution: Registry Run Keys",
        }
    return None


def detect_stage6_priv_escalation(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 6: Privilege Escalation (T1098.007 - Local Admin Group Manipulation)"""
    if event_id == 4732:
        return {
            "event_type": "member_added_to_local_group",
            "category": "account_management",
            "severity": "high",
            "risk": 85,
            "is_suspicious": True,
            "description": "User account added to administrative local group (Privilege Escalation).",
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique_id": "T1098.007",
            "mitre_technique_name": "Account Manipulation: Additional Local or Domain Groups",
        }
    return None


def detect_stage7_defense_evasion(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 7: Defense Evasion (T1070.001 - Clear Event Logs / T1562.001 - Impair Defenses)"""
    if event_id in [1102, 104]:
        return {
            "event_type": "security_log_cleared",
            "category": "defense_evasion",
            "severity": "critical",
            "risk": 95,
            "is_suspicious": True,
            "description": "Windows Security/System audit event log was wiped by caller.",
            "mitre_tactic": "Defense Evasion",
            "mitre_technique_id": "T1070.001",
            "mitre_technique_name": "Indicator Removal: Clear Windows Event Logs",
        }
    if event_id == 5001 or "set-mppreference -disablerealtimemonitoring" in event_text:
        return {
            "event_type": "defender_realtime_disabled",
            "category": "defense_evasion",
            "severity": "critical",
            "risk": 95,
            "is_suspicious": True,
            "description": "Microsoft Defender real-time endpoint antivirus protection was disabled.",
            "mitre_tactic": "Defense Evasion",
            "mitre_technique_id": "T1562.001",
            "mitre_technique_name": "Impair Defenses: Disable or Modify Tools",
        }
    return None


def detect_stage8_credential_access(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 8: Credential Access (T1110 - Brute Force / T1003.001 - LSASS Dumping)"""
    if event_id in [4625, 4740]:
        return {
            "event_type": "failed_login",
            "category": "authentication",
            "severity": "high" if event_id == 4740 else "medium",
            "risk": 75 if event_id == 4740 else 50,
            "is_suspicious": True,
            "description": "Account failed to log on or locked out due to password guessing/brute force.",
            "mitre_tactic": "Credential Access",
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
        }
    if (event_id == 10 and "lsass.exe" in event_text) or any(m in event_text for m in ["mimikatz", "procdump", "sekurlsa"]):
        return {
            "event_type": "credential_dumping_lsass",
            "category": "credential_access",
            "severity": "critical",
            "risk": 95,
            "is_suspicious": True,
            "description": "Memory access attempt targeting LSASS process / Credential dumping activity.",
            "mitre_tactic": "Credential Access",
            "mitre_technique_id": "T1003.001",
            "mitre_technique_name": "OS Credential Dumping: LSASS Memory",
        }
    return None


def detect_stage9_discovery(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 9: Discovery (T1087 / T1082 - Account & System Reconnaissance)"""
    if event_id in [4688, 1, 4798]:
        recon_indicators = [
            "whoami", "nltest", "systeminfo", "quser", "net user",
            "net group", "net localgroup", "tasklist", "ipconfig /all", "route print"
        ]
        if any(ind in event_text for ind in recon_indicators):
            return {
                "event_type": "adversary_reconnaissance",
                "category": "discovery",
                "severity": "medium",
                "risk": 45,
                "is_suspicious": True,
                "description": "Internal host reconnaissance command executed to survey accounts or network configuration.",
                "mitre_tactic": "Discovery",
                "mitre_technique_id": "T1087",
                "mitre_technique_name": "Account Discovery",
            }
    return None


def detect_stage10_lateral_movement(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 10: Lateral Movement (T1021.002 - SMB / Admin Shares / Remote Services)"""
    if event_id in [4624, 5140]:
        logon_type = str(msg_data.get("LogonType") or "")
        ip_addr = str(msg_data.get("IpAddress") or msg_data.get("SourceNetworkAddress") or "")
        share_name = str(msg_data.get("ShareName") or "").upper()
        target_user = str(msg_data.get("TargetUserName") or "").lower()

        is_external_ip = ip_addr not in ["127.0.0.1", "::1", "-", ""]
        is_network_logon = (logon_type == "3") and is_external_ip and (target_user not in ["anonymous logon", "system"])
        is_admin_share = any(s in share_name for s in [r"\C$", r"\ADMIN$", r"\IPC$"]) and is_external_ip

        if is_admin_share or (is_network_logon and any(tool in event_text for tool in ["psexec", "wmic", "winrm"])):
            return {
                "event_type": "lateral_movement_remote_service",
                "category": "lateral_movement",
                "severity": "high",
                "risk": 85,
                "is_suspicious": True,
                "description": f"Inbound lateral movement pivot detected from remote host {ip_addr} targeting {share_name or 'Remote Logon'}.",
                "mitre_tactic": "Lateral Movement",
                "mitre_technique_id": "T1021.002",
                "mitre_technique_name": "Remote Services: SMB/Windows Admin Shares",
            }
    return None


def detect_stage11_collection(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 11: Collection (T1560 - Archive Collected Data / T1115 - Clipboard Data)"""
    if event_id in [4688, 1]:
        archive_tools = ["7z.exe", "winrar.exe", "tar.exe", "zip.exe", "compress-archive", "get-clipboard"]
        if any(tool in event_text for tool in archive_tools):
            return {
                "event_type": "collection_data_archived",
                "category": "collection",
                "severity": "medium",
                "risk": 60,
                "is_suspicious": True,
                "description": "Sensitive file archiving or clipboard snooping utility executed for data staging.",
                "mitre_tactic": "Collection",
                "mitre_technique_id": "T1560",
                "mitre_technique_name": "Archive Collected Data",
            }
    return None


def detect_stage12_c2_beaconing(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 12: Command and Control (T1071 - Application Layer Protocol / Non-standard Ports)"""
    if event_id in [3, 5156]:
        c2_ports = ["4444", "1337", "8888", "9001", "6667"]
        suspicious_exes = ["powershell", "cmd.exe", "certutil", "rundll32"]
        dest_port = str(msg_data.get("DestinationPort") or msg_data.get("DestPort") or "")

        has_c2_port = any(p in event_text or p == dest_port for p in c2_ports)
        has_c2_exe = any(exe in event_text for exe in suspicious_exes)
        is_localhost = "127.0.0.1" in event_text or "::1" in event_text

        if (has_c2_port or has_c2_exe) and not is_localhost:
            return {
                "event_type": "c2_socket_beacon",
                "category": "network",
                "severity": "high",
                "risk": 85,
                "is_suspicious": True,
                "description": "Suspicious outbound network socket connection flagged on C2 port or script interpreter.",
                "mitre_tactic": "Command and Control",
                "mitre_technique_id": "T1071",
                "mitre_technique_name": "Application Layer Protocol",
            }
    return None


def detect_stage13_exfiltration(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 13: Exfiltration (T1567 - Exfiltration Over Web Service / Mega / Curl Upload)"""
    exfil_destinations = ["mega.nz", "dropbox.com", "anonfiles.com", "file transfer", "upload", "curl.exe -f"]
    if (event_id in [3, 22] and any(dest in event_text for dest in exfil_destinations)) or (
        event_id in [4688, 1] and "curl" in event_text and any(flag in event_text for flag in ["-t", "--upload-file", "-x post"])
    ):
        return {
            "event_type": "data_exfiltration_channel",
            "category": "network",
            "severity": "critical",
            "risk": 90,
            "is_suspicious": True,
            "description": "Outbound data transfer or HTTP upload observed targeting external storage provider.",
            "mitre_tactic": "Exfiltration",
            "mitre_technique_id": "T1567",
            "mitre_technique_name": "Exfiltration Over Web Service",
        }
    return None


def detect_stage14_impact(event_id: int, event_text: str, msg_data: dict) -> Optional[Dict[str, Any]]:
    """Stage 14: Impact (T1490 - Inhibit System Recovery / Ransomware)"""
    if event_id in [4688, 1]:
        cmd = str(msg_data.get("CommandLine") or event_text).lower()
        image = str(msg_data.get("NewProcessName") or msg_data.get("Image") or "").lower()

        is_vssadmin_tamper = "vssadmin" in image and ("delete" in cmd and "shadow" in cmd)
        is_wmic_shadow = "wmic" in image and ("shadowcopy" in cmd and "delete" in cmd)
        is_bcdedit_tamper = "bcdedit" in image and ("recoveryenabled" in cmd or "ignoreallfailures" in cmd)
        is_wbadmin_delete = "wbadmin" in image and ("delete" in cmd and "catalog" in cmd)

        if is_vssadmin_tamper or is_wmic_shadow or is_bcdedit_tamper or is_wbadmin_delete:
            return {
                "event_type": "inhibit_system_recovery",
                "category": "impact",
                "severity": "critical",
                "risk": 98,
                "is_suspicious": True,
                "mitre_tactic": "Impact",
                "mitre_technique_id": "T1490",
                "mitre_technique_name": "Inhibit System Recovery",
                "description": f"Ransomware/Impact activity detected: Command attempted to disable or delete recovery backups ({cmd[:120]}).",
            }
    return None


class RuleEngine:

    RULES: Dict[int, Dict[str, Any]] = {
        4624: {
            "rule_id": "WIN-AUTH-001",
            "event_type": "successful_login",
            "category": "authentication",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "A user successfully logged on to the computer.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        4625: {
            "rule_id": "WIN-AUTH-002",
            "event_type": "failed_login",
            "category": "authentication",
            "severity": "medium",
            "risk": 40,
            "is_suspicious": True,
            "description": "An account failed to log on (bad password, invalid username, or logon restriction).",
            "mitre_tactic": "Credential Access",
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
        },
        4634: {
            "rule_id": "WIN-AUTH-005",
            "event_type": "user_logoff",
            "category": "authentication",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "An account was logged off.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        4672: {
            "rule_id": "WIN-AUTH-003",
            "event_type": "special_privileges_assigned",
            "category": "privilege",
            "severity": "low",
            "risk": 10,
            "is_suspicious": False,
            "description": "Special administrative privileges assigned to logon session.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        4740: {
            "rule_id": "WIN-AUTH-004",
            "event_type": "account_lockout",
            "category": "authentication",
            "severity": "high",
            "risk": 65,
            "is_suspicious": True,
            "description": "User account locked out due to multiple consecutive logon failures.",
            "mitre_tactic": "Credential Access",
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
        },
        5379: {
            "rule_id": "WIN-CRED-READ-001",
            "event_type": "credential_manager_read",
            "category": "authentication",
            "severity": "info",
            "risk": 5,
            "is_suspicious": False,
            "description": "Credentials were read from the Windows Credential Manager.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        4720: {
            "rule_id": "WIN-PERS-001",
            "event_type": "user_account_created",
            "category": "account_management",
            "severity": "medium",
            "risk": 45,
            "is_suspicious": True,
            "description": "A new local user account was created on the system.",
            "mitre_tactic": "Persistence",
            "mitre_technique_id": "T1136.001",
            "mitre_technique_name": "Create Account: Local Account",
        },
        4728: {
            "rule_id": "WIN-PERS-002",
            "event_type": "member_added_to_global_group",
            "category": "account_management",
            "severity": "high",
            "risk": 70,
            "is_suspicious": True,
            "description": "A user was added to a security-enabled global group.",
            "mitre_tactic": "Persistence",
            "mitre_technique_id": "T1098",
            "mitre_technique_name": "Account Manipulation",
        },
        4732: {
            "rule_id": "WIN-PRIV-001",
            "event_type": "member_added_to_local_group",
            "category": "account_management",
            "severity": "high",
            "risk": 75,
            "is_suspicious": True,
            "description": "A user was added to an administrative local group (e.g., Administrators).",
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique_id": "T1098.007",
            "mitre_technique_name": "Account Manipulation: Additional Local or Domain Groups",
        },
        4738: {
            "rule_id": "WIN-PERS-003",
            "event_type": "user_account_modified",
            "category": "account_management",
            "severity": "low",
            "risk": 15,
            "is_suspicious": False,
            "description": "A user account was modified.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        4697: {
            "rule_id": "WIN-PERS-004",
            "event_type": "service_installed_security",
            "category": "persistence",
            "severity": "high",
            "risk": 70,
            "is_suspicious": True,
            "description": "A new service was installed in the system (Security audit).",
            "mitre_tactic": "Persistence",
            "mitre_technique_id": "T1543.003",
            "mitre_technique_name": "Create or Modify System Process: Windows Service",
        },
        7045: {
            "rule_id": "WIN-PERS-005",
            "event_type": "service_installed_system",
            "category": "persistence",
            "severity": "high",
            "risk": 70,
            "is_suspicious": True,
            "description": "A new service was installed in the system (System event).",
            "mitre_tactic": "Persistence",
            "mitre_technique_id": "T1543.003",
            "mitre_technique_name": "Create or Modify System Process: Windows Service",
        },
        104: {
            "rule_id": "WIN-EVA-002",
            "event_type": "event_log_cleared",
            "category": "defense_evasion",
            "severity": "high",
            "risk": 85,
            "is_suspicious": True,
            "description": "An event log file was cleared.",
            "mitre_tactic": "Defense Evasion",
            "mitre_technique_id": "T1070.001",
            "mitre_technique_name": "Indicator Removal: Clear Windows Event Logs",
        },
        1102: {
            "rule_id": "WIN-EVA-001",
            "event_type": "security_log_cleared",
            "category": "defense_evasion",
            "severity": "critical",
            "risk": 90,
            "is_suspicious": True,
            "description": "The Windows Security audit log was cleared by a user.",
            "mitre_tactic": "Defense Evasion",
            "mitre_technique_id": "T1070.001",
            "mitre_technique_name": "Indicator Removal: Clear Windows Event Logs",
        },
        4688: {
            "rule_id": "WIN-EXEC-001",
            "event_type": "process_creation",
            "category": "execution",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "A standard Windows process was created.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        4104: {
            "rule_id": "WIN-PS-001",
            "event_type": "powershell_scriptblock",
            "category": "powershell",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "A routine PowerShell script block was executed.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        4103: {
            "rule_id": "WIN-PS-002",
            "event_type": "powershell_module_logging",
            "category": "powershell",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "PowerShell pipeline execution details logged.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        4798: {
            "rule_id": "WIN-DISC-001",
            "event_type": "user_group_enumeration",
            "category": "discovery",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "User local group membership was inspected.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        5156: {
            "rule_id": "WIN-NET-001",
            "event_type": "network_connection_allowed",
            "category": "network",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "Windows Filtering Platform permitted network connection.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        5157: {
            "rule_id": "WIN-NET-002",
            "event_type": "network_connection_blocked",
            "category": "network",
            "severity": "low",
            "risk": 5,
            "is_suspicious": False,
            "description": "Windows Filtering Platform blocked a connection.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        1: {
            "rule_id": "SYS-EXEC-001",
            "event_type": "sysmon_process_create",
            "category": "execution",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "Sysmon Event ID 1: Process created.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        2: {
            "rule_id": "SYS-TIMESTOMP-001",
            "event_type": "file_timestomp",
            "category": "defense_evasion",
            "severity": "low",
            "risk": 15,
            "is_suspicious": False,
            "description": "Sysmon Event ID 2: A process modified file creation time.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        3: {
            "rule_id": "SYS-NET-001",
            "event_type": "sysmon_network_connect",
            "category": "network",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "Sysmon Event ID 3: Network connection detected.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        5: {
            "rule_id": "SYS-PROC-TERM-001",
            "event_type": "process_terminated",
            "category": "execution",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "Sysmon Event ID 5: Process terminated.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        7: {
            "rule_id": "SYS-DEF-001",
            "event_type": "sysmon_image_loaded",
            "category": "defense_evasion",
            "severity": "low",
            "risk": 10,
            "is_suspicious": False,
            "description": "Sysmon Event ID 7: Image/DLL loaded into process space.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        10: {
            "rule_id": "SYS-PROC-ACCESS-001",
            "event_type": "process_access",
            "category": "privilege_escalation",
            "severity": "low",
            "risk": 15,
            "is_suspicious": False,
            "description": "Sysmon Event ID 10: Process accessed another process.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        11: {
            "rule_id": "SYS-PERS-001",
            "event_type": "sysmon_file_create",
            "category": "file_system",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "Sysmon Event ID 11: File created by process.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        12: {
            "rule_id": "SYS-PERS-002",
            "event_type": "sysmon_registry_create_delete",
            "category": "persistence",
            "severity": "low",
            "risk": 15,
            "is_suspicious": False,
            "description": "Sysmon Event ID 12: Registry object created or deleted.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        13: {
            "rule_id": "SYS-PERS-003",
            "event_type": "sysmon_registry_value_set",
            "category": "persistence",
            "severity": "low",
            "risk": 15,
            "is_suspicious": False,
            "description": "Sysmon Event ID 13: Registry value modified.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        22: {
            "rule_id": "SYS-DISC-001",
            "event_type": "sysmon_dns_query",
            "category": "dns",
            "severity": "info",
            "risk": 0,
            "is_suspicious": False,
            "description": "Sysmon Event ID 22: Routine DNS resolution query.",
            "mitre_tactic": None,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
        },
        1116: {
            "rule_id": "DEF-MALW-001",
            "event_type": "defender_malware_detected",
            "category": "defense_evasion",
            "severity": "high",
            "risk": 80,
            "is_suspicious": True,
            "description": "Microsoft Defender detected active malware or suspicious code.",
            "mitre_tactic": "Execution",
            "mitre_technique_id": "T1204",
            "mitre_technique_name": "User Execution: Malicious File",
        },
        5001: {
            "rule_id": "DEF-EVA-001",
            "event_type": "defender_realtime_disabled",
            "category": "defense_evasion",
            "severity": "critical",
            "risk": 95,
            "is_suspicious": True,
            "description": "Microsoft Defender Antivirus real-time protection was disabled.",
            "mitre_tactic": "Defense Evasion",
            "mitre_technique_id": "T1562.001",
            "mitre_technique_name": "Impair Defenses: Disable or Modify Tools",
        },
        5861: {
            "rule_id": "WMI-PERS-001",
            "event_type": "wmi_event_consumer_registered",
            "category": "persistence",
            "severity": "high",
            "risk": 75,
            "is_suspicious": True,
            "description": "A WMI EventConsumer was registered (fileless persistence).",
            "mitre_tactic": "Persistence",
            "mitre_technique_id": "T1546.003",
            "mitre_technique_name": "Event Triggered Execution: WMI Event Subscription",
        },
    }

    @classmethod
    def analyze_event(
        cls,
        event_or_id: Any,
        channel: str = "Security",
        message_data: Optional[Dict[str, Any]] = None,
        raw_message: str = "",
        **kwargs: Any
    ) -> Dict[str, Any]:
        """Analyzes an event, safely returning full normalized classification across all 14 stages."""
        if isinstance(event_or_id, dict):
            raw_event = event_or_id
            event_id = raw_event.get("event_id", 0)
            channel = str(raw_event.get("channel") or channel)
            msg_data_in = raw_event.get("message_data") or {}
            raw_message = str(raw_event.get("raw_message") or "")
        else:
            event_id = event_or_id
            msg_data_in = message_data or kwargs.get("raw_event", {}).get("message_data", {})
            raw_message = raw_message or kwargs.get("raw_event", {}).get("raw_message", "")

        try:
            event_id_int = int(event_id)
        except (ValueError, TypeError):
            event_id_int = 0

        # NORMALIZE TEXT FOR CORRELATION
        msg_data_text = extract_text(msg_data_in)
        raw_msg_str = str(raw_message or "")
        event_text = (raw_msg_str + " " + msg_data_text).lower()

        # RUN HEURISTIC DETECTORS ACROSS ALL 14 MITRE STAGES
        # Stage 14: Impact (Highest Severity Priority)
        impact_res = detect_stage14_impact(event_id_int, event_text, msg_data_in)
        if impact_res:
            return cls._wrap_result(impact_res, event_id_int, "WIN-IMP-001")

        # Stage 13: Exfiltration
        exfil_res = detect_stage13_exfiltration(event_id_int, event_text, msg_data_in)
        if exfil_res:
            return cls._wrap_result(exfil_res, event_id_int, "WIN-EXF-001")

        # Stage 12: Command and Control
        c2_res = detect_stage12_c2_beaconing(event_id_int, event_text, msg_data_in)
        if c2_res:
            return cls._wrap_result(c2_res, event_id_int, "WIN-C2-001")

        # Stage 11: Collection
        coll_res = detect_stage11_collection(event_id_int, event_text, msg_data_in)
        if coll_res:
            return cls._wrap_result(coll_res, event_id_int, "WIN-COL-001")

        # Stage 10: Lateral Movement
        lateral_res = detect_stage10_lateral_movement(event_id_int, event_text, msg_data_in)
        if lateral_res:
            return cls._wrap_result(lateral_res, event_id_int, "WIN-LAT-001")

        # Stage 7: Defense Evasion
        eva_res = detect_stage7_defense_evasion(event_id_int, event_text, msg_data_in)
        if eva_res:
            return cls._wrap_result(eva_res, event_id_int, "WIN-EVA-HEUR")

        # Stage 8: Credential Access
        cred_res = detect_stage8_credential_access(event_id_int, event_text, msg_data_in)
        if cred_res:
            return cls._wrap_result(cred_res, event_id_int, "WIN-CRED-HEUR")

        # Stage 6: Privilege Escalation
        priv_res = detect_stage6_priv_escalation(event_id_int, event_text, msg_data_in)
        if priv_res:
            return cls._wrap_result(priv_res, event_id_int, "WIN-PRIV-HEUR")

        # Stage 5: Persistence
        pers_res = detect_stage5_persistence(event_id_int, event_text, msg_data_in)
        if pers_res:
            return cls._wrap_result(pers_res, event_id_int, "WIN-PERS-HEUR")

        # Stage 4: Execution
        exec_res = detect_stage4_execution(event_id_int, event_text, msg_data_in)
        if exec_res:
            return cls._wrap_result(exec_res, event_id_int, "WIN-EXEC-HEUR")

        # Stage 9: Discovery
        disc_res = detect_stage9_discovery(event_id_int, event_text, msg_data_in)
        if disc_res:
            return cls._wrap_result(disc_res, event_id_int, "WIN-DISC-HEUR")

        # Stage 3: Initial Access
        init_res = detect_stage3_initial_access(event_id_int, event_text, msg_data_in)
        if init_res:
            return cls._wrap_result(init_res, event_id_int, "WIN-INIT-HEUR")

        # Stage 2: Resource Development
        res_dev_res = detect_stage2_resource_dev(event_id_int, event_text, msg_data_in)
        if res_dev_res:
            return cls._wrap_result(res_dev_res, event_id_int, "WIN-RESD-001")

        # Stage 1: Reconnaissance
        recon_res = detect_stage1_reconnaissance(event_id_int, event_text, msg_data_in)
        if recon_res:
            return cls._wrap_result(recon_res, event_id_int, "WIN-RECON-001")

        # FALLBACK TO BASE STATIC RULES TABLE
        rule = cls.RULES.get(event_id_int)
        if not rule:
            clean_ch = channel.split("/")[-1].replace("Operational", "").replace("-", " ").strip()
            cat = "sysmon" if "sysmon" in channel.lower() else "security" if "security" in channel.lower() else "system"
            return {
                "rule_id": None,
                "rule_name": f"{clean_ch} Event {event_id_int}",
                "event_type": f"event_{event_id_int}",
                "category": cat,
                "severity": "info",
                "risk": 0,
                "is_suspicious": False,
                "description": raw_message or f"Telemetry captured from {channel} (Event ID {event_id_int}).",
                "mitre_tactic": None,
                "mitre_technique_id": None,
                "mitre_technique_name": None,
            }

        return {
            "rule_id": rule.get("rule_id"),
            "rule_name": rule.get("event_type", "windows_event"),
            "event_type": rule.get("event_type", "windows_event"),
            "category": rule.get("category", "unknown"),
            "severity": rule.get("severity", "info"),
            "risk": rule.get("risk", 0),
            "is_suspicious": rule.get("is_suspicious", False),
            "description": rule.get("description", ""),
            "mitre_tactic": rule.get("mitre_tactic"),
            "mitre_technique_id": rule.get("mitre_technique_id"),
            "mitre_technique_name": rule.get("mitre_technique_name"),
        }

    @staticmethod
    def _wrap_result(result: Dict[str, Any], event_id: int, fallback_rule_id: str) -> Dict[str, Any]:
        return {
            "rule_id": result.get("rule_id", fallback_rule_id),
            "rule_name": result.get("event_type", f"event_{event_id}"),
            "event_type": result.get("event_type", f"event_{event_id}"),
            "category": result.get("category", "threat_detection"),
            "severity": result.get("severity", "medium"),
            "risk": result.get("risk", 50),
            "is_suspicious": result.get("is_suspicious", True),
            "description": result.get("description", "MITRE ATT&CK adversary technique matched."),
            "mitre_tactic": result.get("mitre_tactic"),
            "mitre_technique_id": result.get("mitre_technique_id"),
            "mitre_technique_name": result.get("mitre_technique_name"),
        }


def process_event(raw_event: dict, db=None) -> dict:
    result = RuleEngine.analyze_event(raw_event)
    return {
        "event_id": raw_event.get("event_id"),
        "computer": raw_event.get("computer", "Unknown Host"),
        "is_suspicious": result.get("is_suspicious", False),
        "severity": result.get("severity", "info"),
        "risk": result.get("risk", 0),
        "rule_id": result.get("rule_id"),
        "rule_name": result.get("rule_name"),
        "event_type": result.get("event_type", "windows_event"),
        "category": result.get("category", "unknown"),
        "mitre_tactic": result.get("mitre_tactic"),
        "mitre_technique_id": result.get("mitre_technique_id"),
        "mitre_technique_name": result.get("mitre_technique_name"),
        "analysis_reason": result.get("description", ""),
        "timestamp": raw_event.get("timestamp"),
    }


try:
    rule_engine = RuleEngine()
except TypeError:
    rule_engine = RuleEngine