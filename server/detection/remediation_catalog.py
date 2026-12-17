# server/detection/remediation_catalog.py
from typing import Any, Dict

REMEDIATION_RUNBOOKS: Dict[str, Dict[str, Any]] = {
    "T1110": {
        "technique_name": "Brute Force",
        "attacker_intent": (
            "Attacker is attempting automated password guessing or credential"
            " spraying against endpoint authentication services."
        ),
        "containment_playbook": [
            "Lock the targeted account temporarily to halt authentication attempts.",
            "Inspect active network connections targeting RDP (3389), SMB (445), or WinRM (5985).",
            "Add source IP to the perimeter or host firewall blocklist.",
        ],
        "remediation_commands": [
            'net user <TARGET_USER> /active:no',
            (
                'netsh advfirewall firewall add rule name="Block_Attacker_IP"'
                ' dir=in action=block remoteip=<ATTACKER_IP>'
            ),
            (
                "Get-NetTCPConnection -State Established | Where-Object"
                " {$_.RemotePort -in @(3389, 445, 5985)}"
            ),
        ],
    },
    "T1078": {
        "technique_name": "Valid Accounts",
        "attacker_intent": (
            "Attacker leveraged compromised credentials to establish a valid"
            " session with administrative rights."
        ),
        "containment_playbook": [
            "Immediately invalidate all active Kerberos and NTLM session tokens.",
            "Reset user password and force MFA re-enrollment.",
            "Audit scheduled tasks and active services created during this logon session.",
        ],
        "remediation_commands": [
            "Revoke-AzureADUserAllRefreshToken -ObjectId <USER_OBJECT_ID>",
            "klist purge",
            'Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4672} -MaxEvents 5 | Format-List',
        ],
    },
    "T1078.002": {
        "technique_name": "Valid Accounts: Domain Accounts",
        "attacker_intent": (
            "Attacker escalated local workstation presence to Domain Admin or"
            " elevated group authority."
        ),
        "containment_playbook": [
            "Isolate the workstation from the domain network to prevent lateral movement.",
            "Disable compromised privileged account in Active Directory.",
            "Review Domain Controller security logs for DCSync or replication requests.",
        ],
        "remediation_commands": [
            'Disable-ADAccount -Identity "<USERNAME>"',
            (
                "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled"
                " True"
            ),
            (
                'netsh advfirewall firewall add rule name="SOC_ISOLATION"'
                " dir=out action=block"
            ),
        ],
    },
    "T1059": {
        "technique_name": "Command and Scripting Interpreter",
        "attacker_intent": (
            "Attacker executed encoded PowerShell or CMD instructions to bypass"
            " defenses or run payload scripts."
        ),
        "containment_playbook": [
            "Terminate the parent and child process hierarchy immediately.",
            "Extract command-line parameters and decoded base64 strings from event 4104.",
            "Inspect the working directory for dropped binaries or scripts.",
        ],
        "remediation_commands": [
            "Stop-Process -Id <SUSPICIOUS_PID> -Force",
            'Get-CimInstance Win32_Process | Where-Object {$_.CommandLine -match "powershell|-enc"} | Select ProcessId, CommandLine',
            (
                'Get-WinEvent -FilterHashtable @{LogName="Microsoft-Windows-PowerShell/Operational";'
                " Id=4104} -MaxEvents 3"
            ),
        ],
    },
}


def enrich_with_remediation(
    technique_id: str,
) -> Dict[str, Any]:
  """Returns actionable runbooks and remediation CLI commands for a technique."""
  return REMEDIATION_RUNBOOKS.get(
      technique_id,
      {
          "technique_name": "Generic Threat Event",
          "attacker_intent": (
              "Suspicious activity detected requiring analyst review."
          ),
          "containment_playbook": [
              "Inspect host process tree and active network sockets."
          ],
          "remediation_commands": [
              "Get-Process | Sort-Object CPU -Descending | Select -First 10"
          ],
      },
  )