# agent/services/soar_engine.py
import logging
import subprocess
from typing import Any, Dict, List, Optional

logger = logging.getLogger("SOAREngine")


class SOAREngine:
    """
    Client-side host containment engine that translates SOAR directives
    into operating system actions via PowerShell and system CLI tools.
    """

    def __init__(self, soc_server_ip: str = "127.0.0.1"):
        self.soc_server_ip = soc_server_ip

    def execute_playbook(self, playbook: Dict[str, Any]) -> List[Dict[str, Any]]:
        results = []
        actions = playbook.get("actions", [])
        host = playbook.get("host", "localhost")

        logger.warning(f"[SOAR] Executing active containment playbook for {host}...")

        for action in actions:
            action_type = action.get("action_type")
            params = action.get("parameters", {})

            if action_type == "ISOLATE_HOST":
                server_ip = params.get("server_ip", self.soc_server_ip)
                res = self.isolate_host(server_ip)
            elif action_type == "QUARANTINE_CREDENTIALS":
                user = params.get("target_user", "TargetAdmin")
                res = self.quarantine_user(user)
            elif action_type == "KILL_PROCESS_TREE":
                proc = params.get("process_name", "powershell.exe")
                res = self.kill_process(proc)
            else:
                res = {"action_type": action_type, "success": False, "error": "Unknown action type"}

            results.append(res)

        return results

    def isolate_host(self, soc_server_ip: str) -> Dict[str, Any]:
        """Blocks all outbound/inbound traffic except the SOC server."""
        logger.warning(f"[SOAR ACTION] Severing network except to SOC {soc_server_ip}...")
        commands = [
            "netsh advfirewall set allprofiles state on",
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound",
            f'netsh advfirewall firewall add rule name="SOC_EXEMPTION" dir=out action=allow remoteip={soc_server_ip}',
        ]
        logs = []
        success = True
        for cmd in commands:
            try:
                proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
                logs.append(proc.stdout.strip())
                if proc.returncode != 0:
                    success = False
            except Exception as e:
                success = False
                logs.append(str(e))

        return {"action": "ISOLATE_HOST", "success": success, "logs": logs}

    def quarantine_user(self, username: str) -> Dict[str, Any]:
        """Disables the local compromised account."""
        logger.warning(f"[SOAR ACTION] Disabling compromised local user: {username}...")
        cmd = f"net user {username} /active:no"
        try:
            proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
            return {"action": "QUARANTINE_CREDENTIALS", "success": proc.returncode == 0, "output": proc.stdout.strip() or proc.stderr.strip()}
        except Exception as e:
            return {"action": "QUARANTINE_CREDENTIALS", "success": False, "error": str(e)}

    def kill_process(self, process_name: str) -> Dict[str, Any]:
        """Terminates suspicious process hierarchy."""
        logger.warning(f"[SOAR ACTION] Killing process tree: {process_name}...")
        cmd = f"taskkill /F /IM {process_name} /T"
        try:
            proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
            return {"action": "KILL_PROCESS_TREE", "success": proc.returncode == 0, "output": proc.stdout.strip() or proc.stderr.strip()}
        except Exception as e:
            return {"action": "KILL_PROCESS_TREE", "success": False, "error": str(e)}


soar_engine = SOAREngine()