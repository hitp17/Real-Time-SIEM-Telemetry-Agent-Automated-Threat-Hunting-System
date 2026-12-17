# agent/services/playbook_runner.py
import logging
import subprocess
from typing import Any, Dict

logger = logging.getLogger(__name__)


class PlaybookRunner:
  """Executes local operating system containment and active response actions."""

  @staticmethod
  def isolate_host(soc_server_ip: str = "127.0.0.1") -> Dict[str, Any]:
    """Isolates the host by blocking all inbound/outbound network traffic

    except traffic to the AI-SOC server to prevent lateral movement.
    """
    logger.warning("[SOAR] Executing Host Network Isolation Playbook...")
    commands = [
        # 1. Enable Windows Firewall profiles
        'netsh advfirewall set allprofiles state on',
        # 2. Block outbound traffic by default
        'netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound',
        # 3. Allow SOC server outbound communication so the agent stays online
        (
            'netsh advfirewall firewall add rule name="AI_SOC_C2_WHITELIST"'
            f' dir=out action=allow remoteip={soc_server_ip}'
        ),
    ]

    results = []
    for cmd in commands:
      try:
        proc = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=10
        )
        results.append({
            "command": cmd,
            "success": proc.returncode == 0,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        })
      except Exception as e:
        results.append({"command": cmd, "success": False, "error": str(e)})

    return {"action": "isolate_host", "executed": results}

  @staticmethod
  def terminate_process(pid: int) -> Dict[str, Any]:
    """Forcefully terminates a malicious process tree by PID."""
    logger.warning(f"[SOAR] Terminating malicious process PID: {pid}")
    cmd = f"taskkill /F /T /PID {pid}"
    try:
      proc = subprocess.run(
          cmd, shell=True, capture_output=True, text=True, timeout=5
      )
      return {
          "action": "terminate_process",
          "pid": pid,
          "success": proc.returncode == 0,
          "output": proc.stdout.strip() or proc.stderr.strip(),
      }
    except Exception as e:
      return {"action": "terminate_process", "pid": pid, "error": str(e)}

  @staticmethod
  def disable_local_user(username: str) -> Dict[str, Any]:
    """Locks a local user account suspected of credential compromise."""
    logger.warning(
        f"[SOAR] Locking compromised local user account: {username}"
    )
    cmd = f"net user {username} /active:no"
    try:
      proc = subprocess.run(
          cmd, shell=True, capture_output=True, text=True, timeout=5
      )
      return {
          "action": "disable_local_user",
          "username": username,
          "success": proc.returncode == 0,
          "output": proc.stdout.strip() or proc.stderr.strip(),
      }
    except Exception as e:
      return {
          "action": "disable_local_user",
          "username": username,
          "error": str(e),
      }