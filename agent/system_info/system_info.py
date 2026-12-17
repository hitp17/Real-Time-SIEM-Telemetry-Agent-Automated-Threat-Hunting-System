import getpass
import platform
import socket
import uuid
from typing import Optional

import psutil


class SystemInfo:
    """
    Collects information about the endpoint running the AI SOC Agent.
    """

    @staticmethod
    def get_hostname() -> str:
        return socket.gethostname()

    @staticmethod
    def get_username() -> str:
        try:
            return getpass.getuser()
        except Exception:
            return "UNKNOWN"

    @staticmethod
    def get_os_name() -> str:
        system = platform.system()

        if system == "Windows":
            return "Windows"

        if system == "Linux":
            return "Linux"

        if system == "Darwin":
            return "macOS"

        return system or "UNKNOWN"

    @staticmethod
    def get_os_version() -> str:
        return platform.version() or "UNKNOWN"

    @staticmethod
    def get_os_release() -> str:
        return platform.release() or "UNKNOWN"

    @staticmethod
    def get_architecture() -> str:
        return platform.machine() or "UNKNOWN"

    @staticmethod
    def get_mac_address() -> str:
        mac = uuid.getnode()

        mac_address = ":".join(
            f"{(mac >> shift) & 0xff:02X}"
            for shift in range(40, -1, -8)
        )

        return mac_address

    @staticmethod
    def get_local_ip() -> str:
        """
        Attempts to determine the endpoint's local IPv4 address.

        Uses a UDP socket to determine the preferred local interface
        without sending application data to the destination.
        """

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        try:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]

        except OSError:
            return "127.0.0.1"

        finally:
            sock.close()

    @staticmethod
    def get_machine_guid() -> Optional[str]:
        """
        Retrieves the Windows MachineGuid.

        Returns None on non-Windows systems or if the value
        cannot be read.
        """

        if platform.system() != "Windows":
            return None

        try:
            import winreg

            registry_path = r"SOFTWARE\Microsoft\Cryptography"

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                registry_path
            ) as key:

                value, _ = winreg.QueryValueEx(
                    key,
                    "MachineGuid"
                )

                return str(value)

        except (OSError, FileNotFoundError):
            return None

    @staticmethod
    def get_cpu_count() -> Optional[int]:
        return psutil.cpu_count(logical=True)

    @classmethod
    def collect(cls) -> dict:
        """
        Collect all endpoint information and return it
        as a dictionary.
        """

        return {
            "hostname": cls.get_hostname(),
            "username": cls.get_username(),
            "os_name": cls.get_os_name(),
            "os_version": cls.get_os_version(),
            "os_release": cls.get_os_release(),
            "architecture": cls.get_architecture(),
            "ip_address": cls.get_local_ip(),
            "mac_address": cls.get_mac_address(),
            "machine_guid": cls.get_machine_guid(),
            "cpu_count": cls.get_cpu_count(),
        }