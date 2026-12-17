import getpass
import platform
import socket
import uuid


class SystemInfoCollector:
    """
    Collect basic system information from the endpoint.
    """

    @staticmethod
    def get_hostname() -> str:
        return socket.gethostname()

    @staticmethod
    def get_username() -> str:
        try:
            return getpass.getuser()
        except Exception:
            return "unknown"

    @staticmethod
    def get_os_name() -> str:
        return platform.system()

    @staticmethod
    def get_os_version() -> str:
        return platform.version()

    @staticmethod
    def get_os_release() -> str:
        return platform.release()

    @staticmethod
    def get_architecture() -> str:
        return platform.machine()

    @staticmethod
    def get_cpu_count() -> int:
        return __import__("os").cpu_count() or 0

    @staticmethod
    def get_ip_address() -> str:
        try:
            hostname = socket.gethostname()

            ip_address = socket.gethostbyname(
                hostname
            )

            return ip_address

        except Exception:
            return "127.0.0.1"

    @staticmethod
    def get_mac_address() -> str:
        try:
            mac = uuid.getnode()

            mac_address = ":".join(
                f"{(mac >> shift) & 0xff:02x}"
                for shift in range(
                    40,
                    -1,
                    -8
                )
            )

            return mac_address

        except Exception:
            return "unknown"

    @classmethod
    def collect(cls) -> dict:

        return {
            "hostname": cls.get_hostname(),
            "username": cls.get_username(),
            "os_name": cls.get_os_name(),
            "os_version": cls.get_os_version(),
            "os_release": cls.get_os_release(),
            "architecture": cls.get_architecture(),
            "cpu_count": cls.get_cpu_count(),
            "ip_address": cls.get_ip_address(),
            "mac_address": cls.get_mac_address(),
        }