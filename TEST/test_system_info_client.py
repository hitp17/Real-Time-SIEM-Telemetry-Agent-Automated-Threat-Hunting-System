from agent.system_info.system_info_client import (
    SystemInfoClient,
)


SERVER_URL = "http://127.0.0.1:8000"


def main():

    print("=" * 60)
    print("SYSTEM INFORMATION CLIENT TEST")
    print("=" * 60)

    client = SystemInfoClient(
        server_url=SERVER_URL
    )

    success = client.send_system_info()

    print(
        f"System information sent: {success}"
    )

    print("=" * 60)


if __name__ == "__main__":
    main()