from agent.authentication import AuthenticationManager
from agent.config import settings
from agent.authentication.register import RegisterAgent

def main():
    print("=" * 60)
    print("AI SOC Agent")
    print("=" * 60)

    print(f"Agent Name : {settings.AGENT_NAME}")
    print(f"Version    : {settings.AGENT_VERSION}")
    print(f"Server     : {settings.SERVER_URL}")

    print("-" * 60)

    # Initialize authentication manager inside main
    auth = AuthenticationManager()

    # Perform authentication check and register if not authenticated
    if not auth.authenticate():
        print("[*] Authentication failed. Registering agent...")
        RegisterAgent().register()

    print("=" * 60)


if __name__ == "__main__":
    main()