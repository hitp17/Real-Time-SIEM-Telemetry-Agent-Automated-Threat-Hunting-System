import asyncio
import json
import logging

import websockets
from websockets.exceptions import ConnectionClosedError, ConnectionClosedOK

# Configure logging format
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("SOCAlertClient")

# Configuration (Ensure this matches your FastAPI router prefix, e.g., /api/v1/ws/events)
WS_URL = "ws://localhost:8000/api/v1/ws/events"
RECONNECT_DELAY_SECONDS = 5


def render_alert(event_payload: dict) -> None:
    """Formats and prints incoming security alert payloads."""
    severity = str(event_payload.get("severity", "info")).upper()
    computer = event_payload.get("computer") or event_payload.get("agent_id") or "Unknown Host"
    event_id = event_payload.get("event_id", "N/A")
    technique_id = event_payload.get("mitre_technique_id") or "N/A"
    technique_name = event_payload.get("mitre_technique_name") or "N/A"
    reason = event_payload.get("analysis_reason") or event_payload.get("raw_message") or "No description provided."
    timestamp = event_payload.get("received_at") or event_payload.get("timestamp") or "N/A"

    # Severity Banner Formatting
    banner = "=" * 60
    print(f"\n{banner}")
    print(f"🚨 [NEW SECURITY ALERT] - Severity: {severity}")
    print(f"{banner}")
    print(f"  • Host / Computer  : {computer}")
    print(f"  • Event ID         : {event_id}")
    print(f"  • MITRE Technique  : {technique_id} ({technique_name})")
    print(f"  • Trigger Reason   : {reason}")
    print(f"  • Received Time    : {timestamp}")
    print(f"{banner}\n")


async def listen_for_alerts():
    """Establishes an auto-reconnecting WebSocket connection to the SOC backend."""
    while True:
        try:
            logger.info(f"Connecting to SOC WebSocket server at {WS_URL}...")
            async with websockets.connect(WS_URL) as websocket:
                logger.info("✅ Connected to WebSocket feed! Listening for live security events...\n")

                async for message in websocket:
                    try:
                        data = json.loads(message)

                        # Filter specifically for NEW_SECURITY_EVENT broadcast types or high severity events
                        msg_type = data.get("type")
                        if msg_type in ("NEW_SECURITY_EVENT", "ALERT") or data.get("is_suspicious"):
                            render_alert(data)
                        else:
                            logger.debug(f"Received auxiliary message: {data}")

                    except json.JSONDecodeError:
                        logger.warning(f"Received non-JSON raw message: {message}")

        except (ConnectionClosedError, ConnectionClosedOK) as e:
            logger.warning(f"WebSocket connection closed ({e}). Reconnecting in {RECONNECT_DELAY_SECONDS}s...")
        except Exception as e:
            logger.error(f"Failed to connect to WebSocket ({e}). Retrying in {RECONNECT_DELAY_SECONDS}s...")

        await asyncio.sleep(RECONNECT_DELAY_SECONDS)


if __name__ == "__main__":
    try:
        asyncio.run(listen_for_alerts())
    except KeyboardInterrupt:
        logger.info("Listener stopped manually by user. Exiting.")