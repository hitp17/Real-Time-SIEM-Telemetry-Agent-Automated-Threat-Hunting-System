import os
import sys
import json
import time
import socket
import argparse
import requests
from datetime import datetime, timezone



try:
    import win32evtlog
    import win32con
except ImportError:
    print("[-] Missing pywin32 library. Run: pip install pywin32")
    sys.exit(1)

# Default Server Configuration (Host IP)
SERVER_URL = "http://10.190.50.124:8000"
HOSTNAME = socket.gethostname()
AUTH_CACHE_FILE = "agent_auth.json"


def load_cached_credentials():
    """Loads existing agent credentials to avoid re-enrolling on restart."""
    if os.path.exists(AUTH_CACHE_FILE):
        try:
            with open(AUTH_CACHE_FILE, "r") as f:
                data = json.load(f)
                if data.get("agent_id"):
                    return data.get("agent_id"), data.get("api_key")
        except Exception:
            pass
    return None, None


def save_credentials(agent_id, api_key):
    """Saves approved agent credentials locally."""
    try:
        with open(AUTH_CACHE_FILE, "w") as f:
            json.dump({"agent_id": agent_id, "api_key": api_key, "hostname": HOSTNAME}, f)
    except Exception as e:
        print(f"[!] Warning: Could not cache auth credentials: {e}")


def enroll_and_authorize(server_url, token=None):
    """Handles enrollment token handshake and Admin approval polling."""
    cached_agent_id, cached_api_key = load_cached_credentials()
    if cached_agent_id and not token:
        print(f"[+] Loaded existing authorized credentials for Agent ID: {cached_agent_id}")
        return cached_agent_id, cached_api_key

    if not token:
        token = input("Enter Enrollment Token from SOC Dashboard: ").strip()

    print(f"[*] Contacting SOC Server at {server_url} for enrollment...")

    handshake_payload = {
        "enrollment_token": token,
        "hostname": HOSTNAME,
        "os_info": "Windows",
        "ip_address": socket.gethostbyname(HOSTNAME)
    }

    try:
        r = requests.post(f"{server_url}/api/v1/agents/request-join", json=handshake_payload, timeout=10)
        if r.status_code != 200:
            print(f"[-] Enrollment rejected by server: {r.text}")
            sys.exit(1)
        data = r.json()
        agent_id = data["agent_id"]
        print(f"[+] Handshake acknowledged. Assigned Agent ID: {agent_id}")
    except Exception as e:
        print(f"[-] Connection failed to {server_url}: {e}")
        sys.exit(1)

    print("[*] Waiting for SOC Admin to click [Accept] in Web Dashboard...")
    while True:
        time.sleep(3)
        check_payload = {"agent_id": agent_id, "enrollment_token": token}
        try:
            status_res = requests.post(f"{server_url}/api/v1/agents/check-status", json=check_payload, timeout=5)
            if status_res.status_code == 200:
                status_data = status_res.json()
                app_status = status_data.get("approval_status")

                if app_status == "APPROVED":
                    api_key = status_data.get("api_key")
                    print("\n[+] APPROVAL GRANTED! Saving credentials and starting telemetry...")
                    save_credentials(agent_id, api_key)
                    return agent_id, api_key
                elif app_status == "REJECTED":
                    print("\n[-] Connection request was REJECTED by Admin. Exiting.")
                    sys.exit(1)
                else:
                    print("   [.] Still waiting for Admin approval...", end="\r")
        except Exception:
            pass


def send_batch(server_url, batch, headers):
    """Sends log batch to ingest endpoint with automatic format fallback."""
    if not batch:
        return True

    endpoints = [f"{server_url}/api/v1/events/ingest", f"{server_url}/api/v1/ingest"]
    last_err = None
    for url in endpoints:
        try:
            # 1. Direct list transmission
            res = requests.post(url, json=batch, headers=headers, timeout=6)
            if res.status_code in (200, 202):
                return True
            # 2. Wrapped payload fallback
            elif res.status_code in (422, 400):
                res2 = requests.post(url, json={"events": batch}, headers=headers, timeout=6)
                if res2.status_code in (200, 202):
                    return True
                else:
                    last_err = f"{res2.status_code} - {res2.text}"
            else:
                last_err = f"{res.status_code} - {res.text}"
        except Exception as conn_err:
            last_err = str(conn_err)

    print(f"[-] Transmission failed: {last_err}")
    return False


def get_latest_record_number(channel_handle):
    """Accurately finds the most recent RecordNumber in the log."""
    try:
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        records = win32evtlog.ReadEventLog(channel_handle, flags, 0)
        if records:
            return records[0].RecordNumber
    except Exception:
        pass
    return 0


def stream_logs(server_url, agent_id, api_key):
    """Reads live multi-channel Windows events with independent collection and connection states."""
    headers = {
        "X-Agent-ID": agent_id,
        "Content-Type": "application/json"
    }
    if api_key:
        headers["X-API-Key"] = api_key

    # Native Windows Event Channels
    channels = ["Security", "System", "Application"]
    handles = {}
    last_record_ids = {}

    for ch in channels:
        try:
            h = win32evtlog.OpenEventLog(None, ch)
            handles[ch] = h
            latest_id = get_latest_record_number(h)
            last_record_ids[ch] = latest_id
            print(f"[READY] Monitoring channel: {ch} (Current newest record: {latest_id})")
        except Exception as e:
            print(f"[!] Warning: Channel '{ch}' not accessible: {e}")

    # 1. Startup Connection Heartbeat (Verifies connection on startup)
    heartbeat_event = [{
        "agent_id": agent_id,
        "channel": "Security",
        "event_id": 4624,
        "record_id": int(time.time() * 1000) % 2147483647,
        "computer": HOSTNAME,
        "source": "SOC-Agent-Init",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "raw_message": f"Endpoint node {HOSTNAME} online. Monitoring channels: {list(handles.keys())}.",
        "message_data": {"TargetUserName": "SYSTEM", "LogonType": "0", "Status": "Online"}
    }]
    send_batch(server_url, heartbeat_event, headers)

    print(f"[*] Live event listener active on {HOSTNAME}. Waiting for system telemetry...")

    flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    last_status_check = 0
    last_heartbeat_sent = 0
    is_collecting_active = True

    while True:
        now = time.time()

        # Check server collection instructions every 4 seconds
        if now - last_status_check > 4:
            last_status_check = now
            try:
                check_payload = {"agent_id": agent_id}
                st_res = requests.post(f"{server_url}/api/v1/agents/check-status", json=check_payload, timeout=4)
                if st_res.status_code == 200:
                    server_state = st_res.json().get("is_ingesting", True)
                    if server_state != is_collecting_active:
                        is_collecting_active = server_state
                        if is_collecting_active:
                            print("\n[+] [COMMAND RECEIVED] Resuming security log collection...")
                        else:
                            print("\n[*] [COMMAND RECEIVED] Pausing security log collection (maintaining health connection)...")
            except Exception:
                pass

        # Maintain Connection State: Send health heartbeat every 8 seconds regardless of collection state
        # Maintain Connection State: Send health heartbeat every 8 seconds regardless of collection state
        if now - last_heartbeat_sent > 8:
            last_heartbeat_sent = now
            try:
                health_ping = [{
                    "agent_id": agent_id,
                    "channel": "Security",
                    "event_id": 0,
                    "record_id": None,
                    "computer": HOSTNAME,
                    "source": "SOC-Agent-Heartbeat",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "raw_message": "Health heartbeat.",
                    "message_data": {"CollectionStatus": "Running" if is_collecting_active else "Stopped"}
                }]
                send_batch(server_url, health_ping, headers)
            except Exception:
                pass

        # When collection is stopped: sleep to avoid CPU usage and do not read event logs
        if not is_collecting_active:
            time.sleep(2)
            continue

        # When collection is active: process and forward new events
        for ch, h in list(handles.items()):
            try:
                records = win32evtlog.ReadEventLog(h, flags, 0)
                if records:
                    batch = []
                    for ev in records:
                        rec_id = ev.RecordNumber

                        # Skip older records already seen
                        if rec_id <= last_record_ids.get(ch, 0):
                            continue
                        last_record_ids[ch] = max(last_record_ids.get(ch, 0), rec_id)

                        eid = ev.EventID & 0xFFFF
                        inserts = [str(i) for i in (ev.StringInserts or [])]
                        raw_desc = " ".join(inserts) if inserts else f"Event {eid} from channel {ch}"

                        target_user = "N/A"
                        if eid in (4624, 4625):
                            target_user = inserts[5] if len(inserts) > 5 else (inserts[1] if len(inserts) > 1 else "N/A")
                        elif len(inserts) > 0:
                            target_user = inserts[0]

                        try:
                            ev_time = ev.TimeGenerated.Format()
                            event_ts = datetime.fromisoformat(ev_time).astimezone(timezone.utc).isoformat()
                        except Exception:
                            event_ts = datetime.now(timezone.utc).isoformat()

                        batch.append({
                            "agent_id": agent_id,
                            "record_id": rec_id,
                            "channel": ch,
                            "event_id": eid,
                            "computer": HOSTNAME,
                            "source": str(ev.SourceName or ch),
                            "timestamp": event_ts,
                            "raw_message": raw_desc[:1000],
                            "message_data": {
                                "TargetUserName": target_user,
                                "StringInserts": inserts[:15]
                            }
                        })

                    if batch:
                        if send_batch(server_url, batch, headers):
                            event_summary = [b["event_id"] for b in batch[:8]]
                            print(f"[+] [{ch}] Sent {len(batch)} event(s) -> IDs: {event_summary}")
            except Exception as read_err:
                print(f"[!] Read error on channel '{ch}': {read_err}")

        time.sleep(2)


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser(description="Windows event log ingestor")
        parser.add_argument("--server", default=SERVER_URL, help="SOC server URL")
        parser.add_argument("--token", help="Enrollment token for a new agent")
        args = parser.parse_args()
        agent_id, api_key = enroll_and_authorize(args.server, args.token)
        stream_logs(args.server, agent_id, api_key)
    except KeyboardInterrupt:   
        print("\n[!] Shutdown signal received (Ctrl+C). Notifying server...")
        try:
            # Immediately notify server of graceful disconnection
            requests.post(
                f"{args.server}/api/v1/agents/{agent_id}/disconnect",
                headers={"X-Agent-ID": agent_id},
                timeout=2
            )
            print("[+] Disconnect notice acknowledged by SOC server.")
        except Exception:
            pass
        print("[*] Log ingestor stopped. Node disconnected cleanly.")
        try:
            sys.exit(0)
        except SystemExit:
            pass
    except Exception as e:
        print(f"\n[-] Unexpected runtime error: {e}")