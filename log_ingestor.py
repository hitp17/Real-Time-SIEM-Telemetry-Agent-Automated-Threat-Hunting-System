import json
import platform
import socket
import subprocess
import time

import requests

# ============================================================
# CONFIGURATION
# ============================================================


API_URL = "http://127.0.0.1:8000/api/v1/ingest"

# The cryptographic identity registered in the PostgreSQL agents table
AGENT_ID = "AGT-25AC90A110"

# Host machine name (used only as metadata in event payloads, NOT agent_id)
HOSTNAME = socket.gethostname()  # Evaluates to "Beast"

OS_TYPE = platform.system()
POLL_SECONDS = 2
BATCH_SIZE = 50
MAX_EVENTS_PER_CHANNEL = 50

# ============================================================
# WINDOWS SECURITY-RELEVANT LOG CHANNELS
# ============================================================

WINDOWS_LOG_CHANNELS = [
    # Authentication / auditing
    "Security",
    # Operating system activity
    "System",
    # Application activity
    "Application",
    # PowerShell telemetry
    "Microsoft-Windows-PowerShell/Operational",
    # Windows Defender telemetry
    "Microsoft-Windows-Windows Defender/Operational",
    # WMI activity
    "Microsoft-Windows-WMI-Activity/Operational",
    # Windows Firewall telemetry
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    # Sysmon advanced endpoint telemetry
    "Microsoft-Windows-Sysmon/Operational",
]

# ============================================================
# GLOBAL STATE
# ============================================================

WINDOWS_LAST_RECORD_IDS = {}


# ============================================================
# POWERSHELL HELPER
# ============================================================

def run_powershell(script, timeout=30):
    command = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode != 0:
            return None
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        print("[WARNING] PowerShell command timed out.")
        return None
    except Exception as e:
        print("[WARNING] PowerShell error:", e)
        return None


# ============================================================
# WINDOWS CHANNEL DISCOVERY
# ============================================================

def discover_available_channels():
    print("[*] Checking configured Windows log channels...")
    channel_json = json.dumps(WINDOWS_LOG_CHANNELS)

    script = f"""
$channels = ConvertFrom-Json @'
{channel_json}
'@

$result = foreach ($channel in $channels) {{
    $log = Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue
    if ($null -ne $log -and $log.IsEnabled -eq $true) {{
        [PSCustomObject]@{{
            LogName = $log.LogName
            IsEnabled = $log.IsEnabled
            RecordCount = $log.RecordCount
        }}
    }}
}}

$result | ConvertTo-Json -Depth 5
"""
    output = run_powershell(script, timeout=60)
    if not output:
        print("[ERROR] Could not discover configured Windows log channels.")
        return []

    try:
        result = json.loads(output)
        if isinstance(result, dict):
            result = [result]

        channels = []
        for item in result:
            channel = item.get("LogName")
            if channel:
                channels.append(channel)

        print(f"[*] Active security-relevant channels: {len(channels)}")
        for channel in channels:
            print(f"    [+] {channel}")

        for configured in WINDOWS_LOG_CHANNELS:
            if configured not in channels:
                print(f"    [-] Skipped/unavailable: {configured}")

        return channels
    except Exception as e:
        print("[ERROR] Failed to parse channel discovery:", e)
        return []


# ============================================================
# WINDOWS CHECKPOINT INITIALIZATION
# ============================================================

def initialize_checkpoints(channels):
    print("[*] Initializing per-channel RecordId checkpoints...")
    channel_json = json.dumps(channels)

    script = f"""
$channels = ConvertFrom-Json @'
{channel_json}
'@

$result = foreach ($channel in $channels) {{
    $event = Get-WinEvent `
        -LogName $channel `
        -MaxEvents 1 `
        -ErrorAction SilentlyContinue

    [PSCustomObject]@{{
        LogName = $channel
        RecordId = if ($null -ne $event) {{
            [int64]$event.RecordId
        }}
        else {{
            0
        }}
    }}
}}

$result | ConvertTo-Json -Depth 5
"""
    output = run_powershell(script, timeout=60)
    if not output:
        print("[ERROR] Could not initialize checkpoints.")
        return

    try:
        result = json.loads(output)
        if isinstance(result, dict):
            result = [result]

        for item in result:
            channel = item.get("LogName")
            record_id = item.get("RecordId", 0)
            if channel:
                WINDOWS_LAST_RECORD_IDS[channel] = int(record_id or 0)
                print(f"    [CHECKPOINT] {channel} -> {record_id}")

        print(f"[*] Initialized {len(WINDOWS_LAST_RECORD_IDS)} channel checkpoints.")
    except Exception as e:
        print("[ERROR] Checkpoint parsing failed:", e)


# ============================================================
# WINDOWS EVENT COLLECTION
# ============================================================

def get_new_events(channel, last_record_id):
    safe_channel = channel.replace("'", "''")

    script = f"""
$events = Get-WinEvent `
    -LogName '{safe_channel}' `
    -MaxEvents {MAX_EVENTS_PER_CHANNEL} `
    -ErrorAction SilentlyContinue |
    Where-Object {{
        $_.RecordId -gt {last_record_id}
    }} |
    Sort-Object RecordId

$result = foreach ($event in $events) {{
    [PSCustomObject]@{{
        RecordId = [int64]$event.RecordId
        Id = [int]$event.Id
        TimeCreated = if ($event.TimeCreated) {{
            $event.TimeCreated.ToUniversalTime().ToString("o")
        }}
        else {{
            $null
        }}
        ProviderName = $event.ProviderName
        MachineName = $event.MachineName
        LogName = $event.LogName
        LevelDisplayName = $event.LevelDisplayName
        TaskDisplayName = $event.TaskDisplayName
        OpcodeDisplayName = $event.OpcodeDisplayName
        Message = $event.Message
        KeywordsDisplayNames = @($event.KeywordsDisplayNames)
        Properties = @(
            foreach ($property in $event.Properties) {{
                $property.Value
            }}
        )
    }}
}}

$result | ConvertTo-Json -Depth 10
"""
    output = run_powershell(script, timeout=30)
    if not output:
        return []

    try:
        events = json.loads(output)
        if isinstance(events, dict):
            events = [events]
        return events
    except Exception as e:
        print(f"[WARNING] JSON parsing failed for {channel}: {e}")
        return []


# ============================================================
# EVENT TYPE
# ============================================================

def get_event_type(event_id, channel):
    mapping = {
        4624: "successful_logon",
        4625: "failed_logon",
        4672: "special_privilege_logon",
        4688: "process_creation",
        1102: "audit_log_cleared",
        4740: "account_lockout",
        4798: "user_group_enumeration",
        5156: "network_connection_allowed",
        5157: "network_connection_blocked",
        4103: "powershell_module_logging",
        4104: "powershell_script_block",
        4720: "user_account_created",
        4728: "member_added_to_global_group",
        4732: "member_added_to_local_group",
        1: "sysmon_process_create",
        3: "sysmon_network_connect",
        1116: "defender_malware_detected",
        1117: "defender_malware_remediated",
    }

    if event_id in mapping:
        return mapping[event_id]

    channel_lower = channel.lower()
    if "powershell" in channel_lower:
        return "powershell_event"
    if "sysmon" in channel_lower:
        return "sysmon_event"
    if "firewall" in channel_lower:
        return "firewall_event"
    if "defender" in channel_lower:
        return "defender_event"
    if "wmi" in channel_lower:
        return "wmi_event"
    if channel == "System":
        return "windows_system_event"
    if channel == "Application":
        return "windows_application_event"
    if channel == "Security":
        return "windows_security_event"
    return "windows_event"


# ============================================================
# BUILD WINDOWS PAYLOAD
# ============================================================

def build_windows_payload(event, channel):
    event_id = int(event.get("Id", 0))
    record_id = int(event.get("RecordId", 0))
    provider = event.get("ProviderName", "Windows")
    computer = event.get("MachineName", HOSTNAME)

    timestamp = event.get("TimeCreated")
    if not timestamp:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # Format structured message_data so the backend normalizer and
    # context extractor can parse target_username, process names, and IPs
    message_data = {
        "event_id": event_id,
        "record_id": record_id,
        "channel": channel,
        "provider": provider,
        "level": event.get("LevelDisplayName"),
        "task": event.get("TaskDisplayName"),
        "opcode": event.get("OpcodeDisplayName"),
        "keywords": event.get("KeywordsDisplayNames", []),
        "properties": event.get("Properties", []),
    }

    return {
        "channel": channel,
        "event_id": event_id,
        "record_id": record_id,
        "event_type": get_event_type(event_id, channel),
        "source": provider,
        "computer": computer,
        "message_data": message_data,
        "raw_message": event.get("Message", "") or f"Windows Event {event_id} from {channel}",
        "timestamp": timestamp,
    }


# ============================================================
# BATCH SEND
# ============================================================

def send_batch(payloads):
    if not payloads:
        return False

    try:
        response = requests.post(
            API_URL,
            headers={
                "X-Agent-ID": AGENT_ID,
                "Content-Type": "application/json",
            },
            json={"events": payloads},  # Wrapped in schema dictionary format
            timeout=15,
        )

        if response.status_code in [200, 201, 202]:
            print(
                f"[INGESTOR] BATCH SENT | "
                f"Events: {len(payloads)} | "
                f"First: {payloads[0]['event_id']} / {payloads[0]['record_id']} | "
                f"Last: {payloads[-1]['event_id']} / {payloads[-1]['record_id']}"
            )
            return True

        print(
            f"[INGESTOR] API ERROR | "
            f"Status: {response.status_code} | {response.text}"
        )
        return False
    except requests.RequestException as e:
        print("[INGESTOR] CONNECTION ERROR |", e)
        return False


# ============================================================
# WINDOWS LIVE COLLECTOR
# ============================================================

def run_windows_collector():
    print(f"[*] Starting AI-SOC Windows Collector on host: {HOSTNAME}")
    print(f"[*] API Target: {API_URL}")
    print(f"[*] Agent Identity: {AGENT_ID}")
    print("[*] Collection mode: SECURITY-RELEVANT CHANNELS")

    channels = discover_available_channels()
    if not channels:
        print("[ERROR] No configured Windows channels are available.")
        return

    initialize_checkpoints(channels)
    print("[*] Live Windows monitoring started.")

    while True:
        try:
            batch = []
            pending_checkpoints = {}

            for channel in channels:
                last_record_id = WINDOWS_LAST_RECORD_IDS.get(channel, 0)
                events = get_new_events(channel, last_record_id)
                if not events:
                    continue

                for event in events:
                    record_id = int(event.get("RecordId", 0))
                    if record_id <= last_record_id:
                        continue

                    payload = build_windows_payload(event, channel)
                    batch.append(payload)

                    # Track new checkpoint candidate
                    pending_checkpoints[channel] = max(
                        pending_checkpoints.get(channel, 0), record_id
                    )

                    # If batch reaches limit, send immediately and advance checkpoints
                    if len(batch) >= BATCH_SIZE:
                        success = send_batch(batch)
                        if success:
                            for ch, r_id in pending_checkpoints.items():
                                WINDOWS_LAST_RECORD_IDS[ch] = r_id
                            batch = []
                            pending_checkpoints = {}
                        else:
                            print("[WARNING] Batch failed. Stopping this collection cycle to prevent data loss.")
                            batch = []
                            pending_checkpoints = {}
                            break

            # Send any remaining events in this polling cycle
            if batch:
                success = send_batch(batch)
                if success:
                    for ch, r_id in pending_checkpoints.items():
                        WINDOWS_LAST_RECORD_IDS[ch] = r_id

            time.sleep(POLL_SECONDS)

        except KeyboardInterrupt:
            print("\n[*] Windows collector stopped.")
            break
        except Exception as e:
            print("[ERROR] Windows collector:", e)
            time.sleep(POLL_SECONDS)


# ============================================================
# LINUX JOURNALD
# ============================================================

def build_linux_payload(log_entry):
    message = log_entry.get("MESSAGE", "")
    hostname = log_entry.get("_HOSTNAME", HOSTNAME)
    unit = log_entry.get("_SYSTEMD_UNIT", "system")

    realtime = log_entry.get("__REALTIME_TIMESTAMP")
    if realtime:
        try:
            timestamp = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(int(realtime) / 1_000_000),
            )
        except Exception:
            timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    else:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    return {
        "channel": "Linux/journald",
        "event_id": 8500,  # Valid integer ID representing Syslog/Journald log
        "record_id": int(time.time() * 1_000_000) % 100000000,
        "event_type": "linux_journal_event",
        "source": unit,
        "computer": hostname,
        "message_data": log_entry,
        "raw_message": message or "Linux Systemd Journal Entry",
        "timestamp": timestamp,
    }


def run_linux_collector():
    print(f"[*] Starting AI-SOC Linux Collector on host: {HOSTNAME}")
    print(f"[*] API: {API_URL}")

    command = ["journalctl", "-n", "0", "-f", "-o", "json"]
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    except Exception as e:
        print("[ERROR] Cannot start journalctl:", e)
        return

    print("[*] Live Linux journald monitoring started.")
    for line in iter(process.stdout.readline, ""):
        if not line:
            continue
        try:
            log_entry = json.loads(line)
            payload = build_linux_payload(log_entry)
            send_batch([payload])
        except json.JSONDecodeError:
            continue
        except Exception as e:
            print("[WARNING] Linux processing error:", e)


# ============================================================
# MAIN
# ============================================================

def main():
    if OS_TYPE == "Windows":
        run_windows_collector()
    else:
        run_linux_collector()


if __name__ == "__main__":
    main()