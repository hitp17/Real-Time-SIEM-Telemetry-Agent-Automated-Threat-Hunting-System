# server/normalizer/windows_normalizer.py
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict
from server.schemas.normalized_event import NormalizedSecurityEvent


class WindowsEventNormalizer:
    """Normalizes events from Windows Security, Sysmon, Defender, and PowerShell."""

    @classmethod
    def normalize(cls, raw: Dict[str, Any]) -> NormalizedSecurityEvent:
        channel = (raw.get("channel") or "").strip()
        provider = (raw.get("source") or "").strip()
        event_id = int(raw.get("event_id") or 0)
        computer = raw.get("computer") or "Unknown-Host"

        # Safe timestamp fallback
        ts = raw.get("timestamp") or raw.get("event_timestamp")
        if isinstance(ts, str):
            try:
                timestamp = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                timestamp = datetime.now(timezone.utc)
        elif isinstance(ts, datetime):
            timestamp = ts
        else:
            timestamp = datetime.now(timezone.utc)

        # Parse message_data safely
        msg_data = raw.get("message_data") or {}
        if isinstance(msg_data, str):
            try:
                msg_data = json.loads(msg_data)
            except Exception:
                msg_data = {"raw": msg_data}

        raw_msg = str(raw.get("raw_message") or "")

        # Base event scaffold
        norm = NormalizedSecurityEvent(
            event_id=event_id,
            channel=channel,
            provider=provider,
            record_id=raw.get("record_id"),
            timestamp=timestamp,
            computer=computer,
            raw_payload=msg_data
        )

        # Route by channel or signature type
        lower_channel = channel.lower()
        if "sysmon" in lower_channel or "sysmon" in provider.lower():
            cls._normalize_sysmon(norm, msg_data)
        elif "powershell" in lower_channel or event_id in (4103, 4104):
            cls._normalize_powershell(norm, msg_data, raw_msg)
        elif "defender" in lower_channel or event_id in (1116, 1117, 5001):
            cls._normalize_defender(norm, msg_data, raw_msg)
        else:
            cls._normalize_security(norm, msg_data, raw_msg)

        cls._cleanup_system_placeholders(norm)
        return norm

    @classmethod
    def _normalize_sysmon(cls, norm: NormalizedSecurityEvent, data: Dict[str, Any]):
        lookup = {str(k).lower(): v for k, v in data.items() if v is not None}
        eid = norm.event_id

        norm.user_name = lookup.get("user")
        norm.process_name = lookup.get("image") or lookup.get("originalfilename")
        norm.process_path = lookup.get("image")
        norm.command_line = lookup.get("commandline")
        norm.parent_process_name = lookup.get("parentimage")

        try:
            if lookup.get("processid"):
                norm.process_id = int(lookup["processid"])
            if lookup.get("parentprocessid"):
                norm.parent_process_id = int(lookup["parentprocessid"])
        except (ValueError, TypeError):
            pass

        if eid == 1:
            norm.event_category = "execution"
            norm.file_hash = lookup.get("hashes")
        elif eid == 3:
            norm.event_category = "network"
            norm.source_ip = lookup.get("sourceip")
            norm.destination_ip = lookup.get("destinationip")
            norm.protocol = lookup.get("protocol")
            try:
                if lookup.get("sourceport"):
                    norm.source_port = int(lookup["sourceport"])
                if lookup.get("destinationport"):
                    norm.destination_port = int(lookup["destinationport"])
            except (ValueError, TypeError):
                pass
        elif eid == 11:
            norm.event_category = "persistence"
            norm.file_path = lookup.get("targetfilename")
        elif eid in (12, 13):
            norm.event_category = "persistence"
            norm.registry_key = lookup.get("targetobject")
            norm.registry_value = lookup.get("details")

    @classmethod
    def _normalize_powershell(cls, norm: NormalizedSecurityEvent, data: Dict[str, Any], raw_msg: str):
        norm.event_category = "execution"
        norm.process_name = "powershell.exe"
        lookup = {str(k).lower(): v for k, v in data.items() if v is not None}

        script = lookup.get("scriptblocktext") or lookup.get("payload")
        if not script and raw_msg:
            script = raw_msg

        norm.script_text = script
        norm.command_line = script[:500] if script else None

    @classmethod
    def _normalize_defender(cls, norm: NormalizedSecurityEvent, data: Dict[str, Any], raw_msg: str):
        lookup = {str(k).lower(): v for k, v in data.items() if v is not None}

        if norm.event_id in (1116, 1117):
            norm.event_category = "malware"
            norm.threat_name = lookup.get("threat name") or lookup.get("threatname")
            norm.threat_severity = lookup.get("severity") or "high"
            norm.file_path = lookup.get("path") or lookup.get("resource")
        elif norm.event_id == 5001:
            norm.event_category = "defense_evasion"

    @classmethod
    def _normalize_security(cls, norm: NormalizedSecurityEvent, data: Dict[str, Any], raw_msg: str):
        lookup = {str(k).lower(): v for k, v in data.items() if v is not None}
        eid = norm.event_id

        # Categorize
        if eid in (4624, 4625, 4740):
            norm.event_category = "authentication"
        elif eid == 4672:
            norm.event_category = "privilege"
        elif eid in (4720, 4728, 4738):
            norm.event_category = "persistence"
        elif eid == 4732:
            norm.event_category = "privilege_escalation"
        elif eid == 1102:
            norm.event_category = "defense_evasion"
        elif eid in (5156, 5157):
            norm.event_category = "network"
        elif eid == 4688:
            norm.event_category = "execution"

        # Identity
        norm.user_name = lookup.get("subjectusername") or lookup.get("username")
        norm.target_user_name = lookup.get("targetusername") or lookup.get("membername")
        norm.user_domain = lookup.get("subjectdomainname") or lookup.get("domain")

        # Network
        norm.source_ip = lookup.get("ipaddress") or lookup.get("sourceaddress")
        norm.destination_ip = lookup.get("destaddress")
        try:
            if lookup.get("ipport"):
                norm.source_port = int(lookup["ipport"])
            if lookup.get("destport"):
                norm.destination_port = int(lookup["destport"])
            if lookup.get("logontype"):
                norm.logon_type = int(lookup["logontype"])
        except (ValueError, TypeError):
            pass

        # Execution
        norm.process_name = lookup.get("processname") or lookup.get("newprocessname")
        norm.command_line = lookup.get("commandline") or lookup.get("processcommandline")

        # Text fallback if dictionary fields are empty
        if not norm.target_user_name and "Target Account Name:" in raw_msg:
            m = re.search(r"Target Account Name:\s+([^\r\n\t]+)", raw_msg, re.I)
            if m:
                norm.target_user_name = m.group(1).strip()

        if not norm.source_ip and "Source Network Address:" in raw_msg:
            m = re.search(r"Source Network Address:\s+([^\r\n\t]+)", raw_msg, re.I)
            if m:
                norm.source_ip = m.group(1).strip()

    @classmethod
    def _cleanup_system_placeholders(cls, norm: NormalizedSecurityEvent):
        for field in ("user_name", "target_user_name", "user_domain"):
            val = getattr(norm, field)
            if val in ("-", "SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE"):
                setattr(norm, field, None)
        if norm.source_ip in ("-", "::1", "127.0.0.1"):
            norm.source_ip = None