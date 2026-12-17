# server/detection/event_context.py
import json
import re
from typing import Any, Dict, Optional
from pydantic import BaseModel


class EventContext(BaseModel):
    # 14 Target Forensic Fields
    username: Optional[str] = None
    target_username: Optional[str] = None
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    process_name: Optional[str] = None
    parent_process: Optional[str] = None
    command_line: Optional[str] = None
    executable_path: Optional[str] = None
    logon_type: Optional[int] = None
    authentication_package: Optional[str] = None
    service_name: Optional[str] = None
    computer: Optional[str] = None


class EventContextExtractor:
    """
    Extracts high-fidelity forensic context fields from Windows Security,
    Sysmon, PowerShell, and Network logs.
    """

    @classmethod
    def extract(cls, raw_event_data: Dict[str, Any]) -> EventContext:
        ctx = EventContext()
        ctx.computer = raw_event_data.get("computer")

        msg_data = raw_event_data.get("message_data") or {}
        if isinstance(msg_data, str):
            try:
                msg_data = json.loads(msg_data)
            except Exception:
                msg_data = {}

        raw_text = str(raw_event_data.get("raw_message") or "")

        # 1. Structured dictionary lookup
        cls._extract_from_dict(ctx, msg_data)

        # 2. Text / regex extraction for Windows Event format
        if raw_text:
            cls._extract_from_text(ctx, raw_text)

        # 3. Clean and sanitize placeholders
        cls._normalize_fields(ctx)

        return ctx

    @classmethod
    def _extract_from_dict(cls, ctx: EventContext, data: Dict[str, Any]):
        lookup = {str(k).lower(): v for k, v in data.items() if v is not None}

        # Usernames
        ctx.username = (
            ctx.username
            or lookup.get("subjectusername")
            or lookup.get("username")
            or lookup.get("user")
        )
        ctx.target_username = (
            ctx.target_username
            or lookup.get("targetusername")
            or lookup.get("membername")
            or lookup.get("samaccountname")
        )

        # IPs & Ports
        ctx.source_ip = (
            ctx.source_ip
            or lookup.get("ipaddress")
            or lookup.get("sourceip")
            or lookup.get("sourceaddress")
        )
        ctx.destination_ip = (
            ctx.destination_ip
            or lookup.get("destinationip")
            or lookup.get("destaddress")
        )

        try:
            sp = lookup.get("ipport") or lookup.get("sourceport")
            if sp and str(sp).isdigit():
                ctx.source_port = int(sp)

            dp = lookup.get("destinationport") or lookup.get("destport")
            if dp and str(dp).isdigit():
                ctx.destination_port = int(dp)

            lt = lookup.get("logontype")
            if lt and str(lt).isdigit():
                ctx.logon_type = int(lt)
        except (ValueError, TypeError):
            pass

        # Processes & Services
        ctx.process_name = (
            ctx.process_name
            or lookup.get("processname")
            or lookup.get("imagename")
            or lookup.get("image")
        )
        ctx.parent_process = (
            ctx.parent_process
            or lookup.get("parentprocessname")
            or lookup.get("parentimage")
        )
        ctx.command_line = (
            ctx.command_line
            or lookup.get("commandline")
            or lookup.get("scriptblocktext")
        )
        ctx.executable_path = (
            ctx.executable_path
            or lookup.get("originalfilename")
            or ctx.process_name
        )
        ctx.service_name = ctx.service_name or lookup.get("servicename")
        ctx.authentication_package = (
            ctx.authentication_package or lookup.get("authenticationpackagename")
        )

    @classmethod
    def _extract_from_text(cls, ctx: EventContext, text: str):
        # User Accounts
        if not ctx.target_username:
            m = re.search(r"(?:Target Account Name|Member Name):\s+([^\r\n\t]+)", text, re.I)
            if m:
                ctx.target_username = m.group(1).strip()

        if not ctx.username:
            m = re.search(r"(?:Account Name|Subject Account Name):\s+([^\r\n\t]+)", text, re.I)
            if m:
                ctx.username = m.group(1).strip()

        # Network IP / Port
        if not ctx.source_ip:
            m = re.search(r"(?:Source Network Address|Source Address|Workstation IP):\s+([^\r\n\t]+)", text, re.I)
            if m:
                ip = m.group(1).strip()
                if ip not in ("-", "::1", "127.0.0.1"):
                    ctx.source_ip = ip

        if ctx.source_port is None:
            m = re.search(r"Source Port:\s+(\d+)", text, re.I)
            if m:
                ctx.source_port = int(m.group(1))

        if not ctx.destination_ip:
            m = re.search(r"Destination Address:\s+([^\r\n\t]+)", text, re.I)
            if m:
                ctx.destination_ip = m.group(1).strip()

        if ctx.destination_port is None:
            m = re.search(r"Destination Port:\s+(\d+)", text, re.I)
            if m:
                ctx.destination_port = int(m.group(1))

        # Logon Type
        if ctx.logon_type is None:
            m = re.search(r"Logon Type:\s+(\d+)", text, re.I)
            if m:
                ctx.logon_type = int(m.group(1))

        # Process / Service
        if not ctx.process_name:
            m = re.search(r"(?:New Process Name|Process Name|Image Path):\s+([^\r\n\t]+)", text, re.I)
            if m:
                ctx.process_name = m.group(1).strip()

        if not ctx.command_line:
            m = re.search(r"Process Command Line:\s+([^\r\n\t]+)", text, re.I)
            if m:
                ctx.command_line = m.group(1).strip()

        if not ctx.service_name:
            m = re.search(r"Service Name:\s+([^\r\n\t]+)", text, re.I)
            if m:
                ctx.service_name = m.group(1).strip()

    @classmethod
    def _normalize_fields(cls, ctx: EventContext):
        # Filter noise & system placeholders
        for attr in ("username", "target_username"):
            val = getattr(ctx, attr)
            if val in ("-", "SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE"):
                setattr(ctx, attr, None)

        if ctx.process_name and not ctx.executable_path:
            ctx.executable_path = ctx.process_name


# ============================================================
# COMPATIBILITY CLASS FOR CORRELATION ENGINE
# ============================================================

class WindowsEventContext:
    """
    Extracts structured dictionary context expected by CorrelationEngine.
    """

    @classmethod
    def extract(cls, raw_message: Any) -> Dict[str, Any]:
        if isinstance(raw_message, dict):
            ctx = EventContextExtractor.extract(raw_message)
        else:
            ctx = EventContextExtractor.extract({"raw_message": str(raw_message or "")})

        return {
            "target_account": ctx.target_username,
            "subject_account": ctx.username,
            "source_ip": ctx.source_ip,
            "source_port": ctx.source_port,
            "destination_ip": ctx.destination_ip,
            "destination_port": ctx.destination_port,
            "process_name": ctx.process_name,
            "command_line": ctx.command_line,
            "logon_type": ctx.logon_type,
            "computer": ctx.computer,
            "member_name": ctx.target_username,
        }