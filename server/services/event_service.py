import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from server.database.models.agent import Agent
from server.database.models.security_event import SecurityEvent

try:
    from server.detection.rule_engine import rule_engine
except ImportError:
    try:
        from server.detection.rule_engine import RuleEngine
        rule_engine = RuleEngine()
    except Exception:
        from server.detection.rule_engine import RuleEngine
        rule_engine = RuleEngine

try:
    from server.api.routes.ws import ws_manager
except ImportError:
    try:
        from server.api.routes.ws import manager as ws_manager
    except ImportError:
        try:
            ws_manager = __import__(
                "server.services.websocket_service", fromlist=["ws_manager"]
            ).ws_manager
        except ImportError:
            class DummyWSManager:
                @staticmethod
                def broadcast_sync(*args, **kwargs):
                    pass
                @staticmethod
                async def broadcast(*args, **kwargs):
                    pass
            ws_manager = DummyWSManager()

logger = logging.getLogger(__name__)


class EventService:
    def _ensure_agent_exists(self, db: Session, agent_id: str, hostname: str = "Unknown Host"):
        """
        Dynamically registers agent in the 'agents' table if not already present.
        Sets approval_status appropriately.
        """
        if not agent_id:
            return

        try:
            query = db.query(Agent)
            if hasattr(Agent, "agent_id"):
                agent_record = query.filter(Agent.agent_id == agent_id).first()
            elif hasattr(Agent, "id"):
                agent_record = query.filter(Agent.id == agent_id).first()
            else:
                agent_record = None

            now_utc = datetime.now(timezone.utc)

            if not agent_record:
                agent_kwargs = {}

                if hasattr(Agent, "agent_id"):
                    agent_kwargs["agent_id"] = agent_id
                elif hasattr(Agent, "id"):
                    agent_kwargs["id"] = agent_id

                if hasattr(Agent, "hostname"):
                    agent_kwargs["hostname"] = hostname
                elif hasattr(Agent, "computer"):
                    agent_kwargs["computer"] = hostname
                elif hasattr(Agent, "name"):
                    agent_kwargs["name"] = hostname

                if hasattr(Agent, "agent_version"):
                    agent_kwargs["agent_version"] = "2.5.0-enterprise"
                if hasattr(Agent, "status"):
                    agent_kwargs["status"] = "online"
                if hasattr(Agent, "is_active"):
                    agent_kwargs["is_active"] = True

                # Default approval: primary host (Beast) is APPROVED; remote nodes are PENDING
                if hasattr(Agent, "approval_status"):
                    is_local = "beast" in hostname.lower() or agent_id == "AGT-25AC90A110"
                    agent_kwargs["approval_status"] = "APPROVED" if is_local else "PENDING"

                if hasattr(Agent, "enrollment_token"):
                    agent_kwargs["enrollment_token"] = f"ENROLL-{uuid.uuid4().hex[:10].upper()}"

                if hasattr(Agent, "last_seen"):
                    agent_kwargs["last_seen"] = now_utc
                if hasattr(Agent, "created_at"):
                    agent_kwargs["created_at"] = now_utc

                new_agent = Agent(**agent_kwargs)
                db.add(new_agent)
                db.commit()
                logger.info(f"[AGENT] Auto-registered agent node: {agent_id} ({hostname})")
            else:
                if hasattr(agent_record, "last_seen"):
                    agent_record.last_seen = now_utc
                if hasattr(agent_record, "status"):
                    agent_record.status = "online"
                db.commit()
        except Exception as e:
            db.rollback()
            logger.warning(f"[AGENT REGISTRATION] Dynamic check error: {e}")

    def process_batch(
        self,
        db: Session,
        events: List[Dict[str, Any]],
        agent_id: Optional[str] = None
    ) -> Dict[str, Any]:
        if not events:
            return {"status": "success", "processed_events": 0}
        if agent_id:
            agent = db.query(Agent).filter(Agent.agent_id == agent_id).first()
            if agent:
                agent.last_seen = datetime.now(timezone.utc)
                agent.status = "Online"
                db.commit()
        fallback_agent_id = agent_id or "AGT-25AC90A110"

        # 1. AUTO-REGISTER / VERIFY UNIQUE AGENTS
        seen_agents = set()
        for raw in events:
            aid = str(raw.get("agent_id") or fallback_agent_id)
            host = str(raw.get("computer") or "Unknown Host")
            if aid not in seen_agents:
                self._ensure_agent_exists(db, aid, host)
                seen_agents.add(aid)

        saved_records = []

        for raw in events:
            try:
                event_id = int(raw.get("event_id", 0))
            except (ValueError, TypeError):
                event_id = 0

            channel = str(raw.get("channel") or "Security")
            computer = str(raw.get("computer") or "Beast")
            source = str(raw.get("source") or channel)
            raw_msg = str(raw.get("raw_message") or "")
            msg_data = raw.get("message_data") if isinstance(raw.get("message_data"), dict) else {}
            effective_agent_id = str(raw.get("agent_id") or fallback_agent_id)

            ts_val = raw.get("timestamp") or raw.get("event_timestamp")
            if isinstance(ts_val, str):
                try:
                    event_dt = datetime.fromisoformat(ts_val.replace("Z", "+00:00"))
                except Exception:
                    event_dt = datetime.now(timezone.utc)
            elif isinstance(ts_val, datetime):
                event_dt = ts_val if ts_val.tzinfo else ts_val.replace(tzinfo=timezone.utc)
            else:
                event_dt = datetime.now(timezone.utc)

            # Analyze Event using RuleEngine
            analysis = {}
            try:
                if hasattr(rule_engine, "analyze_event"):
                    analysis = rule_engine.analyze_event({
                        "event_id": event_id,
                        "channel": channel,
                        "message_data": msg_data,
                        "raw_message": raw_msg
                    })
                elif hasattr(rule_engine, "evaluate"):
                    analysis = rule_engine.evaluate(event_id, msg_data)
            except Exception as e:
                logger.warning(f"[RULE_ENGINE ERROR] Evaluation fallback: {e}")
                analysis = {
                    "event_type": "windows_event",
                    "severity": "low",
                    "risk": 0,
                    "is_suspicious": False,
                    "description": raw_msg or f"Event {event_id} from {channel}"
                }

            inferred_category = analysis.get("category")
            if not inferred_category:
                ch_lower = channel.lower()
                if "sysmon" in ch_lower:
                    inferred_category = "sysmon"
                elif "powershell" in ch_lower:
                    inferred_category = "powershell"
                elif event_id in (4624, 4625, 4672, 4740):
                    inferred_category = "authentication"
                elif event_id in (4720, 4728, 4732, 4738):
                    inferred_category = "account_management"
                elif event_id in (4688, 1):
                    inferred_category = "execution"
                else:
                    inferred_category = "system" if "system" in ch_lower else "security"

            sec_event = SecurityEvent(
                agent_id=effective_agent_id,
                channel=channel,
                event_id=event_id,
                computer=computer,
                source=source,
                event_timestamp=event_dt,
                received_at=datetime.now(timezone.utc),
                raw_message=raw_msg,
                message_data=msg_data,
                event_type=analysis.get("event_type", "windows_event"),
                severity=analysis.get("severity", "low"),
                is_suspicious=analysis.get("is_suspicious", False),
            )

            # Ensure record_id is never None (satisfies BIGINT NOT NULL)
            if hasattr(sec_event, "record_id"):
                rec_id = raw.get("record_id")
                if rec_id is None:
                    # Generate a unique monotonic 64-bit integer based on time
                    import time
                    rec_id = int(time.time() * 1000000) % 9223372036854775807
                setattr(sec_event, "record_id", rec_id)

            if hasattr(sec_event, "category"):
                setattr(sec_event, "category", inferred_category)

            risk_score = analysis.get("risk", 0)
            if hasattr(sec_event, "risk_score"):
                setattr(sec_event, "risk_score", risk_score)
            elif hasattr(sec_event, "risk"):
                setattr(sec_event, "risk", risk_score)

            if hasattr(sec_event, "mitre_tactic"):
                setattr(sec_event, "mitre_tactic", analysis.get("mitre_tactic"))

            if hasattr(sec_event, "mitre_technique_id"):
                setattr(sec_event, "mitre_technique_id", analysis.get("mitre_technique_id"))

            if hasattr(sec_event, "mitre_technique_name"):
                setattr(sec_event, "mitre_technique_name", analysis.get("mitre_technique_name"))

            desc = analysis.get("description") or raw_msg or f"Event {event_id} captured"
            if hasattr(sec_event, "analysis_reason"):
                setattr(sec_event, "analysis_reason", desc)
            elif hasattr(sec_event, "description"):
                setattr(sec_event, "description", desc)

            db.add(sec_event)
            saved_records.append(sec_event)

        db.commit()

        # WebSocket Live Broadcast
        for ev in saved_records:
            try:
                ws_payload = {
                    "type": "SECURITY_EVENT",
                    "event_id": ev.event_id,
                    "event_type": getattr(ev, "event_type", "windows_event"),
                    "category": getattr(ev, "category", None) or ev.channel,
                    "host": ev.computer,
                    "severity": getattr(ev, "severity", "low"),
                    "risk_score": getattr(ev, "risk_score", 0) if hasattr(ev, "risk_score") else getattr(ev, "risk", 0),
                    "is_suspicious": getattr(ev, "is_suspicious", False),
                    "mitre_tactic": getattr(ev, "mitre_tactic", None),
                    "mitre_technique_id": getattr(ev, "mitre_technique_id", None),
                    "analysis_reason": getattr(ev, "analysis_reason", ev.raw_message),
                    "timestamp": ev.event_timestamp.strftime("%H:%M:%S") if ev.event_timestamp else datetime.now().strftime("%H:%M:%S")
                }
                if hasattr(ws_manager, "broadcast_sync"):
                    ws_manager.broadcast_sync(ws_payload)
            except Exception as ws_err:
                logger.debug(f"[WS] Broadcast skipped: {ws_err}")

        return {"status": "success", "processed_events": len(saved_records)}


event_service = EventService()