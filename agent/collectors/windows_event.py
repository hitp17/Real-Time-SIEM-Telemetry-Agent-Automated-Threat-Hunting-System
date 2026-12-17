# agent/collectors/windows_event.py
import win32evtlog
import win32evtlogutil
import win32con
import time
from datetime import datetime, timezone
import logging

logger = logging.getLogger(__name__)

class RealtimeWindowsCollector:
    def __init__(self, channel="Security", server="localhost"):
        self.channel = channel
        self.server = server
        self.handle = win32evtlog.OpenEventLog(self.server, self.channel)
        # Flags: Read sequentially forward from current position
        self.flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    def get_new_events(self):
        events_list = []
        try:
            records = win32evtlog.ReadEventLog(self.handle, self.flags, 0)
            while records:
                for event in records:
                    event_id = win32error_code = event.EventID & 0x1FFFFFFF
                    record_id = event.RecordNumber
                    time_generated = event.TimeGenerated.replace(tzinfo=timezone.utc)
                    strings = event.StringInserts or []
                    
                    event_payload = {
                        "channel": self.channel,
                        "event_id": event_id,
                        "record_id": record_id,
                        "source": str(event.SourceName),
                        "computer": str(event.ComputerName),
                        "timestamp": time_generated.isoformat(),
                        "message_data": {"strings": list(strings)},
                        "raw_message": f"Event ID {event_id} from {event.SourceName}"
                    }
                    events_list.append(event_payload)

                records = win32evtlog.ReadEventLog(self.handle, self.flags, 0)
        except Exception as e:
            logger.error("Error reading event log: %s", e)
        return events_list