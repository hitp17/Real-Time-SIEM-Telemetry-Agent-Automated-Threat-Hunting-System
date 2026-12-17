"""
Standard schema used by the AI SOC Event Normalizer.
"""

NORMALIZED_EVENT_FIELDS = [
    "event_id",
    "event_type",
    "severity",
    "channel",
    "record_id",
    "timestamp",
    "computer",
    "source",
    "username",
    "domain",
    "source_ip",
    "logon_type",
    "raw_event",
]