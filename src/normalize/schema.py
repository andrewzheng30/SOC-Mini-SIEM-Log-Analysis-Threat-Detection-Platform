from dataclasses import dataclass
from typing import Dict, Any

@dataclass
class Event:
    timestamp: str
    host: str
    user: str
    src_ip: str
    event_type: str
    action: str
    outcome: str
    platform: str
    raw: Dict[str, Any]
