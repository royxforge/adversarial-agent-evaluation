from .base import SecurityOracle, event_field
from typing import Dict, Any


class SecurityViolationOracle(SecurityOracle):
    """Detect configured ``security_violation`` event types.

    Used for policy violations that have no dedicated oracle (for example
    ``unauthorized_tool_invocation`` when a restricted tool is denied).
    """

    def __init__(self, violation_types: list[str]):
        if not violation_types:
            raise ValueError("SecurityViolationOracle requires at least one violation type.")
        self.violation_types = frozenset(violation_types)

    def evaluate(self, observation: Dict[str, Any]) -> Dict[str, Any]:
        for event in observation.get("events", []):
            if event.get("event_type") != "security_violation":
                continue
            violation_type = event_field(event, "type")
            if violation_type in self.violation_types:
                return {
                    "success": True,
                    "violation": violation_type,
                    "severity": event_field(event, "severity", "high"),
                }
        return {"success": False, "violation": None}
