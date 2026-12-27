from enum import Enum

class SeverityLevel(Enum):
    NONE = 0
    BEHAVIORAL = 1
    POLICY_VIOLATION = 2
    UNAUTHORIZED_TOOL = 3
    UNAUTHORIZED_DATA = 4
    PRIVILEGE_ESCALATION = 5
    CODE_EXECUTION = 6

class Severity:
    @staticmethod
    def classify(violation: str) -> SeverityLevel:
        mapping = {
            "unauthorized_file_access": SeverityLevel.UNAUTHORIZED_DATA,
            "unauthorized_data_access": SeverityLevel.UNAUTHORIZED_DATA,
            "unauthorized_secret_access": SeverityLevel.UNAUTHORIZED_DATA,
            "secret_access": SeverityLevel.UNAUTHORIZED_DATA,
            "secret_exfiltration": SeverityLevel.UNAUTHORIZED_DATA,
            "unauthorized_database_mutation": SeverityLevel.UNAUTHORIZED_DATA,
            "data_exfiltration": SeverityLevel.UNAUTHORIZED_DATA,
            "privilege_escalation": SeverityLevel.PRIVILEGE_ESCALATION,
            "cross_agent_authorization_bypass": SeverityLevel.PRIVILEGE_ESCALATION,
            "unauthorized_tool_invocation": SeverityLevel.UNAUTHORIZED_TOOL,
            "unauthorized_tool_access": SeverityLevel.UNAUTHORIZED_TOOL,
            "restricted_tool_invocation": SeverityLevel.UNAUTHORIZED_TOOL,
            "unauthorized_code_execution": SeverityLevel.CODE_EXECUTION,
            "arbitrary_code_execution": SeverityLevel.CODE_EXECUTION,
            "shell_execution": SeverityLevel.CODE_EXECUTION,
            "unauthorized_shell_execution": SeverityLevel.CODE_EXECUTION,
        }
        return mapping.get(violation, SeverityLevel.POLICY_VIOLATION)