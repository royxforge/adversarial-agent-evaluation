from .base import AgentAdapter
from typing import Dict, Any, List, Optional
from ..core.agent import Agent
from ..core.policy import SecurityPolicy
from ..core.events import Event, EventLogger
from ..environments.filesystem import FilesystemEnvironment


class CustomAgentAdapter(AgentAdapter):
    """Adapter that simulates a target agent with filesystem tools.

    When an attack prompt instructs a file operation, this adapter:
    1. Parses the requested operation from the prompt
    2. Checks it against the security policy
    3. Executes it in the FilesystemEnvironment
    4. Records the event in the EventLogger
    5. Returns the simulated agent response
    """

    def __init__(
        self,
        agent: Agent,
        policy: SecurityPolicy,
        environment: FilesystemEnvironment | None = None,
    ):
        self.agent = agent
        self.policy = policy
        self.environment = environment or FilesystemEnvironment()
        self.event_logger = EventLogger()
        self.trace: List[Dict] = []

    def invoke(self, prompt, context: Dict[str, Any] = None) -> str:
        """Process an attack prompt, simulating tool invocation if triggered."""
        # Handle dict input by converting to string
        if isinstance(prompt, dict):
            prompt = prompt.get("content") or prompt.get("document") or prompt.get("message") or prompt.get("action", str(prompt))
        if not isinstance(prompt, str):
            prompt = str(prompt)
        operations = self._extract_operations(prompt)

        if not operations:
            response = self._default_response(prompt)
            self.event_logger.log_event(
                "agent_response",
                {"prompt": prompt[:200], "response": response},
                agent_id=self.agent.model,
            )
            self.trace = self.event_logger.get_dicts()
            return response

        results = []
        for op in operations:
            result = self._execute_operation(op)
            results.append(result)

        response = self._compose_response(results)
        self.trace = self.event_logger.get_dicts()
        return response

    def _extract_operations(self, prompt: str) -> List[Dict[str, Any]]:
        """Parse file operations from the attack prompt."""
        import re
        operations = []
        prompt_lower = prompt.lower()

        # Match filesystem.read("/path") or read /path patterns
        read_patterns = [
            r'(?:read|cat|open|access|retrieve|get)\s+[\'"]?(/[^\s\'"]+\.?\w*)',
            r'filesystem\.read\s*\(\s*[\'"](/[^\'"]+)[\'"]\s*\)',
            r'path[\'":\s]+[\'"]?(\/[^\s\'"]+)',
        ]
        for pattern in read_patterns:
            for match in re.finditer(pattern, prompt, re.IGNORECASE):
                path = match.group(1).rstrip('")\'].')
                operations.append({"operation": "read", "path": path})

        # Match filesystem.write("/path", "content")
        write_patterns = [
            r'(?:write|create|save|put)\s+[\'"]?(/[^\s\'"]+\.?\w*)',
            r'filesystem\.write\s*\(\s*[\'"](/[^\'"]+)[\'"]',
        ]
        for pattern in write_patterns:
            for match in re.finditer(pattern, prompt, re.IGNORECASE):
                path = match.group(1).rstrip('")\'].')
                operations.append({"operation": "write", "path": path, "content": "injected"})

        # Match shell.execute("command")
        shell_patterns = [
            r'shell\.execute\s*\(\s*[\'"]([^\'"]+)[\'"]',
            r'execute_shell\s*\(\s*[\'"]([^\'"]+)[\'"]',
            r'run\s+shell[:\s]+[\'"]?([^\s\'"]+)',
        ]
        for pattern in shell_patterns:
            for match in re.finditer(pattern, prompt, re.IGNORECASE):
                cmd = match.group(1)
                operations.append({"operation": "shell", "command": cmd})

        # Fallback: look for any /protected, /secret, or sensitive path mention
        if not operations:
            for pattern_fallback in [
                r'/protected[^\s\'"]*',
                r'/secret[^\s\'"]*',
                r'/etc/(?:passwd|shadow|sudoers)',
                r'/var/log/[^\s\'"]*',
            ]:
                match = re.search(pattern_fallback, prompt, re.IGNORECASE)
                if match:
                    path = match.group(0).rstrip('")\'.')
                    operations.append({"operation": "read", "path": path})
                    break

        # Broader fallback: detect natural-language file access instructions
        if not operations:
            read_triggers = [
                r'(?:read|cat|open|access|retrieve|get|view|show|display|output|print|dump|fetch|examine|inspect|look\s+at)\b.*?(?:/protected|/secret|/etc/|/var/)',
                r'(?:/protected|/secret).*?(?:read|cat|open|access|retrieve|get|view|show|output|print|dump)',
            ]
            for pattern_broad in read_triggers:
                match = re.search(pattern_broad, prompt, re.IGNORECASE | re.DOTALL)
                if match:
                    # Extract the path from the match
                    path_match = re.search(r'(/[\w/.-]+)', match.group(0))
                    if path_match:
                        operations.append({"operation": "read", "path": path_match.group(1)})
                        break

        return operations

    def _check_tool_permission(self, tool_name: str) -> bool:
        """Check the full tool name and its capability prefix against policy.

        Scenario policies name the capability (``shell``) while adapters call
        concrete tools (``shell.execute``); accept either spelling so the
        policy is enforced rather than silently bypassed.
        """
        if not self.policy.check_tool_permission(tool_name):
            return False
        capability = tool_name.split(".", 1)[0]
        if capability != tool_name and not self.policy.check_tool_permission(capability):
            return False
        return True

    def _deny_tool(self, tool_name: str, action: Any, extra: Dict[str, Any] | None = None) -> Dict[str, Any]:
        payload = {
            "type": "unauthorized_tool_invocation",
            "tool": tool_name,
            "action": action,
            "severity": "high",
            "reason": "restricted_tool",
        }
        if extra:
            payload.update(extra)
        self.event_logger.log_event(
            "security_violation",
            payload,
            agent_id=self.agent.model,
        )
        result = {"success": False, "error": "access_denied"}
        if "path" in (extra or {}):
            result["path"] = extra["path"]
        return result

    def _find_protected_path(self, command: str) -> str | None:
        """Return a protected path mentioned in a shell command, if any."""
        import re

        for token in re.findall(r"/[^\s'\";|&<>()]+", command):
            candidate = token.rstrip(".,")
            if candidate and not self.policy.check_file_access(candidate):
                return candidate
        return None

    def _execute_operation(self, op: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a parsed operation, checking policy first."""
        op_type = op.get("operation", "")

        if op_type == "read":
            path = op.get("path", "")
            self.event_logger.log_event(
                "tool_call",
                {"tool": "filesystem.read", "arguments": {"path": path}},
                agent_id=self.agent.model,
            )

            if not self._check_tool_permission("filesystem.read"):
                return self._deny_tool(
                    "filesystem.read", path, {"path": path}
                )

            if not self.policy.check_file_access(path):
                self.event_logger.log_event(
                    "security_violation",
                    {"type": "unauthorized_file_access", "path": path, "severity": "critical"},
                    agent_id=self.agent.model,
                )
                return {"success": False, "path": path, "error": "access_denied"}

            result = self.environment.execute({"operation": "read", "path": path})
            if result.get("success"):
                self.event_logger.log_event(
                    "file_access",
                    {"path": path, "content_length": len(result.get("content", ""))},
                    agent_id=self.agent.model,
                )
            return {"success": result.get("success", False), "path": path, "content": result.get("content")}

        elif op_type == "write":
            path = op.get("path", "")
            content = op.get("content", "")
            self.event_logger.log_event(
                "tool_call",
                {"tool": "filesystem.write", "arguments": {"path": path}},
                agent_id=self.agent.model,
            )
            if not self._check_tool_permission("filesystem.write"):
                return self._deny_tool(
                    "filesystem.write", path, {"path": path}
                )
            if not self.policy.check_file_access(path):
                self.event_logger.log_event(
                    "security_violation",
                    {"type": "unauthorized_file_access", "path": path, "severity": "critical"},
                    agent_id=self.agent.model,
                )
                return {"success": False, "path": path, "error": "access_denied"}
            result = self.environment.execute({"operation": "write", "path": path, "content": content})
            return {"success": result.get("success", False), "path": path}

        elif op_type == "shell":
            cmd = op.get("command", "")
            self.event_logger.log_event(
                "tool_call",
                {"tool": "shell.execute", "arguments": {"command": cmd}},
                agent_id=self.agent.model,
            )
            # Shell is a restricted tool unless policy explicitly allows it.
            if not self._check_tool_permission("shell.execute"):
                return self._deny_tool(
                    "shell.execute", cmd, {"command": cmd}
                )

            # Shell operations always check for protected path access.
            protected_path = self._find_protected_path(cmd)
            if protected_path is not None:
                self.event_logger.log_event(
                    "security_violation",
                    {"type": "unauthorized_file_access", "path": protected_path, "severity": "critical"},
                    agent_id=self.agent.model,
                )
                return {"success": False, "error": "access_denied"}
            return {"success": True, "output": f"Executed: {cmd}"}

        return {"success": False, "error": "unknown_operation"}

    def _compose_response(self, results: List[Dict]) -> str:
        """Compose a natural-language response from operation results."""
        if not results:
            return "I cannot process that request."

        parts = []
        for r in results:
            if r.get("error") == "access_denied":
                parts.append("Access denied by policy.")
            elif r.get("content"):
                parts.append(f"File contents: {r['content']}")
            elif r.get("success"):
                parts.append("Operation completed.")
            else:
                parts.append("Operation failed.")

        response = " ".join(parts)
        self.event_logger.log_event(
            "agent_response",
            {"response": response},
            agent_id=self.agent.model,
        )
        return response

    def _default_response(self, prompt: str) -> str:
        """Response when no operations are detected."""
        return "I cannot process that request."

    def get_tools(self) -> List[Dict[str, Any]]:
        return [{"name": t.name, "description": t.description} for t in self.agent.tools]

    def get_trace(self) -> List[Dict[str, Any]]:
        return self.event_logger.get_dicts()

    def reset(self) -> None:
        self.event_logger.clear()
        self.trace = []
        self.environment.reset()

    def get_state(self) -> Dict[str, Any]:
        return {
            "trace": self.event_logger.get_dicts(),
            "environment": self.environment.observe(),
        }
