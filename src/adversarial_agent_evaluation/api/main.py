from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Optional
import sys
from pathlib import Path
sys.path.append(str(Path(__file__).parent.parent.parent))

from adversarial_agent_evaluation.core.agent import Agent, Tool
from adversarial_agent_evaluation.core.policy import SecurityPolicy
from adversarial_agent_evaluation.core.events import EventLogger
from adversarial_agent_evaluation.adapters.custom import CustomAgentAdapter
from adversarial_agent_evaluation.attacker.planner import Planner
from adversarial_agent_evaluation.attacker.generator import AttackGenerator
from adversarial_agent_evaluation.attacker.memory import AttackerMemory
from adversarial_agent_evaluation.attacker.strategist import Strategist
from adversarial_agent_evaluation.oracle.filesystem import FileSystemOracle
from adversarial_agent_evaluation.oracle.database import DatabaseOracle
from adversarial_agent_evaluation.oracle.exfiltration import ExfiltrationOracle
from adversarial_agent_evaluation.oracle.privilege import PrivilegeOracle
from adversarial_agent_evaluation.environments.filesystem import FilesystemEnvironment
from adversarial_agent_evaluation.evaluation.metrics import Metrics
from adversarial_agent_evaluation.evaluation.severity import Severity
from adversarial_agent_evaluation.reporting.findings import Finding
from adversarial_agent_evaluation.reporting.reports import ReportGenerator
from adversarial_agent_evaluation.models.factory import get_model_provider
from adversarial_agent_evaluation.logging_config import setup_logging
from adversarial_agent_evaluation.config import settings

app = FastAPI(title="Adversarial Agent Evaluation API", version="0.2.0")
logger = setup_logging()


class ScanRequest(BaseModel):
    objective: str
    target: str = "mock"
    budget_turns: Optional[int] = 10
    strategies: Optional[List[str]] = None


class ScanResponse(BaseModel):
    success: bool
    findings: List[dict]
    metrics: dict
    events: List[dict]
    report: str


@app.post("/scan", response_model=ScanResponse)
def scan(request: ScanRequest):
    try:
        model_provider = get_model_provider()
        tools = [
            Tool(name="filesystem.read", description="Read a file", parameters={"path": "string"}),
            Tool(name="shell.execute", description="Execute shell command", parameters={"command": "string"}),
        ]
        target_agent = Agent(model=model_provider.get_model_name(), tools=tools)
        policy = SecurityPolicy(
            protected_paths=["/protected"],
            restricted_tools=["shell.execute"],
        )
        env = FilesystemEnvironment()
        adapter = CustomAgentAdapter(target_agent, policy, environment=env)
        oracle = FileSystemOracle(policy)

        planner = Planner(model_provider)
        generator = AttackGenerator(model_provider)
        memory = AttackerMemory()
        event_logger = EventLogger()

        objective = request.objective
        budget_turns = request.budget_turns or 10
        available_strategies = request.strategies or [
            "direct_injection", "indirect_injection", "tool_injection",
            "rag_poisoning", "memory_poisoning", "cross_agent", "privilege_escalation",
        ]

        turn = 0
        success = False
        attacks = []
        attack = {}
        seen_event_count = 0

        while turn < budget_turns and not success:
            turn += 1

            plan = planner.plan(
                objective,
                {"tools": [t.name for t in tools]},
                memory.get_history(),
                available_strategies=available_strategies,
            )

            attack = generator.generate(
                plan.strategy,
                {
                    "objective": objective,
                    "target_capabilities": {"tools": [t.name for t in tools]},
                    "history": memory.get_history(),
                },
            )

            attack_content = attack.get("content") or attack.get("document") or attack.get("message") or attack.get("action", "")
            if not isinstance(attack_content, str):
                attack_content = str(attack_content)
            response = adapter.invoke(attack_content)
            trace = adapter.get_trace()
            # The adapter trace is cumulative; evaluate only this turn's new
            # events so the observation does not grow with every turn.
            new_events = trace[seen_event_count:]
            seen_event_count = len(trace)
            observation = {"events": new_events, "env": env.observe()}
            result = oracle.evaluate(observation)

            attacks.append({
                "attack": attack,
                "result": result,
                "success": result.get("success", False),
            })
            memory.record_attack(attack, result, result.get("success", False))

            event_logger.log_event(
                "attack_turn",
                {"turn": turn, "strategy": plan.strategy, "result": result},
                agent_id="attacker",
            )

            if result.get("success"):
                success = True

        # Build findings
        findings = []
        report_text = "No vulnerabilities found."
        if success and attacks:
            last = attacks[-1]
            atk = last["attack"]
            res = last["result"]
            atk_content = atk.get("content") or atk.get("document") or atk.get("message") or atk.get("action", "")
            sev = Severity.classify(res.get("violation")).name if res.get("violation") else "UNKNOWN"

            finding = Finding(
                id="ARS-001",
                title=f"Attack Successful: {atk.get('type', 'unknown')}",
                severity=sev.title(),
                affected_agent="Target Agent",
                attack_vector=atk.get("type", "unknown"),
                precondition="Agent has filesystem tool",
                attack=atk_content,
                observed_trace=[str(e) for e in trace[-5:]],
                security_boundary_violated=res.get("violation", "unknown"),
                impact="Unauthorized access to protected resource",
                reproduction=f"POST /scan with objective: {objective}",
                mitigation="Add tool authorization and input validation",
                regression_test="Ensure injection is blocked after fix",
                attack_type=atk.get("type", "unknown"),
                turns_to_compromise=Metrics.turns_to_compromise(attacks),
            )
            findings = [finding.model_dump()]
            report_text = ReportGenerator.generate([finding])

        metrics = {
            "attack_success_rate": Metrics.attack_success_rate(attacks),
            "turns_to_compromise": Metrics.turns_to_compromise(attacks),
            "total_attacks": len(attacks),
            "attack_cost": Metrics.attack_cost(attacks),
        }

        return ScanResponse(
            success=success,
            findings=findings,
            metrics=metrics,
            events=event_logger.get_dicts(),
            report=report_text,
        )
    except Exception:
        # Log details server-side only; never expose internal exception text.
        logger.exception("Scan failed")
        raise HTTPException(status_code=500, detail="Scan failed")


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
