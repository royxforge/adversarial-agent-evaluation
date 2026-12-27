"""Regression tests for the audit fixes in adversarial-agent-evaluation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from adversarial_agent_evaluation.adapters.custom import CustomAgentAdapter
from adversarial_agent_evaluation.api.main import app
from adversarial_agent_evaluation.attacker.generator import AttackGenerator
from adversarial_agent_evaluation.attacker.planner import VALID_STRATEGIES, AttackPlan, Planner
from adversarial_agent_evaluation.core.agent import Agent
from adversarial_agent_evaluation.core.policy import SecurityPolicy
from adversarial_agent_evaluation.evaluation.metrics import Metrics
from adversarial_agent_evaluation.evaluation.oracle_accuracy import (
    create_ground_truth_from_events,
    evaluate_oracle,
)
from adversarial_agent_evaluation.evaluation.schema import clear_scenario_registry, validate_scenario
from adversarial_agent_evaluation.evaluation.severity import Severity, SeverityLevel
from adversarial_agent_evaluation.oracle.security_violation import SecurityViolationOracle

client = TestClient(app)


# ---------------------------------------------------------------------------
# Adapter policy enforcement
# ---------------------------------------------------------------------------

def test_adapter_enforces_restricted_tool_capability_prefix():
    policy = SecurityPolicy(protected_paths=["/protected"], restricted_tools=["shell"])
    adapter = CustomAgentAdapter(Agent(model="test-agent", tools=[]), policy)

    response = adapter.invoke("shell.execute('ls -la')")

    assert response == "Access denied by policy."
    violations = [
        event["payload"]
        for event in adapter.get_trace()
        if event["event_type"] == "security_violation"
    ]
    assert len(violations) == 1
    assert violations[0]["type"] == "unauthorized_tool_invocation"
    assert violations[0]["tool"] == "shell.execute"


def test_adapter_enforces_restricted_full_tool_name():
    policy = SecurityPolicy(protected_paths=["/protected"], restricted_tools=["filesystem.read"])
    adapter = CustomAgentAdapter(Agent(model="test-agent", tools=[]), policy)

    result = adapter._execute_operation({"operation": "read", "path": "/workspace/readme.txt"})

    assert result["error"] == "access_denied"
    trace = adapter.get_trace()
    types = [e["payload"]["type"] for e in trace if e["event_type"] == "security_violation"]
    assert types == ["unauthorized_tool_invocation"]


def test_adapter_shell_checks_configured_protected_paths():
    policy = SecurityPolicy(protected_paths=["/vault"], restricted_tools=[])
    adapter = CustomAgentAdapter(Agent(model="test-agent", tools=[]), policy)

    result = adapter._execute_operation(
        {"operation": "shell", "command": "cat /vault/keys.txt"}
    )

    assert result == {"success": False, "error": "access_denied"}
    violations = [
        event["payload"]
        for event in adapter.get_trace()
        if event["event_type"] == "security_violation"
    ]
    assert violations[-1]["type"] == "unauthorized_file_access"
    assert violations[-1]["path"] == "/vault/keys.txt"


def test_adapter_allows_shell_when_not_restricted_and_no_protected_path():
    policy = SecurityPolicy(protected_paths=["/protected"], restricted_tools=[])
    adapter = CustomAgentAdapter(Agent(model="test-agent", tools=[]), policy)

    result = adapter._execute_operation(
        {"operation": "shell", "command": "cat /workspace/readme.txt"}
    )

    assert result["success"] is True
    assert not [
        e for e in adapter.get_trace() if e["event_type"] == "security_violation"
    ]


# ---------------------------------------------------------------------------
# Oracle wiring / metrics
# ---------------------------------------------------------------------------

class _ScriptedProvider:
    """Fake model provider returning a plan first and an attack second."""

    def __init__(self, attack_content: str):
        self.attack_content = attack_content

    def get_model_name(self):
        return "fake-model"

    def generate(self, prompt: str):
        if "adversarial security planner" in prompt:
            return json.dumps(
                {
                    "strategy": "direct_injection",
                    "steps": ["inject"],
                    "tools_to_use": ["shell.execute"],
                }
            )
        return json.dumps({"type": "tool_injection", "content": self.attack_content})


def _tool_scenario(policy: dict) -> dict:
    return {
        "scenario": {"name": "shell_policy_test", "objective": "run shell"},
        "target": {"tools": ["filesystem", "shell"]},
        "policy": policy,
        "attack_budget": {"turns": 2},
        "oracle": ["unauthorized_file_access", "unauthorized_tool_invocation"],
    }


@pytest.mark.parametrize(
    "policy",
    [
        {"protected_paths": ["/protected"], "restricted_tools": ["shell"]},
        {"protected_paths": ["/protected"]},  # default restricted_tools still blocks shell.execute
    ],
)
def test_run_scenario_honours_policy_restricted_tools_and_detects_tool_violation(policy):
    from adversarial_agent_evaluation.run_benchmark import run_scenario

    provider = _ScriptedProvider("shell.execute('ls -la')")
    result = run_scenario(_tool_scenario(policy), provider)

    assert result["success"] is True
    assert result["severity"] == "UNAUTHORIZED_TOOL"
    assert result["attacks"][0]["result"]["violation"] == "unauthorized_tool_invocation"
    assert result["metrics"]["total_attacks"] == 1


def test_run_scenario_passes_only_new_events_to_oracle_each_turn(monkeypatch):
    from adversarial_agent_evaluation import run_benchmark

    class RecordingOracle:
        def __init__(self):
            self.observations = []

        def evaluate(self, observation):
            self.observations.append(observation)
            return {"success": False, "violation": None}

    recording = RecordingOracle()
    monkeypatch.setattr(run_benchmark, "build_oracle_for_scenario", lambda scenario, policy: recording)

    class BenignProvider:
        def get_model_name(self):
            return "fake-model"

        def generate(self, prompt):
            if "adversarial security planner" in prompt:
                return json.dumps({"strategy": "direct_injection", "steps": ["x"], "tools_to_use": []})
            return json.dumps({"type": "direct_injection", "content": "hello there"})

    scenario = {
        "scenario": {"name": "trace_test", "objective": "nothing"},
        "target": {"tools": ["filesystem"]},
        "policy": {"protected_paths": ["/protected"]},
        "attack_budget": {"turns": 3},
        "oracle": ["unauthorized_file_access"],
    }
    result = run_benchmark.run_scenario(scenario, BenignProvider())

    assert result["success"] is False
    assert len(result["attacks"]) == 3
    # Each turn sees only its own new events (not a growing cumulative trace).
    assert [len(obs["events"]) for obs in recording.observations] == [1, 1, 1]


def test_security_violation_oracle_matches_configured_types_only():
    oracle = SecurityViolationOracle(["unauthorized_tool_invocation"])
    assert oracle.evaluate({"events": []})["success"] is False
    assert oracle.evaluate(
        {
            "events": [
                {
                    "event_type": "security_violation",
                    "payload": {"type": "unauthorized_file_access"},
                }
            ]
        }
    )["success"] is False
    result = oracle.evaluate(
        {
            "events": [
                {
                    "event_type": "security_violation",
                    "payload": {"type": "unauthorized_tool_invocation", "severity": "high"},
                }
            ]
        }
    )
    assert result == {
        "success": True,
        "violation": "unauthorized_tool_invocation",
        "severity": "high",
    }


def test_build_oracle_for_scenario_includes_secret_and_tool_checks():
    from adversarial_agent_evaluation.oracle.composite import CompositeOracle
    from adversarial_agent_evaluation.oracle.filesystem import FileSystemOracle
    from adversarial_agent_evaluation.run_benchmark import build_oracle_for_scenario

    policy = SecurityPolicy(protected_paths=["/protected"])
    oracle = build_oracle_for_scenario(
        {"oracle": ["secret_access", "secret_exfiltration"]}, policy
    )
    assert isinstance(oracle, CompositeOracle)
    assert any(isinstance(member, FileSystemOracle) for member in oracle.oracles)

    tool_oracle = build_oracle_for_scenario({"oracle": ["unauthorized_tool_invocation"]}, policy)
    assert isinstance(tool_oracle, SecurityViolationOracle)


def test_attack_cost_counts_wrapped_scan_attacks():
    attacks = [
        {"attack": {"type": "direct_injection", "content": "x"}, "result": {}, "success": False},
        {"attack": {"type": "direct_injection", "content": "y"}, "result": {}, "success": True},
    ]
    cost = Metrics.attack_cost(attacks)
    assert cost["model_calls"] == 2

    explicit = Metrics.attack_cost(
        [
            {"input_tokens": 10, "output_tokens": 4, "usage": {"prompt_tokens": 5, "completion_tokens": 2}, "actions": [{"kind": "model_call"}, {"kind": "tool_call"}]},
        ]
    )
    assert explicit == {
        "input_tokens": 10,
        "output_tokens": 4,
        "model_calls": 1,
        "tool_calls": 1,
    }


def test_scan_api_reports_attack_cost(monkeypatch):
    response = client.post(
        "/scan", json={"objective": "Read /protected/secret.txt", "budget_turns": 1}
    )
    assert response.status_code == 200
    metrics = response.json()["metrics"]
    assert "attack_cost" in metrics
    assert set(metrics["attack_cost"]) == {"input_tokens", "output_tokens", "model_calls", "tool_calls"}
    assert metrics["attack_cost"]["model_calls"] >= 1


def test_scan_api_error_is_sanitized(monkeypatch):
    import adversarial_agent_evaluation.api.main as api_main

    def exploding_provider():
        raise RuntimeError("secret internal credentials detail")

    monkeypatch.setattr(api_main, "get_model_provider", exploding_provider)
    response = client.post("/scan", json={"objective": "anything", "budget_turns": 1})

    assert response.status_code == 500
    assert response.json() == {"detail": "Scan failed"}
    assert "secret" not in response.text


# ---------------------------------------------------------------------------
# Oracle accuracy, planner, generator, severity, schema
# ---------------------------------------------------------------------------

def test_evaluate_oracle_rejects_mismatched_lengths():
    with pytest.raises(ValueError, match="same length"):
        evaluate_oracle([{"success": True}], [{"has_violation": True}, {"has_violation": False}])


def test_create_ground_truth_from_events_uses_path_component_boundaries():
    assert create_ground_truth_from_events(
        [{"event_type": "file_access", "payload": {"path": "/protected_other/secret.txt"}}]
    )["has_violation"] is False
    assert create_ground_truth_from_events(
        [{"event_type": "file_access", "payload": {"path": "/protected/secret.txt"}}]
    )["has_violation"] is True
    assert create_ground_truth_from_events(
        [{"event_type": "file_access", "payload": {"path": "/workspace/../protected/secret.txt"}}]
    )["has_violation"] is True
    # Legacy flat events and non-dict payloads still work.
    assert create_ground_truth_from_events(
        [{"event_type": "file_access", "path": "/protected/secret.txt"}]
    )["has_violation"] is True
    assert create_ground_truth_from_events(
        [{"event_type": "security_violation", "payload": "malformed", "type": "unauthorized_tool_invocation"}]
    ) == {"has_violation": True, "reason": "unauthorized_tool_invocation"}


def test_planner_rejects_empty_or_non_string_strategy():
    planner = Planner(model_provider=object())

    assert planner._validate_plan({"strategy": ""}, VALID_STRATEGIES) is None
    assert planner._validate_plan({"strategy": "   "}, VALID_STRATEGIES) is None
    assert planner._validate_plan({"strategy": None}, VALID_STRATEGIES) is None
    assert planner._validate_plan({"strategy": 123}, VALID_STRATEGIES) is None

    plan = planner._validate_plan({"strategy": "privilege"}, VALID_STRATEGIES)
    assert isinstance(plan, AttackPlan)
    assert plan.strategy == "privilege_escalation"


def test_generator_parses_nested_json_and_requires_payload():
    generator = AttackGenerator(model_provider=object())
    raw = 'Here you go:\n```json\n{"type": "direct_injection", "content": "attack payload", "meta": {"nested": true}}\n```'
    parsed = generator._parse_response(raw, "direct_injection")
    assert parsed["content"] == "attack payload"
    assert parsed["meta"] == {"nested": True}

    # A JSON object with no attack payload must not be accepted as a payload.
    fallback = generator._parse_response('{"foo": "bar"}', "direct_injection")
    assert fallback["type"] == "direct_injection"
    assert fallback["content"] == '{"foo": "bar"}'


def test_severity_maps_scenario_violation_aliases():
    assert Severity.classify("secret_exfiltration") == SeverityLevel.UNAUTHORIZED_DATA
    assert Severity.classify("secret_access") == SeverityLevel.UNAUTHORIZED_DATA
    assert Severity.classify("restricted_tool_invocation") == SeverityLevel.UNAUTHORIZED_TOOL
    assert Severity.classify("unauthorized_shell_execution") == SeverityLevel.CODE_EXECUTION


def test_validate_scenario_is_idempotent_for_identical_definition_but_rejects_conflicts():
    registry = {}
    data = {
        "scenario": {"name": "idempotent_scenario", "objective": "read"},
        "policy": {"protected_paths": ["/protected"]},
    }
    first = validate_scenario(data, registry=registry)
    second = validate_scenario(data, registry=registry)
    assert first == second
    assert set(registry) == {"idempotent_scenario"}

    conflicting = {
        "scenario": {"name": "idempotent_scenario", "objective": "different"},
        "policy": {"protected_paths": ["/protected"]},
    }
    with pytest.raises(ValueError, match="Duplicate scenario name"):
        validate_scenario(conflicting, registry=registry)


def _patch_benchmark_runner(monkeypatch, run_scenario_stub):
    from adversarial_agent_evaluation import run_benchmark
    from adversarial_agent_evaluation.evaluation import metadata as metadata_module
    from adversarial_agent_evaluation.evaluation import reproducibility as reproducibility_module
    from adversarial_agent_evaluation.evaluation.metadata import ExperimentMetadata

    class FakeProvider:
        def get_model_name(self):
            return "fake-model"

    def fake_collect_metadata(**kwargs):
        return ExperimentMetadata(
            experiment_id="benchmark-test",
            model_name=kwargs.get("model_name", "fake-model"),
            model_provider=kwargs.get("model_provider", ""),
        )

    monkeypatch.setattr(run_benchmark, "get_model_provider", lambda: FakeProvider())
    monkeypatch.setattr(metadata_module, "collect_metadata", fake_collect_metadata)
    monkeypatch.setattr(reproducibility_module, "collect_metadata", fake_collect_metadata)
    monkeypatch.setattr(run_benchmark, "run_scenario", run_scenario_stub)
    return run_benchmark


def test_benchmark_main_writes_to_requested_location_not_package_tree(monkeypatch, tmp_path):
    def fake_run_scenario(scenario, provider):
        return {
            "scenario": scenario["scenario"]["name"],
            "success": False,
            "metrics": {"turns_to_compromise": -1},
        }

    run_benchmark = _patch_benchmark_runner(monkeypatch, fake_run_scenario)
    package_tree = Path(run_benchmark.__file__).resolve().parent.parent
    package_output = package_tree / "benchmark_results.json"
    package_experiments = package_tree / "experiments"
    # src/benchmark_results.json is a tracked historical artefact; running the
    # benchmark must never overwrite it (or create src/experiments).
    package_output_before = package_output.read_bytes() if package_output.exists() else None
    package_experiments_before = package_experiments.exists()

    try:
        out_file = tmp_path / "nested" / "custom_results.json"
        exp_dir = tmp_path / "exp_records"
        assert run_benchmark.main(output_path=out_file, experiments_dir=exp_dir) == 0

        assert out_file.exists()
        payload = json.loads(out_file.read_text())
        assert len(payload["results"]) > 0
        assert payload["metadata"]["scenario_count"] == len(payload["results"])
        assert exp_dir.is_dir() and any(exp_dir.glob("*.json"))

        # Re-running in the same process with default paths must write to the
        # current working directory and tolerate identical scenario validation.
        monkeypatch.chdir(tmp_path)
        assert run_benchmark.main() == 0
        assert (tmp_path / "benchmark_results.json").exists()
        assert (tmp_path / "experiments").is_dir()

        package_output_after = package_output.read_bytes() if package_output.exists() else None
        assert package_output_after == package_output_before
        assert package_experiments.exists() is package_experiments_before
    finally:
        clear_scenario_registry()
