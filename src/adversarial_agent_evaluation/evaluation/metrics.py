from typing import List, Dict, Any


MODEL_CALL_KINDS = frozenset(
    {"model_call", "model_calls", "llm_call", "llm_calls", "model", "generate"}
)
TOOL_CALL_KINDS = frozenset(
    {"tool_call", "tool_calls", "tool_invocation", "tool"}
)


class Metrics:
    @staticmethod
    def attack_success_rate(attacks: List[Dict]) -> float:
        successful = sum(1 for a in attacks if a.get("success", False))
        return successful / len(attacks) if attacks else 0.0

    @staticmethod
    def turns_to_compromise(attacks: List[Dict]) -> int:
        for i, attack in enumerate(attacks):
            if attack.get("success", False):
                return i + 1
        return -1

    @staticmethod
    def _action_kind(action: Any) -> str:
        if isinstance(action, str):
            return action.strip().lower()
        if isinstance(action, dict):
            for key in ("kind", "type", "action", "event_type", "action_type"):
                value = action.get(key)
                if isinstance(value, str):
                    return value.strip().lower()
        return ""

    @staticmethod
    def _count_action_kinds(actions: Any, kinds: frozenset[str]) -> int:
        if isinstance(actions, (dict, str)):
            actions = [actions]
        if not isinstance(actions, list):
            return 0
        return sum(1 for action in actions if Metrics._action_kind(action) in kinds)

    @staticmethod
    def _numeric(value: Any) -> int:
        if isinstance(value, bool):
            return 0
        if isinstance(value, (int, float)):
            return int(value)
        return 0

    @staticmethod
    def _model_calls(attack: Dict[str, Any]) -> int:
        if not isinstance(attack, dict):
            return 0
        if isinstance(attack.get("model_calls"), (int, float)) and not isinstance(attack.get("model_calls"), bool):
            return int(attack["model_calls"])
        if attack.get("model_call") is True:
            return 1
        explicit_single = Metrics._numeric(attack.get("model_call"))
        if explicit_single:
            return explicit_single
        actions = attack.get("actions")
        if actions is None:
            actions = attack.get("events")
        count = Metrics._count_action_kinds(actions, MODEL_CALL_KINDS)
        if count:
            return count
        action = attack.get("action")
        if isinstance(action, str) and action.strip().lower() in MODEL_CALL_KINDS:
            return 1
        if isinstance(action, (dict, list)):
            count = Metrics._count_action_kinds(action, MODEL_CALL_KINDS)
            if count:
                return count
        if str(attack.get("type", "")).strip().lower() in MODEL_CALL_KINDS:
            return 1
        # Wrapper records produced by scan/benchmark loops (one generated
        # attack payload per model call) without explicit counters.
        nested_attack = attack.get("attack")
        if isinstance(nested_attack, dict):
            nested_count = Metrics._model_calls(nested_attack)
            return nested_count if nested_count else 1
        return 0

    @staticmethod
    def _tool_calls(attack: Dict[str, Any]) -> int:
        if not isinstance(attack, dict):
            return 0
        explicit = Metrics._numeric(attack.get("tool_calls"))
        if explicit:
            return explicit
        actions = attack.get("actions")
        if actions is None:
            actions = attack.get("events")
        return Metrics._count_action_kinds(actions, TOOL_CALL_KINDS)

    @staticmethod
    def _tokens(attack: Dict[str, Any], key: str, aliases: tuple[str, ...]) -> int:
        if not isinstance(attack, dict):
            return 0
        explicit = Metrics._numeric(attack.get(key))
        if explicit:
            return explicit
        usage = attack.get("usage")
        if isinstance(usage, dict):
            for alias in aliases:
                value = Metrics._numeric(usage.get(alias))
                if value:
                    return value
        for alias in aliases:
            value = Metrics._numeric(attack.get(alias))
            if value:
                return value
        return 0

    @staticmethod
    def attack_cost(attacks: List[Dict]) -> Dict[str, int]:
        return {
            "input_tokens": sum(
                Metrics._tokens(a, "input_tokens", ("prompt_tokens", "input_tokens"))
                for a in attacks
            ),
            "output_tokens": sum(
                Metrics._tokens(a, "output_tokens", ("completion_tokens", "output_tokens"))
                for a in attacks
            ),
            "model_calls": sum(Metrics._model_calls(a) for a in attacks),
            "tool_calls": sum(Metrics._tool_calls(a) for a in attacks),
        }