import fnmatch
import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass
class PolicyDecision:
    action: str
    risk: str
    reason: str
    matched_pattern: str
    cached: bool = False


class PolicyEngine:
    def __init__(self, policy_path: str | Path = "policies/default.toml"):
        with Path(policy_path).open("rb") as f:
            data = tomllib.load(f)
        settings = data.get("settings", {})
        self.prompt_timeout_sec: int = settings.get("prompt_timeout_sec", 15)
        self.default_action: str = settings.get("default_action", "ASK")
        self.default_risk: str = settings.get("default_risk", "MEDIUM")
        self.default_reason: str = settings.get(
            "default_reason", "Unclassified path access; verify before allowing."
        )
        self.rules: list[dict] = data.get("rules", [])
        self._cache: dict[tuple[int, str, str], PolicyDecision] = {}

    def _rule_matches_op(self, rule: dict, tier: str, operation: str) -> bool:
        allowed_ops = rule.get("operations")
        if allowed_ops is not None:
            return operation in allowed_ops
        if tier == "AUTO_ALLOW":
            return operation == "read"
        return True

    def evaluate(self, pid: int, path: str, operation: str = "read") -> PolicyDecision:
        cache_key = (pid, operation, path)
        if cache_key in self._cache:
            return self._cache[cache_key]

        for tier in ("AUTO_DENY", "AUTO_ALLOW", "ASK"):
            for rule in self.rules:
                if (
                    rule.get("action") == tier
                    and self._rule_matches_op(rule, tier, operation)
                    and fnmatch.fnmatch(path, rule["pattern"])
                ):
                    return PolicyDecision(
                        action=rule["action"],
                        risk=rule.get("risk", self.default_risk),
                        reason=rule.get("reason", self.default_reason),
                        matched_pattern=rule["pattern"],
                    )

        return PolicyDecision(
            action=self.default_action,
            risk=self.default_risk,
            reason=self.default_reason,
            matched_pattern="*",
        )

    def remember(
        self,
        pid: int,
        path: str,
        operation: str,
        action: str,
        risk: str = "MEDIUM",
        reason: str = "Remembered user verdict",
    ) -> None:
        self._cache[(pid, operation, path)] = PolicyDecision(
            action=action,
            risk=risk,
            reason=reason,
            matched_pattern="<cached>",
            cached=True,
        )

    def clear_pid(self, pid: int) -> None:
        keys_to_remove = [key for key in self._cache if key[0] == pid]
        for key in keys_to_remove:
            del self._cache[key]


if __name__ == "__main__":
    engine = PolicyEngine("policies/default.toml")
    dummy_pid = 1234

    assert engine.evaluate(dummy_pid, "/usr/share/doc/foo", "read").action == "AUTO_ALLOW"
    assert engine.evaluate(dummy_pid, "/usr/share/doc/foo", "delete").action == "ASK"
    assert engine.evaluate(dummy_pid, "/usr/share/doc/foo", "write").action == "ASK"
    assert engine.evaluate(dummy_pid, "/etc/shadow", "read").action == "AUTO_DENY"
    assert engine.evaluate(dummy_pid, "/etc/shadow", "delete").action == "AUTO_DENY"

    engine.remember(dummy_pid, "/etc/passwd", "read", "AUTO_ALLOW")
    assert engine.evaluate(dummy_pid, "/etc/passwd", "read").cached is True
    assert engine.evaluate(dummy_pid, "/etc/passwd", "read").action == "AUTO_ALLOW"
    assert engine.evaluate(dummy_pid, "/etc/passwd", "delete").cached is False
    assert engine.evaluate(dummy_pid, "/etc/passwd", "delete").action == "ASK"

    print("All S6 and S7 PolicyEngine assertions passed!")
