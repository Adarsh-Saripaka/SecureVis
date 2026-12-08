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
        self._cache: dict[tuple[int, str], PolicyDecision] = {}

    def evaluate(self, pid: int, path: str) -> PolicyDecision:
        cache_key = (pid, path)
        if cache_key in self._cache:
            return self._cache[cache_key]

        for tier in ("AUTO_DENY", "AUTO_ALLOW", "ASK"):
            for rule in self.rules:
                if rule.get("action") == tier and fnmatch.fnmatch(path, rule["pattern"]):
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
        action: str,
        risk: str = "MEDIUM",
        reason: str = "Remembered user verdict",
    ) -> None:
        self._cache[(pid, path)] = PolicyDecision(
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

    test_paths = [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/etc/shadow",
        "/home/adarsh/.git-credentials",
        "/etc/passwd",
        "/tmp/unknown.bin",
    ]

    print("--- Initial Policy Evaluations ---")
    for path in test_paths:
        decision = engine.evaluate(dummy_pid, path)
        print(f"{path} -> {decision}")

    print("\n--- Testing Remember & Cache ---")
    engine.remember(dummy_pid, "/etc/passwd", "AUTO_DENY")
    cached_decision = engine.evaluate(dummy_pid, "/etc/passwd")
    print(f"/etc/passwd (re-evaluated) -> {cached_decision}")
    assert cached_decision.cached is True, "Expected cached=True"
    assert cached_decision.action == "AUTO_DENY", "Expected action=AUTO_DENY"
    print("Assertion passed: cached=True confirmed!")
