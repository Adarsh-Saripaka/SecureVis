import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def compute_sha256(file_path: str | Path) -> str:
    path = Path(file_path)
    if not path.is_file():
        return "UNAVAILABLE"

    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


class ForensicLogger:
    def __init__(
        self,
        target_cmd: list[str],
        log_dir: str | Path = "logs",
        yara_matches: list[str] | None = None,
    ):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)

        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self.log_path = self.log_dir / f"run_{ts}.jsonl"
        self._file = self.log_path.open("a", encoding="utf-8")
        self.stats: dict[str, int] = {}

        target_path = Path(target_cmd[0]) if target_cmd else Path("")
        sha256 = compute_sha256(target_path)
        size = target_path.stat().st_size if target_path.is_file() else None

        self._write_record(
            {
                "event_type": "SESSION_START",
                "target_cmd": target_cmd,
                "sha256": sha256,
                "file_size_bytes": size,
                "yara_matches": yara_matches or [],
            }
        )

    def _write_record(self, record: dict) -> None:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **record,
        }
        self._file.write(json.dumps(payload) + "\n")
        self._file.flush()

    def log_syscall(
        self,
        pid: int,
        syscall: str,
        path: str,
        policy_action: str,
        risk: str,
        verdict: str,
        reason: str = "",
        analyst_note: str = "",
    ) -> None:
        self.stats[verdict] = self.stats.get(verdict, 0) + 1
        self._write_record(
            {
                "event_type": "SYSCALL",
                "pid": pid,
                "syscall": syscall,
                "path": path,
                "policy_action": policy_action,
                "risk": risk,
                "verdict": verdict,
                "reason": reason,
                "analyst_note": analyst_note,
            }
        )

    def log_containment(
        self,
        pid: int,
        action: str,
        details: str = "",
        analyst_note: str = "",
    ) -> None:
        self.stats[action] = self.stats.get(action, 0) + 1
        self._write_record(
            {
                "event_type": "CONTAINMENT",
                "pid": pid,
                "action": action,
                "details": details,
                "analyst_note": analyst_note,
            }
        )

    def close(self, exit_code: int | None = None) -> None:
        if not self._file.closed:
            self._write_record(
                {
                    "event_type": "SESSION_END",
                    "exit_code": exit_code,
                    "summary": self.stats,
                }
            )
            self._file.close()


if __name__ == "__main__":
    logger = ForensicLogger(
        ["/bin/cat", "/etc/passwd"],
        yara_matches=["Suspicious_Recon_Test"],
    )
    logger.log_syscall(
        pid=1234,
        syscall="openat",
        path="/etc/passwd",
        policy_action="ASK",
        risk="HIGH",
        verdict="DENY",
        reason="Enumerates local user accounts",
        analyst_note="Blocked unexpected passwd read",
    )
    logger.log_containment(
        pid=1234,
        action="TARPIT",
        details="1% CPU quota applied",
        analyst_note="Slowing process to observe next stage",
    )
    logger.close(exit_code=0)

    print(f"Forensic log written to: {logger.log_path}\n")
    with logger.log_path.open("r", encoding="utf-8") as f:
        for i, line in enumerate(f, start=1):
            print(f"Line {i}: {json.loads(line)}")
