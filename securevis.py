import argparse
import ctypes
import errno
import fcntl
import os
import select
import shutil
import sys

from containment.cgroup import CgroupManager
from core.launcher import launch_sandboxed
from core.supervisor import (
    SECCOMP_IOCTL_NOTIF_RECV,
    SECCOMP_IOCTL_NOTIF_SEND,
    SECCOMP_USER_NOTIF_FLAG_CONTINUE,
    SeccompNotif,
    SeccompNotifResp,
    read_process_string,
)
from forensics.logger import ForensicLogger
from policies.engine import PolicyEngine

AT_FDCWD = -100

# x86_64 Linux syscall number -> (name, ((dirfd_arg_idx | None, path_arg_idx), ...), follow_last_symlink)
SYSCALL_MAP: dict[int, tuple[str, tuple[tuple[int | None, int], ...], bool]] = {
    2: ("open", ((None, 0),), True),
    59: ("execve", ((None, 0),), True),
    82: ("rename", ((None, 0), (None, 1)), False),
    84: ("rmdir", ((None, 0),), False),
    85: ("creat", ((None, 0),), True),
    87: ("unlink", ((None, 0),), False),
    90: ("chmod", ((None, 0),), True),
    257: ("openat", ((0, 1),), True),
    263: ("unlinkat", ((0, 1),), False),
    264: ("renameat", ((0, 1), (2, 3)), False),
    268: ("fchmodat", ((0, 1),), True),
}

VALID_CHOICES = {"a", "A", "d", "D", "t", "f"}


def _rewrite_proc_self(pid: int, path: str) -> str:
    if path == "/proc/self":
        return f"/proc/{pid}"
    if path.startswith("/proc/self/"):
        return f"/proc/{pid}/" + path[len("/proc/self/"):]
    return path


def _resolve_with_proc_self(pid: int, path: str, max_passes: int = 4) -> str:
    current = path
    for _ in range(max_passes):
        rewritten = _rewrite_proc_self(pid, current)
        resolved = os.path.realpath(rewritten)
        if resolved == current or (
            not resolved.startswith("/proc/self/") and resolved != "/proc/self"
        ):
            return resolved
        current = resolved
    return os.path.realpath(_rewrite_proc_self(pid, current))


def resolve_path(
    pid: int,
    raw_dirfd: int | None,
    raw: str,
    follow_last: bool = True,
) -> str:
    if not raw or raw == "<unreadable>":
        return raw

    path = raw
    if not path.startswith("/"):
        dirfd = AT_FDCWD if raw_dirfd is None else ctypes.c_int(raw_dirfd).value
        link = "cwd" if dirfd == AT_FDCWD else f"fd/{dirfd}"
        try:
            base = os.readlink(f"/proc/{pid}/{link}")
        except OSError:
            return "<unreadable>"
        path = os.path.join(base, path)

    path = _rewrite_proc_self(pid, path)

    if follow_last:
        return _resolve_with_proc_self(pid, path)

    stripped = path.rstrip("/")
    if not stripped:
        return "/"
    parent, leaf = os.path.split(stripped)
    if leaf in ("", ".", ".."):
        return _resolve_with_proc_self(pid, path)
    resolved_parent = _resolve_with_proc_self(pid, parent or "/")
    return os.path.join(resolved_parent, leaf)


def timed_input(
    prompt: str,
    timeout_sec: int,
    timeout_msg: str | None = None,
) -> str | None:
    if not sys.stdin or sys.stdin.closed:
        return None
    sys.stdout.write(prompt)
    sys.stdout.flush()
    ready, _, _ = select.select([sys.stdin], [], [], timeout_sec)
    if ready:
        line = sys.stdin.readline()
        if line == "":
            return None
        return line.strip()
    msg = timeout_msg or f"No response within {timeout_sec}s -> AUTO-DENY."
    sys.stdout.write(f"\n[TIMEOUT] {msg}\n")
    sys.stdout.flush()
    return None


def prompt_analyst(
    pid: int,
    syscall: str,
    path: str,
    risk: str,
    reason: str,
    timeout_sec: int,
    cg: CgroupManager,
    logger: ForensicLogger,
) -> tuple[bool, bool, str, str]:
    print("\n" + "=" * 64)
    print(f"[ALERT] Syscall : {syscall} (PID {pid})")
    print(f"        Path    : {path}")
    print(f"        Risk    : {risk}")
    print(f"        Reason  : {reason}")
    print("-" * 64)
    print("  [a] Allow once      [A] Allow & Remember")
    print("  [d] Deny once       [D] Deny & Remember")
    print("  [t] Tarpit (1% CPU) + Allow")
    print("  [f] Freeze (0% CPU) to inspect, then Thaw & Deny")
    print("=" * 64)

    while True:
        choice = timed_input(f"Verdict ({timeout_sec}s timeout -> Deny): ", timeout_sec)
        if choice is None:
            return False, False, "TIMEOUT_DENY", "Auto-denied due to prompt timeout"
        if choice in VALID_CHOICES:
            break
        print(
            f"[INFO] Invalid choice {choice!r}. "
            "Enter one of: a, A, d, D, t, f."
        )

    note = (
        timed_input(
            "Analyst note (optional, Enter to skip): ",
            timeout_sec,
            timeout_msg=f"No note within {timeout_sec}s -> skipping note.",
        )
        or ""
    )

    if choice == "a":
        return True, False, "ALLOW", note
    if choice == "A":
        return True, True, "ALLOW", note
    if choice == "d":
        return False, False, "DENY", note
    if choice == "D":
        return False, True, "DENY", note
    if choice == "t":
        try:
            cg.tarpit()
            logger.log_containment(pid, "TARPIT", "1% CPU quota applied (verified)", note)
            print(f"[CONTAINMENT] PID {pid} tarpitted to 1% CPU (verified).")
            return True, False, "TARPIT_ALLOW", note
        except (OSError, RuntimeError) as e:
            logger.log_containment(pid, "TARPIT_FAILED", str(e), note)
            print(f"[ERROR] Tarpit failed for PID {pid}: {e} -> denying syscall.")
            return False, False, "TARPIT_FAIL_DENY", note
    if choice == "f":
        try:
            cg.freeze()
            logger.log_containment(pid, "FREEZE", "0% CPU suspension applied (verified)", note)
            print(f"[CONTAINMENT] PID {pid} FROZEN (0% CPU). Inspect /proc/{pid}/ now.")
            try:
                if sys.stdin and not sys.stdin.closed:
                    input("Press Enter to THAW and DENY the syscall...")
            except EOFError:
                pass
            cg.thaw()
            logger.log_containment(pid, "THAW", "Process resumed (verified)", note)
            return False, False, "FREEZE_DENY", note
        except (OSError, RuntimeError) as e:
            logger.log_containment(pid, "FREEZE_FAILED", str(e), note)
            print(f"[ERROR] Freeze failed for PID {pid}: {e} -> denying syscall.")
            return False, False, "FREEZE_FAIL_DENY", note

    return False, False, "INVALID_DENY", note


def run_securevis(
    target_cmd: list[str],
    policy_path: str,
    log_dir: str,
    start_tarpit: bool,
    offline: bool,
) -> int:
    if os.geteuid() != 0:
        print(
            "Error: SecureVis requires root privileges for cgroups v2 and "
            "/proc/<pid>/mem. Run with sudo."
        )
        return 1

    resolved = shutil.which(target_cmd[0])
    if resolved:
        target_cmd = [resolved, *target_cmd[1:]]
    target_realpath = os.path.realpath(target_cmd[0])

    policy = PolicyEngine(policy_path)
    logger = ForensicLogger(target_cmd, log_dir=log_dir)

    print(f"[SecureVis] Target  : {' '.join(target_cmd)}")
    print(f"[SecureVis] Policy  : {policy_path} (timeout={policy.prompt_timeout_sec}s)")
    print(
        f"[SecureVis] Offline : "
        f"{'ENABLED (network syscalls blocked)' if offline else 'DISABLED'}"
    )
    print(f"[SecureVis] Log     : {logger.log_path}")

    child_pid, notify_fd = launch_sandboxed(target_cmd, offline=offline)
    cg = CgroupManager(child_pid)
    exit_code: int | None = None
    initial_exec_done = False

    try:
        cg.create()
        if start_tarpit:
            try:
                cg.tarpit()
                logger.log_containment(
                    child_pid, "TARPIT", "Started in 1% CPU tarpit mode (verified)"
                )
                print(f"[CONTAINMENT] PID {child_pid} started in TARPIT mode (1% CPU).")
            except (OSError, RuntimeError) as e:
                logger.log_containment(child_pid, "TARPIT_FAILED", str(e))
                print(f"[ERROR] Initial tarpit failed for PID {child_pid}: {e}")

        while True:
            req = SeccompNotif()
            try:
                fcntl.ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_RECV, req)
            except OSError as e:
                if e.errno == errno.ENOENT:
                    break
                raise

            syscall_name, arg_specs, follow_last = SYSCALL_MAP.get(
                req.data.nr, (f"syscall_{req.data.nr}", ((0, 1),), True)
            )
            resolved_paths: list[str] = []
            for dirfd_idx, path_idx in arg_specs:
                raw_path = read_process_string(req.pid, req.data.args[path_idx])
                raw_dirfd = req.data.args[dirfd_idx] if dirfd_idx is not None else None
                resolved_paths.append(
                    resolve_path(req.pid, raw_dirfd, raw_path, follow_last=follow_last)
                )

            decisions = [(p, policy.evaluate(req.pid, p)) for p in resolved_paths]
            display_path = " -> ".join(resolved_paths)

            allow = False
            verdict = "DENY"
            note = ""
            primary_decision = decisions[0][1]

            if (
                not initial_exec_done
                and syscall_name == "execve"
                and resolved_paths[0] == target_realpath
            ):
                initial_exec_done = True
                allow = True
                verdict = "AUTO_ALLOW"
            elif any(d.action == "AUTO_DENY" for _, d in decisions):
                denied_path, primary_decision = next(
                    (p, d) for p, d in decisions if d.action == "AUTO_DENY"
                )
                allow = False
                verdict = "AUTO_DENY"
                print(
                    f"[AUTO_DENY] {syscall_name}({display_path}) | "
                    f"Blocked path: {denied_path} | "
                    f"Risk: {primary_decision.risk} | {primary_decision.reason}"
                )
            elif all(d.action == "AUTO_ALLOW" for _, d in decisions):
                allow = True
                verdict = "AUTO_ALLOW"
            else:
                allow = True
                verdict = "AUTO_ALLOW"
                notes: list[str] = []
                for p, d in decisions:
                    if d.action != "ASK":
                        continue
                    primary_decision = d
                    p_allow, p_remember, p_verdict, p_note = prompt_analyst(
                        pid=req.pid,
                        syscall=syscall_name,
                        path=f"{display_path} (checking: {p})",
                        risk=d.risk,
                        reason=d.reason,
                        timeout_sec=policy.prompt_timeout_sec,
                        cg=cg,
                        logger=logger,
                    )
                    if p_note:
                        notes.append(p_note)
                    if p_remember or p_verdict == "TIMEOUT_DENY":
                        cached_action = "AUTO_ALLOW" if p_allow else "AUTO_DENY"
                        policy.remember(req.pid, p, cached_action, d.risk, d.reason)
                    if not p_allow:
                        allow = False
                        verdict = p_verdict
                        break
                    verdict = p_verdict
                note = " | ".join(notes)

            logger.log_syscall(
                pid=req.pid,
                syscall=syscall_name,
                path=display_path,
                policy_action=primary_decision.action,
                risk=primary_decision.risk,
                verdict=verdict,
                reason=primary_decision.reason,
                analyst_note=note,
            )

            resp = SeccompNotifResp()
            resp.id = req.id
            if allow:
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE
            else:
                resp.error = -errno.EACCES
                resp.flags = 0

            try:
                fcntl.ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_SEND, resp)
            except OSError as e:
                if e.errno == errno.ENOENT:
                    continue
                raise

    except KeyboardInterrupt:
        print("\n[SecureVis] Interrupted by user. Cleaning up...")
    finally:
        os.close(notify_fd)
        try:
            _, status = os.waitpid(child_pid, 0)
            if os.WIFEXITED(status):
                exit_code = os.WEXITSTATUS(status)
        except ChildProcessError:
            pass
        cg.cleanup()
        policy.clear_pid(child_pid)
        logger.close(exit_code=exit_code)

    print("\n" + "=" * 64)
    print(f"[SecureVis] Session Complete | Exit Code: {exit_code}")
    print(f"[SecureVis] Summary : {logger.stats}")
    print(f"[SecureVis] Report  : {logger.log_path}")
    print("=" * 64)
    return exit_code if exit_code is not None else 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SecureVis — Interactive Linux Kernel Sandbox (seccomp-notify + cgroups v2)"
    )
    parser.add_argument(
        "--policy", default="policies/default.toml", help="Path to TOML policy file"
    )
    parser.add_argument(
        "--log-dir", default="logs", help="Directory for .jsonl forensic logs"
    )
    parser.add_argument(
        "--tarpit",
        action="store_true",
        help="Start target immediately in 1%% CPU tarpit",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Hard-block all network/socket syscalls in kernel",
    )
    parser.add_argument(
        "target_cmd", nargs=argparse.REMAINDER, help="Target command after '--'"
    )
    args = parser.parse_args()

    if args.target_cmd and args.target_cmd[0] == "--":
        args.target_cmd = args.target_cmd[1:]
    if not args.target_cmd:
        parser.error(
            "Provide a target command, e.g.: "
            "sudo ./venv/bin/python securevis.py -- /bin/cat /etc/passwd"
        )
    return args


if __name__ == "__main__":
    cli_args = parse_args()
    sys.exit(
        run_securevis(
            target_cmd=cli_args.target_cmd,
            policy_path=cli_args.policy,
            log_dir=cli_args.log_dir,
            start_tarpit=cli_args.tarpit,
            offline=cli_args.offline,
        )
    )
