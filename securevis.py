import argparse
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

# x86_64 Linux syscall number -> (name, path_argument_index)
SYSCALL_MAP: dict[int, tuple[str,tuple[int, ...]]] = {
    2: ("open", (0,)),
    59: ("execve",(0,)),
    82: ("rename", (0,1)),
    84: ("rmdir", (0,)),
    85: ("creat", (0,)),
    87: ("unlink", (0,)),
    90: ("chmod", (0,)),
    257: ("openat",(1,)),
    263: ("unlinkat", (1,)),
    264: ("renameat", (1,3)),
    268: ("fchmodat", (1,)),
}


def timed_input(prompt: str, timeout_sec: int, timeout_msg: str | None = None) -> str | None:
    """Read a line from stdin with a fail-closed timeout."""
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
    msg = timeout_msg or f"No response within {timeout_sec}s -> AUTO_DENY."
    sys.stdout.write(f"\n[TIMEOUT] {msg}\n")
    sys.stdout.flush()
    return None

VALID_CHOICES = {"a","A","d","D","t","f"}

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
    """
    Prompt the analyst for a verdict.
    Returns: (allow, remember, verdict_label, analyst_note)
    """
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
	print(f"[INFO] Invalid choice {choice!r}." "Enter one of: a, A, d, D, t, f")
    note = ( timed_input("Analyst note (Optional, Enter to skip): ", timeout_sec, timeout_msg=f"No note within {timeout_sec}s -> skipping note.") or "")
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

    print("[INFO] Unrecognized choice -> failing closed (DENY).")
    return False, False, "DENY", note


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

            syscall_name, arg_idx = SYSCALL_MAP.get(
                req.data.nr, (f"syscall_{req.data.nr}", 1)
            )
            path = read_process_string(req.pid, req.data.args[arg_idx])
            decision = policy.evaluate(req.pid, path)

            allow = False
            verdict = "DENY"
            note = ""

            if (
                not initial_exec_done
                and syscall_name == "execve"
                and (path == target_cmd[0] or os.path.realpath(path) == target_realpath)
            ):
                initial_exec_done = True
                allow = True
                verdict = "AUTO_ALLOW"
            elif decision.action == "AUTO_ALLOW":
                allow = True
                verdict = "AUTO_ALLOW"
            elif decision.action == "AUTO_DENY":
                allow = False
                verdict = "AUTO_DENY"
                print(
                    f"[AUTO_DENY] {syscall_name}({path}) | "
                    f"Risk: {decision.risk} | {decision.reason}"
                )
            else:
                allow, remember, verdict, note = prompt_analyst(
                    pid=req.pid,
                    syscall=syscall_name,
                    path=path,
                    risk=decision.risk,
                    reason=decision.reason,
                    timeout_sec=policy.prompt_timeout_sec,
                    cg=cg,
                    logger=logger,
                )
                if remember or verdict == "TIMEOUT_DENY":
                    cached_action = "AUTO_ALLOW" if allow else "AUTO_DENY"
                    policy.remember(
                        req.pid, path, cached_action, decision.risk, decision.reason
                    )

            logger.log_syscall(
                pid=req.pid,
                syscall=syscall_name,
                path=path,
                policy_action=decision.action,
                risk=decision.risk,
                verdict=verdict,
                reason=decision.reason,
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
