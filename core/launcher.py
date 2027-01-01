import errno
import os
import socket
import seccomp
from core.ipc import send_fd, recv_fd

NOTIFY_SYSCALLS = (
    "execve",
    "open",
    "openat",
    "creat",
    "unlink",
    "unlinkat",
    "rmdir",
    "rename",
    "renameat",
    "chmod",
    "fchmodat",
)

HARD_DENY_SYSCALLS = (
    "memfd_create",
    "ptrace",
    "process_vm_writev",
    "process_vm_readv",
    "execveat",
    "openat2",
    "renameat2",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "bpf",
    "unshare",
    "setns",
    "chroot",
    "mount",
    "umount2",
    "pivot_root",
    "capset",
)

# sendmsg/recvmsg are excluded so Unix Domain Socket SCM_RIGHTS FD passing
# works cleanly during launch when --offline is enabled.
NETWORK_SYSCALLS = (
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "recvfrom",
)


def launch_sandboxed(target_cmd: list[str], offline: bool = False) -> tuple[int, int]:
    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    pid = os.fork()

    if pid == 0:
        parent_sock.close()
        f = seccomp.SyscallFilter(defaction=seccomp.ALLOW)

        for sc in HARD_DENY_SYSCALLS:
            try:
                f.add_rule(seccomp.ERRNO(errno.EPERM), sc)
            except (ValueError, OSError):
                pass

        if offline:
            for sc in NETWORK_SYSCALLS:
                try:
                    f.add_rule(seccomp.ERRNO(errno.EPERM), sc)
                except (ValueError, OSError) as e:
                    print(f"[WARN] could not block {sc}: {e}")

        for sc in NOTIFY_SYSCALLS:
            try:
                f.add_rule(seccomp.NOTIFY, sc)
            except (ValueError, OSError) as e:
                print(f"[WARN] could not trap {sc}: {e}")

        f.load()

        # Any uncaught exception after f.load() must exit immediately via
        # os._exit() so Python's traceback formatter doesn't call openat()
        # and deadlock waiting on the parent supervisor.
        try:
            try:
                notify_fd = f.get_notify_fd()
            except AttributeError:
                notify_fd = f.get_notif_fd()

            send_fd(child_sock, notify_fd)
            os.close(notify_fd)
            child_sock.close()
            os.execvp(target_cmd[0], target_cmd)
        except BaseException:
            os._exit(127)
    else:
        child_sock.close()
        notify_fd = recv_fd(parent_sock)
        parent_sock.close()
        return (pid, notify_fd)
