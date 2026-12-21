import os
from pathlib import Path

CGROUP_ROOT = Path("/sys/fs/cgroup")


class CgroupManager:
    def __init__(self, pid: int):
        if os.geteuid() != 0:
            raise PermissionError(
                "Cgroup management requires root privileges (run with sudo)."
            )
        self.pid = pid
        self.cgroup_path = CGROUP_ROOT / f"securevis_{pid}"

    def create(self) -> None:
        if not (CGROUP_ROOT / "cgroup.controllers").exists():
            raise RuntimeError(
                "cgroups v2 unified hierarchy is not mounted at /sys/fs/cgroup."
            )

        subtree = CGROUP_ROOT / "cgroup.subtree_control"
        try:
            current = subtree.read_text().strip()
            if "cpu" not in current.split():
                subtree.write_text("+cpu")
        except OSError as e:
            print(f"[WARN] Could not enable +cpu in {subtree}: {e}")

        self.cgroup_path.mkdir(exist_ok=True)
        (self.cgroup_path / "cgroup.procs").write_text(str(self.pid))

    def tarpit(self, quota_us: int = 1000, period_us: int = 100000) -> bool:
        cpu_max = self.cgroup_path / "cpu.max"
        if not cpu_max.exists():
            raise RuntimeError(
                f"{cpu_max} not found — CPU controller is not delegated to this cgroup."
            )
        expected = f"{quota_us} {period_us}"
        cpu_max.write_text(expected)
        actual = cpu_max.read_text().strip()
        if not actual.startswith(f"{quota_us} "):
            raise RuntimeError(
                f"Tarpit verification failed: expected '{expected}', got '{actual}'."
            )
        return True

    def unthrottle(self, period_us: int = 100000) -> bool:
        cpu_max = self.cgroup_path / "cpu.max"
        if not cpu_max.exists():
            raise RuntimeError(
                f"{cpu_max} not found — CPU controller is not delegated to this cgroup."
            )
        expected = f"max {period_us}"
        cpu_max.write_text(expected)
        actual = cpu_max.read_text().strip()
        if not actual.startswith("max "):
            raise RuntimeError(
                f"Unthrottle verification failed: expected '{expected}', got '{actual}'."
            )
        return True

    def freeze(self) -> bool:
        freeze_file = self.cgroup_path / "cgroup.freeze"
        if not freeze_file.exists():
            raise RuntimeError(
                f"{freeze_file} not found — kernel does not support cgroup.freeze."
            )
        freeze_file.write_text("1")
        actual = freeze_file.read_text().strip()
        if actual != "1":
            raise RuntimeError(
                f"Freeze verification failed: expected '1', got '{actual}'."
            )
        return True

    def thaw(self) -> bool:
        freeze_file = self.cgroup_path / "cgroup.freeze"
        if not freeze_file.exists():
            raise RuntimeError(
                f"{freeze_file} not found — kernel does not support cgroup.freeze."
            )
        freeze_file.write_text("0")
        actual = freeze_file.read_text().strip()
        if actual != "0":
            raise RuntimeError(
                f"Thaw verification failed: expected '0', got '{actual}'."
            )
        return True

    def cleanup(self) -> None:
        try:
            if self.cgroup_path.exists():
                self.cgroup_path.rmdir()
        except OSError:
            pass


if __name__ == "__main__":
    import subprocess
    import time

    proc = subprocess.Popen(["python3", "-c", "while True: pass"])
    cg = None
    try:
        cg = CgroupManager(proc.pid)
        cg.create()
        print(f"Burner PID {proc.pid} running at 100% CPU...")
        time.sleep(3)

        cg.tarpit()
        print(f"Tarpitted (1% CPU) — verified cpu.max = {(cg.cgroup_path / 'cpu.max').read_text().strip()}")
        time.sleep(4)

        cg.freeze()
        print(f"Frozen (0% CPU) — verified cgroup.freeze = {(cg.cgroup_path / 'cgroup.freeze').read_text().strip()}")
        time.sleep(4)

        cg.thaw()
        cg.unthrottle()
        print("Thawed and Unthrottled — verified.")
        time.sleep(2)
    finally:
        proc.terminate()
        proc.wait()
        if cg is not None:
            cg.cleanup()
        print("Cleaned up cgroup.")
