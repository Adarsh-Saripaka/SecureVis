import os
from pathlib import Path
CGROUP_ROOT = Path("/sys/fs/cgroup")

class CgroupManager:

	def __init__(self,pid: int):
		if os.geteuid()!=0:
			raise PermissionError("Cgroup management requires root privileges (run with sudo).")
		self.pid=pid
		self.cgroup_path=CGROUP_ROOT / f"securevis_{pid}"

	def create(self)->None:
		try:
			(CGROUP_ROOT / "cgroup.subtree_control").write_text("+cpu")
		except OSError:
			pass
		self.cgroup_path.mkdir(exist_ok=True)
		(self.cgroup_path / "cgroup.procs").write_text(str(self.pid))

	def tarpit(self,quota_us: int=1000, period_us: int=100000)->None:
		(self.cgroup_path / "cpu.max").write_text(f"{quota_us} {period_us}")

	def unthrottle(self,period_us: int=100000)->None:
		(self.cgroup_path / "cpu.max").write_text(f"max {period_us}")
	def freeze(self) -> None:
		(self.cgroup_path / "cgroup.freeze").write_text("1")
	def thaw(self) -> None:
		(self.cgroup_path / "cgroup.freeze").write_text("0")
	def cleanup(self) -> None:
		try:
			if (self.cgroup_path.exists()):
				self.cgroup_path.rmdir()
		except OSError:
			pass

if __name__ == "__main__":
	import subprocess
	import time
	proc=subprocess.Popen(["python3","-c","while True: pass"])
	try:
		cg = CgroupManager(proc.pid)
		cg.create()
		print(f"Burner PID {proc.pid} running at 100% CPU...")
		time.sleep(3)
		cg.tarpit()
		print("Tarpitted (1% CPU)")
		time.sleep(4)
		cg.freeze()
		print("Frozen (0% CPU)")
		time.sleep(4)
		cg.thaw()
		cg.unthrottle()
		print("Thawed and Unthrottled")
		time.sleep(2)

	finally:
		proc.terminate()
		proc.wait()
		cg.cleanup()
		print("Cleaned up cgroup")
