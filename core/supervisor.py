import ctypes
import fcntl
import errno
import os
from core.launcher import launch_sandboxed

SECCOMP_IOCTL_NOTIF_RECV = 0xC0502100
SECCOMP_IOCTL_NOTIF_SEND = 0xC0182101
SECCOMP_USER_NOTIF_FLAG_CONTINUE = 1

class SeccompData(ctypes.Structure):
	_fields_ = [
		("nr",ctypes.c_int),
		("arch",ctypes.c_uint32),
		("instruction_pointer",ctypes.c_uint64),
		("args",ctypes.c_uint64*6),
	]

class SeccompNotif(ctypes.Structure):
        _fields_ = [
                ("id",ctypes.c_uint64),
                ("pid",ctypes.c_uint32),
                ("flags",ctypes.c_uint32),
                ("data",SeccompData),
        ]

class SeccompNotifResp(ctypes.Structure):
        _fields_ = [
                ("id",ctypes.c_uint64),
                ("val",ctypes.c_int64),
                ("error",ctypes.c_int32),
                ("flags",ctypes.c_uint32),
        ]


def run_supervisor(notify_fd: int)->None:
	while True:
		req=SeccompNotif()
		try:
			fcntl.ioctl(notify_fd,SECCOMP_IOCTL_NOTIF_RECV, req)
			path=read_process_string(req.pid,req.data.args[1])
		except OSError as e:
			if e.errno == errno.ENOENT:
				break
			raise
		print(f"Intercepted syscall: pid={req.pid}, nr={req.data.nr}, id={req.id}, path={path}")

		choice = input("[A]llow or [D]eny? ").strip().lower()
		resp=SeccompNotifResp()
		resp.id=req.id
		if(choice=="a"):
			resp.flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE
		else:
			resp.error=-errno.EACCES
			resp.flags=0
		try:
			fcntl.ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_SEND, resp)
		except OSError as e:
			if e.errno == errno.ENOENT:
				continue
			else:
				raise


def read_process_string(pid: int, addr: int, max_len: int=256)->str:
	try:
		with open(f"/proc/{pid}/mem","rb") as mem:
			mem.seek(addr)
			raw=mem.read(max_len)
			return raw.split(b"\x00",1)[0].decode("utf-8",errors="replace")
	except OSError:
		return "<unreadable>"
if __name__ == "__main__":
	assert ctypes.sizeof(SeccompData) == 64
	assert ctypes.sizeof(SeccompNotif) == 80
	assert ctypes.sizeof(SeccompNotifResp) == 24
	child_pid, notify_fd = launch_sandboxed(["cat","/etc/passwd"])
	run_supervisor(notify_fd)
	os.close(notify_fd)
	os.waitpid(child_pid,0)
