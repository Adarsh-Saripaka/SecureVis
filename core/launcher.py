import os
import socket
import seccomp

from ipc import send_fd,recv_fd

def launch_sandboxed(target_cmd: list[str])->tuple[int,int]:
	parent_sock,child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
	pid = os.fork()
	if(pid==0):
		parent_sock.close()
		f=seccomp.SyscallFilter(defaction=seccomp.ALLOW)
		openat_rule=f.add_rule(seccomp.NOTIFY,"openat")
		f.load()
		notify_fd=f.get_notify_fd()
		send_fd(child_sock,notify_fd)
		os.close(notify_fd)
		child_sock.close()
		os.execvp(target_cmd[0],target_cmd)
	else:
		child_sock.close()
		notify_fd=recv_fd(parent_sock)
		parent_sock.close()
		return (pid, notify_fd)

if __name__=="__main__":
	child_pid,notify_fd = launch_sandboxed(["cat","/etc/passwd"])
	print(child_pid)
	print(notify_fd)
	os.waitpid(child_pid,0)
