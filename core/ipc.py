import socket
import array


def send_fd(sock: socket.socket, fd: int) ->None:
	fd_array = array.array("i",[fd])
	sock.sendmsg([b"x"],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,fd_array)])

def recv_fd(sock: socket.socket) -> int:
	cmsg = socket.CMSG_LEN(array.array("i").itemsize)
	msg,ancdata,flags,addr = sock.recvmsg(1,cmsg)
	for cmsg_level,cmsg_type,cmsg_data in ancdata:
		if cmsg_level==socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
			fd_array=array.array("i")
			fd_array.frombytes(cmsg_data)
			return fd_array[0]

	raise RuntimeError("No file descriptor received in the anc data")


