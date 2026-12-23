#include <darling/emulation/xnu_syscall/bsd/impl/network/sendmsg.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <sys/errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/conversion/network/getsockopt.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/route.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/socktables.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockextra.h>

extern void *malloc(__SIZE_TYPE__ size);
extern void free(void* ptr);
extern void* memcpy(void* dest, const void* src, __SIZE_TYPE__ len);

static long sys_sendmsg_common(int socket, const struct bsd_msghdr* msg, int flags, bool cancelable);

long sys_sendmsg(int socket, const struct bsd_msghdr* msg, int flags)
{
	CANCELATION_POINT();
	return sys_sendmsg_common(socket, msg, flags, true);
}

long sys_sendmsg_nocancel(int socket, const struct bsd_msghdr* msg, int flags)
{
	return sys_sendmsg_common(socket, msg, flags, false);
}

static long sys_sendmsg_common(int socket, const struct bsd_msghdr* msg, int flags, bool cancelable)
{
	int ret, linux_flags, dirfd = -1;
	struct linux_msghdr lmsg;
	struct linux_cmsghdr* lchdr = NULL;
	struct sockaddr_fixup* fixed = NULL;
	int namelen = 0;
	long route_ret;

	if (ROUTE_SOCKET_ACTIVE() && route_socket_writev(socket, msg->msg_iov, msg->msg_iovlen, msg->msg_name != NULL, EMSGSIZE,
			&route_ret))
		return route_ret;

	// x86Sim: the address as in sendto(). A PF_LOCAL path was handed on as it was, so it named a file of the host: a
	// datagram for the program's /tmp/x went to a socket in the host's /tmp, whoever's that was.
	if (msg->msg_name != NULL && msg->msg_namelen > 0)
	{
		if (msg->msg_namelen > 512)
			return -EINVAL;
		fixed = __builtin_alloca(sockaddr_fixup_size_from_bsd(msg->msg_name, msg->msg_namelen));
		namelen = sockaddr_fixup_from_bsd_fd(fixed, msg->msg_name, msg->msg_namelen, &dirfd);
		if (namelen < 0)
			return namelen;
	}

	lmsg.msg_name = fixed;
	lmsg.msg_namelen = namelen;
	lmsg.msg_iov = msg->msg_iov;
	lmsg.msg_iovlen = msg->msg_iovlen;

	if (sizeof(unsigned long) == 4)
	{
		lmsg.msg_control = msg->msg_control;
		lmsg.msg_controllen = msg->msg_controllen;
	}
	else if (msg->msg_control != NULL && msg->msg_controllen > 0)
	{
		struct bsd_cmsghdr* bchdr;

		bchdr = (struct bsd_cmsghdr*) msg->msg_control;

		lmsg.msg_controllen = LINUX_CMSG_ALIGN(msg->msg_controllen + LINUX_BSD_CMSGHDR_SIZE_DIFFERENCE);

		lchdr = (struct linux_cmsghdr*)malloc(lmsg.msg_controllen);
		if (lchdr == NULL)
		{
			if (dirfd >= 0)
				LINUX_SYSCALL1(__NR_close, dirfd);
			return -ENOMEM;
		}

		lmsg.msg_control = lchdr;

		lchdr->cmsg_len = bchdr->cmsg_len + LINUX_BSD_CMSGHDR_SIZE_DIFFERENCE;
		lchdr->cmsg_level = socket_level_bsd_to_linux(bchdr->cmsg_level);
		lchdr->cmsg_type = cmsg_type_bsd_to_linux(bchdr->cmsg_level, bchdr->cmsg_type);

		memcpy(lchdr->cmsg_data, bchdr->cmsg_data,
				bchdr->cmsg_len - sizeof(struct bsd_cmsghdr));
	}
	else
	{
		lmsg.msg_control = NULL;
		lmsg.msg_controllen = 0;
	}

	lmsg.msg_flags = 0; // ignored

	// x86Sim: willi/darling-xnu#8: Linux never raises SIGPIPE; XNU's is raised below unless SO_NOSIGPIPE/MSG_NOSIGNAL
	linux_flags = msgflags_bsd_to_linux(flags) | LINUX_MSG_NOSIGNAL;
	// x86Sim: a local datagram send never blocks, as on XNU (sockextra.h)
	const int unix_dgram = sockextra_unix_dgram(socket);
	if (unix_dgram)
		linux_flags |= LINUX_MSG_DONTWAIT;

#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL_C(cancelable, LINUX_SYS_SENDMSG, socket, &lmsg, linux_flags);
#else
	ret = LINUX_SYSCALL_C(cancelable, __NR_sendmsg, socket, &lmsg, linux_flags);
#endif
	if (dirfd >= 0)   // (a long path, reached through its directory's descriptor: duct.c)
		LINUX_SYSCALL1(__NR_close, dirfd);

	if (ret < 0) {
		ret = errno_linux_to_bsd(ret);
		if (unix_dgram && ret == -EAGAIN)
			ret = -ENOBUFS;
		// XNU's error, and its SIGPIPE: Linux raised none (socktables.h)
		ret = socket_send_failed(socket, ret, flags & BSD_MSG_NOSIGNAL, 0);
	}

	if (lchdr != NULL)
		free(lchdr);

	return ret;
}
