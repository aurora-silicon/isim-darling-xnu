// Linux-side stand-ins for what the emulation sources call outside the files under test, plus host helpers the
// tests (built with Darling's headers) can't write themselves. Built with the host's own headers.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

// prlimit64 answered from a table instead of the kernel, when a test turns it on
int fake_prlimit;
unsigned long long fake_limits[16][2];
int fake_prlimit_sets;

// geteuid's answer, when a test wants to be another user (-1: the real one)
int fake_euid = -1;
// where another user puts a link to /tmp/elsewhere, right before the next mkdirat() of that path
const char* shim_faster;

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
	if (fake_prlimit && nr == SYS_prlimit64) {
		unsigned int which = a2;
		unsigned long long* new = (void*) a3;
		unsigned long long* old = (void*) a4;
		if (which >= 16)
			return -EINVAL;
		if (old) {
			old[0] = fake_limits[which][0];
			old[1] = fake_limits[which][1];
		}
		if (new) {
			fake_limits[which][0] = new[0];
			fake_limits[which][1] = new[1];
			fake_prlimit_sets++;
		}
		return 0;
	}
	if (fake_euid >= 0 && nr == SYS_geteuid)
		return fake_euid;
	if (shim_faster && nr == SYS_mkdirat && strcmp((const char*) a2, shim_faster) == 0) {
		symlink("/tmp/elsewhere", shim_faster);
		shim_faster = NULL;
	}
	long ret = syscall(nr, a1, a2, a3, a4, a5, a6);
	return ret < 0 ? -errno : ret;
}

// common/bsdthread/per_thread_wd.h (see shim-include)
int shim_perthread_wd = AT_FDCWD;
int get_perthread_wd(void) { return shim_perthread_wd; }

// vchroot_expand: there's no prefix here; the path and its base directory stay as given, unless a test names a prefix:
// then that goes in front of the path (the first member, char[4096]), and vchroot_unexpand takes it off again
const char* shim_prefix;
int vchroot_expand(void* args)
{
	char path[4096];
	if (shim_prefix && snprintf(path, sizeof(path), "%s%s", shim_prefix, (char*) args) < (int) sizeof(path))
		strcpy(args, path);
	return 0;
}
int vchroot_unexpand(void* args)
{
	char* path = args;
	size_t n = shim_prefix ? strlen(shim_prefix) : 0;
	if (n && strncmp(path, shim_prefix, n) == 0)
		memmove(path, path + n, strlen(path + n) + 1);
	return 0;
}

// common/simple.c, which needs a header that Darling's build makes; the files under test use %s, %d and %x
int __simple_snprintf(char* buffer, size_t size, const char* format, ...)
{
	va_list args;
	va_start(args, format);
	int n = vsnprintf(buffer, size, format, args);
	va_end(args);
	return n;
}

// bsdthread/pthread_canceled: never canceled
long sys_pthread_canceled(int action) { (void) action; return -EINVAL; }

int pthread_testcancel_presyscall(void) { return 0; }
long pthread_cancelable_syscall_restart(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
	return linux_syscall(a1, a2, a3, a4, a5, a6, nr);
}

// the network helpers' tables (socktables.h) and the kind of a socket: a test has no routing socket, no held errors, no
// SO_NOSIGPIPE, and may block
volatile int route_socket_count;
int route_socket_writev(int fd, const void* iov, int count, int addressed, int count_errno, long* result) { return 0; }
long socket_error_send(int fd, long ret) { return ret; }
long socket_send_done(int fd, long ret, int msg_nosignal, int linux_raised) { return ret; }
int sockextra_unix_dgram(int fd) { return 0; }

// route.h (sysctl_net.c's NET_RT_DUMP): not under test
int route_dump(int af, void* old, unsigned long* oldlen) { (void) af; (void) old; (void) oldlen; return -ENOSYS; }

// ---- host helpers

int host_mkdirs(const char* base, int* wd_fd, int* dir_fd)
{
	char a[4096], b[4096];
	snprintf(a, sizeof(a), "%s/wd", base);
	snprintf(b, sizeof(b), "%s/dirfd", base);
	mkdir(base, 0755);
	mkdir(a, 0755);
	mkdir(b, 0755);
	*wd_fd = open(a, O_RDONLY | O_DIRECTORY);
	*dir_fd = open(b, O_RDONLY | O_DIRECTORY);
	return *wd_fd >= 0 && *dir_fd >= 0 ? 0 : -1;
}

// the symlink's target, or "" if there's no symlink at base/sub/name
const char* host_readlink(const char* base, const char* sub, const char* name)
{
	static char target[4096];
	char path[4096];
	snprintf(path, sizeof(path), "%s/%s/%s", base, sub, name);
	ssize_t n = readlink(path, target, sizeof(target) - 1);
	target[n > 0 ? n : 0] = 0;
	return target;
}

// a child that exits 42 once gate is closed
int host_spawn_gated(int* gate)
{
	int p[2];
	if (pipe(p))
		return -1;
	pid_t pid = fork();
	if (pid == 0) {
		char c;
		close(p[1]);
		read(p[0], &c, 1);
		_exit(42);
	}
	close(p[0]);
	*gate = p[1];
	return pid;
}

void host_release(int gate) { close(gate); }

int host_sigchld(void) { return SIGCHLD; }

unsigned long long host_sysfs(const char* ifname, const char* file)
{
	char path[256];
	unsigned long long v = 0;
	snprintf(path, sizeof(path), "/sys/class/net/%s/%s", ifname, file);
	FILE* f = fopen(path, "r");
	if (!f)
		return ~0ULL;
	if (fscanf(f, "%llu", &v) != 1)
		v = ~0ULL;
	fclose(f);
	return v;
}

unsigned int host_if_index(const char* ifname) { return if_nametoindex(ifname); }

// some packets over the loopback, so its counters aren't all zero
void host_lo_traffic(int count)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in sin = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(sin);
	bind(s, (void*) &sin, sizeof(sin));
	getsockname(s, (void*) &sin, &len);
	for (int i = 0; i < count; i++)
		sendto(s, "x", 1, 0, (void*) &sin, sizeof(sin));
	close(s);
}

static int write_file(const char* path, const char* text)
{
	int fd = open(path, O_WRONLY);
	int ok = fd >= 0 && write(fd, text, strlen(text)) == (ssize_t) strlen(text);
	if (fd >= 0)
		close(fd);
	return ok ? 0 : -1;
}

// an empty /tmp for this process alone, in namespaces of its own where it is uid 0, as a rootless container's processes
int host_private_tmp(void)
{
	char uid[32], gid[32];
	snprintf(uid, sizeof(uid), "0 %u 1\n", getuid());
	snprintf(gid, sizeof(gid), "0 %u 1\n", getgid());
	if (unshare(CLONE_NEWUSER | CLONE_NEWNS) || write_file("/proc/self/setgroups", "deny") ||
		write_file("/proc/self/uid_map", uid) || write_file("/proc/self/gid_map", gid))
		return -1;
	return mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777");
}

int host_dir(const char* path, int mode)
{
	char s[4096];
	snprintf(s, sizeof(s), "%s", path);
	for (char* c = s + 1; (c = strchr(c, '/')); *c++ = '/') {
		*c = 0;
		mkdir(s, 0755);
	}
	return mkdir(path, 0755) || chmod(path, mode) ? -1 : 0;
}

// a folder that is root's, and root isn't in the namespace of host_private_tmp()
int host_foreign_dir(const char* path)
{
	struct stat st;
	if (mkdir(path, 0755) || mount("/usr", path, NULL, MS_BIND | MS_REC, NULL) || lstat(path, &st))
		return -1;
	return S_ISDIR(st.st_mode) && st.st_uid != geteuid() ? 0 : -1;
}

int host_link(const char* to, const char* path) { return symlink(to, path); }

const char* host_target(const char* path)
{
	static char target[4096];
	ssize_t n = readlink(path, target, sizeof(target) - 1);
	target[n > 0 ? n : 0] = 0;
	return target;
}

// the permission bits of what has that name, link or not; -1 if nothing has
int host_mode(const char* path)
{
	struct stat st;
	return lstat(path, &st) ? -1 : (int) (st.st_mode & 07777);
}

int host_entries(const char* path)
{
	int n = 0;
	DIR* d = opendir(path);
	if (!d)
		return -1;
	while (readdir(d))
		n++;
	closedir(d);
	return n - 2;
}

static int remove_one(const char* path, const struct stat* st, int type, struct FTW* at)
{
	(void) st; (void) type; (void) at;
	return remove(path);
}
int host_remove(const char* path) { return nftw(path, remove_one, 16, FTW_DEPTH | FTW_PHYS | FTW_MOUNT); }

int host_umask(int mask) { return umask(mask); }
int host_socket(void) { return socket(AF_UNIX, SOCK_STREAM, 0); }
int host_bind(int fd, const void* addr, int len) { return bind(fd, addr, len) ? -errno : 0; }
int host_connect(int fd, const void* addr, int len) { return connect(fd, addr, len) ? -errno : 0; }
int host_listen(int fd) { return listen(fd, 1); }
int host_getsockname(int fd, void* addr, int* len) { return getsockname(fd, addr, (socklen_t*) len); }

// a datagram socket, bound to that path if there is one
int host_dgram(const char* path)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	int s = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (path) {
		snprintf(a.sun_path, sizeof(a.sun_path), "%s", path);
		if (bind(s, (void*) &a, sizeof(a)))
			return -1;
	}
	return s;
}

// the size of the next datagram; -1 if there is none
int host_got(int fd)
{
	char b[8];
	return recv(fd, b, sizeof(b), MSG_DONTWAIT);
}

int host_pair(int* a, int* b)
{
	int s[2];
	int ret = socketpair(AF_UNIX, SOCK_DGRAM, 0, s);
	*a = s[0];
	*b = s[1];
	return ret;
}
