// duct.c on Linux: a socket whose path is too long for Linux goes through a short alias of its directory, in a folder
// of /tmp that belongs to this user alone. The test has a /tmp of its own (host_private_tmp) and real sockets. The
// phone's prefix is stood in for by shim_prefix, which vchroot_expand() puts in front of a path. sendmsg.c's own
// addresses are here too: they go the same way.
#include <sys/errno.h>
#include <sys/socket.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendmsg.h>
#include "check.h"

int host_private_tmp(void);
int host_dir(const char* path, int mode);
int host_foreign_dir(const char* path);
int host_link(const char* to, const char* path);
const char* host_target(const char* path);
int host_mode(const char* path);
int host_entries(const char* path);
int host_remove(const char* path);
int host_umask(int mask);
int host_socket(void);
int host_bind(int fd, const void* addr, int len);
int host_connect(int fd, const void* addr, int len);
int host_listen(int fd);
int host_getsockname(int fd, void* addr, int* len);
int host_dgram(const char* path);
int host_got(int fd);
int host_pair(int* a, int* b);
extern const char* shim_prefix;
extern int fake_euid;
extern const char* shim_faster;
int strcmp(const char*, const char*);
int strncmp(const char*, const char*, unsigned long);
unsigned long strlen(const char*);
char* strcpy(char*, const char*);
char* strcat(char*, const char*);
void* memset(void*, int, unsigned long);
int snprintf(char*, unsigned long, const char*, ...);

#define PREFIX "/tmp/a-work-folder-with-a-rather-long-name/devices/a-phone/prefix"
#define DIR "/private/var/tmp/com.apple.launchd.AbCdEfGhIj"
#define NAME "/com.apple.testmanagerd.unix-domain.socket"
#define OLD "/tmp/.x86sim-afu"
#define FOLDER(n) OLD "-" #n

// the program's address of `path`, converted for Linux; the length, or an error
static int convert(const char* path, struct sockaddr_fixup* out)
{
	struct sockaddr_fixup in;
	int dirfd;
	memset(&in, 0, sizeof(in));
	memset(out, 0, sizeof(*out));
	in.bsd_family = PF_LOCAL;
	strcpy(in.bsd_sun_path, path);
	in.bsd_length = 2 + strlen(path) + 1;
	return sockaddr_fixup_from_bsd_fd(out, &in, in.bsd_length, &dirfd);
}

static int in_folder(const struct sockaddr_fixup* a, const char* folder)
{
	unsigned long n = strlen(folder);
	return strncmp(a->sun_path, folder, n) == 0 && a->sun_path[n] == '/';
}

// the link that `a` goes through
static const char* alias_of(const struct sockaddr_fixup* a)
{
	static char s[128];
	int n;
	strcpy(s, a->sun_path);
	for (n = strlen(s); n > 0 && s[n] != '/'; n--)
		;
	s[n] = 0;
	return s;
}

// a socket bound to DIR NAME and one connected to it, each by its own conversion; then the way back
static void works(const char* what, const char* folder)
{
	struct sockaddr_fixup a, b, kept;
	int len = convert(DIR NAME, &a), s = host_socket(), c = host_socket(), ret, n = sizeof(kept);
	CHECK(len > 0 && in_folder(&a, folder), "%s: goes through %s (%s)", what, folder, a.sun_path);
	CHECK(host_mode(folder) == 0700, "%s: the folder is closed to others (%o)", what, host_mode(folder));
	ret = host_bind(s, &a, len);
	CHECK(ret == 0 && host_mode(PREFIX DIR NAME) >= 0, "%s: bind made the socket at its own path (%d)", what, ret);
	host_listen(s);
	len = convert(DIR NAME, &b);
	ret = host_connect(c, &b, len);
	CHECK(ret == 0, "%s: connect reaches it (%d)", what, ret);
	host_getsockname(s, &kept, &n);
	memset(&b, 0, sizeof(b));
	ret = sockaddr_fixup_from_linux(&b, &kept, n, sizeof(b));
	CHECK(ret > 0 && strcmp(b.bsd_sun_path, DIR NAME) == 0, "%s: getsockname names the program's path (%s)", what, b.bsd_sun_path);
	host_remove(PREFIX DIR NAME);
}

// one byte sent with sendmsg() to the program's address of `path`; without a path, to `name` (may be NULL) of that length
static int message(int fd, const char* path, const void* name, int namelen)
{
	struct sockaddr_fixup to;
	struct iovec v = { "x", 1 };
	struct bsd_msghdr m;
	memset(&m, 0, sizeof(m));
	if (path) {
		memset(&to, 0, sizeof(to));
		to.bsd_family = PF_LOCAL;
		strcpy(to.bsd_sun_path, path);
		name = &to;
		namelen = to.bsd_length = 2 + strlen(path) + 1;
	}
	m.msg_name = (void*) name;
	m.msg_namelen = namelen;
	m.msg_iov = &v;
	m.msg_iovlen = 1;
	return sys_sendmsg_nocancel(fd, &m, 0);
}

static void sendmsg_goes_where_sendto_does(void)
{
	static char big[600] = { 0, PF_LOCAL };
	struct sockaddr_fixup a;
	int ret, s = host_dgram(0), p, q, own, far, len;
	host_dir(PREFIX "/tmp", 01777);
	own = host_dgram(PREFIX "/tmp/x");
	int theirs = host_dgram("/tmp/x");
	ret = message(s, "/tmp/x", 0, 0);
	CHECK(ret == 1 && host_got(own) == 1, "sendmsg to /tmp/x reaches the phone's /tmp/x (%d)", ret);
	CHECK(host_got(theirs) == -1, "and not the host's");
	ret = message(s, "/tmp/y", 0, 0);
	CHECK(ret == -ENOENT, "sendmsg to a socket that isn't there says so (%d)", ret);

	len = convert(DIR NAME, &a);
	far = host_dgram(0);
	host_bind(far, &a, len);
	ret = message(s, DIR NAME, 0, 0);
	CHECK(ret == 1 && host_got(far) == 1, "sendmsg reaches a socket with a long path (%d)", ret);

	host_pair(&p, &q);
	ret = message(p, 0, 0, 0);
	CHECK(ret == 1 && host_got(q) == 1, "sendmsg without an address on a connected socket (%d)", ret);
	ret = message(p, 0, 0, 16);
	CHECK(ret == 1 && host_got(q) == 1, "the same with a length left over (%d)", ret);
	ret = message(s, 0, big, sizeof(big));
	CHECK(ret == -EINVAL, "an address of 600 bytes is refused (%d)", ret);
	host_remove(PREFIX DIR NAME);
	host_remove("/tmp/x");
}

int main(void)
{
	struct sockaddr_fixup a, b;
	int len;

	if (host_private_tmp() < 0) {
		printf("SKIP no namespaces here\n");
		return 0;
	}
	shim_prefix = PREFIX;
	host_dir(PREFIX DIR, 0755);
	host_dir("/tmp/elsewhere", 0755);

	len = convert("/var/run/short", &a);
	CHECK(len > 0 && strcmp(a.sun_path, PREFIX "/var/run/short") == 0, "a short path stays as it is");
	CHECK(host_mode(FOLDER(0)) < 0, "and makes no folder");

	sendmsg_goes_where_sendto_does();
	host_remove(FOLDER(0));

	// the folder all users shared: whoever has it, and whatever is in it, nothing goes there
	host_dir(OLD, 01777);
	works("a long path", FOLDER(0));
	CHECK(host_entries(OLD) == 0, "nothing is made in the folder of all users");
	host_remove(FOLDER(0));

	// a umask that takes the user's own bits
	int mask = host_umask(0777);
	len = convert(DIR NAME, &a);
	host_umask(mask);
	CHECK(len > 0 && host_mode(FOLDER(0)) == 0700, "a umask of 0777 leaves the folder usable (%o)", host_mode(FOLDER(0)));
	host_remove(FOLDER(0));

	host_dir(FOLDER(0), 0777);
	works("a folder of this user's that others could write to", FOLDER(0));
	host_remove(FOLDER(0));

	// a link instead of the folder
	host_link("/tmp/elsewhere", FOLDER(0));
	works("a link in its place", FOLDER(1));
	CHECK(host_entries("/tmp/elsewhere") == 0, "nothing is made where the link leads");
	host_remove(FOLDER(1));
	host_remove(FOLDER(0));

	// a link that somebody puts there after the look and before the mkdir
	shim_faster = FOLDER(0);
	works("somebody else is faster", FOLDER(1));
	CHECK(shim_faster == 0 && strcmp(host_target(FOLDER(0)), "/tmp/elsewhere") == 0, "(their link was there first)");
	CHECK(host_entries("/tmp/elsewhere") == 0, "nothing is made where their link leads");
	host_remove(FOLDER(1));
	host_remove(FOLDER(0));

	// a folder that belongs to somebody else: one of root's, who isn't in this namespace
	CHECK(host_foreign_dir(FOLDER(0)) == 0, "(a folder of another user's is there)");
	works("another user's folder", FOLDER(1));

	// an address in a folder that isn't this user's, whose link says where it leads
	len = convert(DIR NAME, &a);
	fake_euid = 12345;
	memset(&b, 0, sizeof(b));
	sockaddr_fixup_from_linux(&b, &a, len, sizeof(b));
	fake_euid = -1;
	CHECK(strcmp(b.bsd_sun_path, DIR NAME) != 0, "a link in another user's folder isn't read (%s)", b.bsd_sun_path);

	// a link of the right name that leads elsewhere
	host_remove(alias_of(&a));
	host_link("/tmp/elsewhere", alias_of(&a));
	len = convert(DIR NAME, &b);
	CHECK(len == -ENAMETOOLONG, "a link that leads elsewhere isn't followed (%d)", len);
	host_remove(FOLDER(1));

	// every name is taken
	for (int i = 1; i < 16; i++) {
		char s[64];
		snprintf(s, sizeof(s), OLD "-%d", i);
		host_link("/tmp/elsewhere", s);
	}
	len = convert(DIR NAME, &a);
	CHECK(len == -ENAMETOOLONG, "no folder to be had: an error, not a cut path (%d)", len);
	CHECK(convert("/var/run/short", &a) > 0, "and a short path still works");
	len = message(host_dgram(0), DIR NAME, 0, 0);
	CHECK(len == -ENAMETOOLONG, "sendmsg says it, too (%d)", len);
	CHECK(host_entries("/tmp/elsewhere") == 0 && host_entries(OLD) == 0, "nothing was made anywhere else");
	host_remove(FOLDER(15));
	works("the last of the names", FOLDER(15));
	DONE();
}
