#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatfs.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/statfs.h>

#include <stddef.h>
#include <sys/fcntl.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlink.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fdpath.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/guest_mount.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/linux_statfs.h>

extern char *strtok_r(char *str, const char *delim, char **saveptr);
extern __SIZE_TYPE__ strlcpy(char* dst, const char* src, __SIZE_TYPE__ size);
extern __SIZE_TYPE__ strlen(const char* str);
extern int strncmp(const char* s1, const char* s2, __SIZE_TYPE__ len);
extern int sprintf(char *str, const char *format, ...);

long sys_fstatfs(int fd, struct bsd_statfs* buf)
{
	// the legacy structure (as sys_statfs)
	struct bsd_statfs64 wide;
	long ret = sys_fstatfs64(fd, &wide);

	if (ret < 0)
		return ret;
	statfs_bsd64_to_bsd(&wide, buf);
	return 0;
}

long sys_fstatfs64(int fd, struct bsd_statfs64* buf)
{
	int ret;
	struct linux_statfs64 lbuf;
	struct linux_stat lst;
	char procpath[64];
	char path[4096];

	ret = linux_statfs_fd(fd, &lbuf);

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	statfs_linux_to_bsd64(&lbuf, buf);

	// f_fsid = { st_dev, 0 } as in statfs, matching getattrlist's ATTR_CMN_FSID. The st_dev comes from the
	// descriptor, not from the path below: that path no longer names the object once it is unlinked or renamed
	// ("... (deleted)"), and an anonymous file has none
#ifdef __NR_fstat64
	ret = LINUX_SYSCALL(__NR_fstat64, fd, &lst);
#else
	ret = LINUX_SYSCALL(__NR_fstat, fd, &lst);
#endif
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	buf->f_fsid = guest_mount_fsid(lst.st_dev);

	// x86Sim: match the mount table against the Linux (host) path of the fd (fdpath() returns the
	// prefix view, which never matched mounts outside the prefix), then report the mount
	// point in the prefix view (statfs_fill_mount_info).
	__simple_sprintf(procpath, "/proc/self/fd/%d", fd);
	ret = LINUX_SYSCALL4(__NR_readlinkat, LINUX_AT_FDCWD, procpath, path, sizeof(path) - 1);
	if (ret < 0)
		path[0] = 0;
	else
		path[ret] = 0;

	if (path[0] == '/')
	{
		statfs_fill_mount_info(path, lst.st_dev, buf);
		statfs_root_volume_flags(path, NULL, buf);
	}
	else
	{
		buf->f_mntonname[0] = 0;
		buf->f_fstypename[0] = 0;
		buf->f_mntfromname[0] = 0;
	}
	return 0;
}
