#include <darling/emulation/xnu_syscall/bsd/impl/misc/fsctl.h>

#include <sys/errno.h>
#include <stddef.h>
#include <stdint.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/purgeable.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

// After xnu bsd/vfs/vfs_syscalls.c fsctl()/ffsctl() and fsctl_internal(). Every command that is not handled by the
// VFS layer itself is passed to the file system (VNOP_IOCTL), and no file system a Darling guest sees implements one
// (the volumes are Linux file systems), so those fail with ENOTTY, the error xnu gives a file system without the
// command. Of the commands xnu answers in the VFS layer, FSIOC_SYNC_VOLUME is answered (with syncfs); the others are
// not implemented.
//
// The guest's volumes report themselves as APFS (see statfs), so the requests APFS answers and that a program
// meets on any volume are answered for a plain tree of files: see fsctl_request().

/*
 * x86Sim: fsctl (242) and ffsctl (245) were missing (ENOSYS). XNU passes them to the file system's VNOP_IOCTL, and
 * a request the file system doesn't know fails with ENOTTY. The ones the iOS simulator needs from APFS (it only runs
 * on APFS) are answered as APFS answers for a plain directory tree:
 * - _IOR('J', 74, uint64_t) (0x40084a4a): the id of the File Provider sync root enclosing the object, 0 for none.
 *   FileProvider's fpfs_fget_parent_syncroot() treats any error as fatal: the On My iPhone extension
 *   (LocalStorageFileProvider) then could not make an item for any file ("can't obtain VFSItem ... [78: Function not
 *   implemented]"), so Files could open no document. A directory is a sync root when the simulator's host made it
 *   one (sim2host sim_setSyncRoot: host/fpsim2host keeps the mark in the "com.apple.x86sim.syncroot" xattr); the id is
 *   its inode number (its file id). A replicated domain's root is one: without its id, fileproviderd ignored the
 *   items an app created in the domain (a new file never reached the extension's createItem).
 * - _IOR('J', 72, uint32_t) (0x40044a48): whether the directory itself is a sync root (FileProvider's
 *   fpfs_fget_syncroot).
 * - _IOW('J', 2, uint64_t) (0x80084a02): have APFS keep directory statistics for a directory (FileProvider's
 *   fpfs_pkg_enable_dirstat(), from fpfs_track_document() for every tracked item: the extension failed "can't obtain
 *   VFSItem ... [25: Inappropriate ioctl for device]"). Accepted and ignored for a directory; a file is EINVAL, as APFS
 *   answers (see APFSIOC_MAINTAIN_DIR_STATS below).
 * - _IOWR('J', 32, 40 bytes) (0xc0284a20): read a directory's statistics: { u64 flags (in); then APFS's
 *   j_dir_stats_val_t: u64 num_children, total_size, chained_key, gen_count }, all recursive (FileProvider's
 *   fpfs_get_dirstat, fileproviderd's wharf and dataless-directory propagation: a replicated domain's dataless
 *   subdirectory failed create-item "Inappropriate ioctl for device" and never appeared in its parent). Computed by
 *   walking the tree (bounded): entries, the files' sizes, the directory's inode as key, and as generation a value
 *   that changes whenever anything below does (the newest ctime).
 * - _IOWR('J', 68, uint64_t) (0xc0084a44): mark a file purgeable with these APFS purgeable flags, 0 to clear them
 *   (FileProvider's fpfs_unset_evictable / fpfs_unset_purgeable_at after a download, fpfs_t_set_purgeable_*). Nothing
 *   purges here: the flags are kept in the xattr host/fpsim2host's sim_markPurgeable writes. Unanswered (ENOTTY),
 *   fileproviderd took every file it had just materialized for one changed locally: it sent the extension a
 *   modifyItem of its contents, fetched it again and left it with a 1970 modification date (Files: 12/31/69).
 *   A sync root the host's mark gave (helper/misc/purgeable.h) is kept.
 * - _IOR('J', 71, uint64_t) (0x40084a47): the file's purgeable flags (0: not purgeable), and _IOR('J', 109, 48 bytes)
 *   (0x40304a6d): its purgeable info (helper/misc/purgeable.h), as APFS answers them (measured on the Mac);
 *   fileproviderd reads them for the eviction urgency of the files it materialized (fpfs_get_purgeable_info,
 *   fpfs_eviction_urgency_with_validation).
 * - _IOR('J', 123, 16 bytes) (0x40104a7b): APFS's "pristine" state of a file: ENOTSUP, as APFS answers for every
 *   file the Mac's simulator gave it (fpfs_t_fget_is_pristine).
 * - _IOWR('J', 95, 32 bytes) (0xc0204a5f): APFSIOC_PURGE_SINGLE_FILE, how fileproviderd evicts a file (fpfs_evict):
 *   it first writes a dataless "com.apple.decmpfs" header ({ 'cmpf', type 0x8000000x, u64 logical size, ... }), then
 *   asks APFS to purge the file's data, which leaves it dataless. Here: the data is dropped (a sparse file of the
 *   logical size; the modification and access times stay, as APFS leaves them), the file marked SF_DATALESS (as
 *   host/fpsim2host's sim_makeDatalessFileAt does: Darling's open() faults such a file in from its File Provider,
 *   helper/misc/dataless.c) and its purgeable mark removed; the header stays, as on APFS (fileproviderd reads the
 *   eviction reason from it: fpfs_eviction_reason_from_xattr; without it the evicted item never settled and evictItem
 *   never answered). The answer's u64 at 0x18 is the bytes freed. A file without a dataless header: EINVAL.
 *   Unanswered (ENOTTY), every eviction failed "Inappropriate ioctl for device" (25).
 * - FSIOC_CAS_BSDFLAGS (_IOWR('A', 20, struct fsioc_cas_bsdflags)): compare-and-swap of the chflags flags, kept in an
 *   extended attribute (helper/misc/bsdflags.h). As XNU: the actual flags are returned, and the new ones set only if
 *   they were the expected ones; it succeeds either way. FileProvider's libfssync sets UF_TRACKED with it.
 * Any other request is logged once and fails with ENOTTY.
 */

#define F_GETFD_COMMAND 1
#define FSOPT_NOFOLLOW 0x00000001 // bsd/sys/attr.h
// _IOWR('A', 21, uint32_t) of bsd/sys/fsctl.h
#define FSIOC_FD_ONLY_OPEN_ONCE 0xC0044115UL
// _IOW('A', 1, uint32_t) of bsd/sys/fsctl.h: write out the buffered data of the volume that holds the object (what
// sync_volume_np() asks for), with the flags FSCTL_SYNC_FULLSYNC (1) and FSCTL_SYNC_WAIT (2) as its value
#define FSIOC_SYNC_VOLUME 0x80044101UL
// Linux open flags for the descriptor syncfs() is given: a plain read-only open, which also works for a directory
#define FSCTL_LINUX_O_RDONLY 00
#define FSCTL_LINUX_O_NONBLOCK 04000
#define FSCTL_LINUX_O_CLOEXEC 02000000

// _IOWR('A', 20, struct fsioc_cas_bsdflags) of bsd/sys/fsctl.h: replace the file's chflags flags with new_flags if
// they are expected_flags now; the flags found are returned in actual_flags either way, and a mismatch is not an
// error (observed on macOS 26.7.3: the call succeeds and changes nothing).
#define FSIOC_CAS_BSDFLAGS 0xC00C4114UL
struct fsioc_cas_bsdflags
{
	uint32_t expected_flags;
	uint32_t new_flags;
	uint32_t actual_flags;
};

// APFS requests (not in a public header; names ours, 'J' is APFS's ioctl group).
//
// _IOR('J', 74, uint64_t), APFSIOC_GET_PARENT_SYNCROOT: the id of the sync root (File Provider) that contains the
// object, 0 for none.
// Observed on macOS 26.7.3 (APFS): a file, a directory, a symbolic link (followed or, with FSOPT_NOFOLLOW, not) and a
// descriptor of each give 0 and set the value to 0; the root of a volume is EINVAL and leaves the value alone; a
// missing path is ENOENT, and a NULL data pointer EFAULT (checked after the path).
#define APFSIOC_GET_PARENT_SYNCROOT 0x40084a4aUL
// _IOW('J', 2, uint64_t), APFSIOC_MAINTAIN_DIR_STATS: asks APFS to keep the directory's size statistics up to date.
// A file system that keeps no such statistics has nothing to do. Observed on macOS 26.7.3: a directory (path or
// descriptor) with the value 0 gives 0; a file gives EINVAL; a missing path ENOENT; a NULL data pointer EFAULT, also
// for a file (the pointer is checked before the kind of object). Other values were not tried: the call did not return
// for an arbitrary one.
#define APFSIOC_MAINTAIN_DIR_STATS  0x80084a02UL
#define APFSIOC_GET_DIR_STATS       0xc0284a20UL
#define APFSIOC_GET_SYNCROOT        0x40044a48UL
#define APFSIOC_MARK_PURGEABLE      0xc0084a44UL
#define APFSIOC_GET_PURGEABLE_FLAGS 0x40084a47UL
#define APFSIOC_GET_PURGEABLE_INFO  0x40304a6dUL
#define APFSIOC_GET_PRISTINE        0x40104a7bUL
#define APFSIOC_PURGE_SINGLE_FILE   0xc0204a5fUL

#define SYNCROOT_XATTR "user.com.apple.x86sim.syncroot"
#define DECMPFS_XATTR "user.com.apple.decmpfs"
#define DECMPFS_MAGIC 0x636d7066u   // "fpmc" (little-endian "cmpf")

struct apfs_dir_stats_req { uint64_t flags, num_children, total_size, chained_key, gen_count; };

#define DIRSTAT_MAX_DEPTH 32
#define DIRSTAT_MAX_ENTRIES 50000

// Linux statx (fixed 256-byte ABI, the same on every architecture), the fields used
LINUX_ABI_BEGIN
struct fsctl_statx
{
	uint32_t mask;
	uint32_t blksize;
	uint64_t attributes;
	uint32_t nlink;
	uint32_t uid;
	uint32_t gid;
	uint16_t mode;
	uint16_t spare0;
	uint64_t ino;
	uint64_t size;
	uint64_t blocks;
	uint64_t attributes_mask;
	unsigned char times[64];
	uint32_t rdev_major, rdev_minor;
	uint32_t dev_major, dev_minor;
	unsigned char remainder[112];
};
LINUX_ABI_END
_Static_assert(sizeof(struct fsctl_statx) == 256, "Linux statx size");
_Static_assert(offsetof(struct fsctl_statx, dev_major) == 136, "Linux statx device offset");

#define FSCTL_STATX_BASIC_STATS 0x7ffU
#define FSCTL_STATX_ATTR_MOUNT_ROOT 0x2000ULL
#define FSCTL_AT_EMPTY_PATH 0x1000

#define FSCTL_S_IFMT 0170000
#define FSCTL_S_IFDIR 0040000
#define FSCTL_S_IFREG 0100000
#define FSCTL_S_IFLNK 0120000

static long fsctl_statx(int dfd, const char* lpath, int flags, struct fsctl_statx* st)
{
	long rv = LINUX_SYSCALL(__NR_statx, dfd, lpath, flags, FSCTL_STATX_BASIC_STATS, st);
	return rv < 0 ? errno_linux_to_bsd(rv) : 0;
}

// Whether the object is the root of a volume: the root of a mount, or the root of the guest's tree (which is a
// directory of the host's file system when the prefix is not a mount of its own, and is "/" to the guest either way).
static long fsctl_is_volume_root(const struct fsctl_statx* object, int* is_root)
{
	*is_root = 0;
	if ((object->mode & FSCTL_S_IFMT) != FSCTL_S_IFDIR)
		return 0;
	if (object->attributes & object->attributes_mask & FSCTL_STATX_ATTR_MOUNT_ROOT)
	{
		*is_root = 1;
		return 0;
	}

	struct vchroot_expand_args guest;
	struct fsctl_statx root;
	guest.flags = VCHROOT_FOLLOW;
	guest.dfd = -100;
	strcpy(guest.path, "/");
	long rv = vchroot_expand(&guest);
	if (rv < 0)
		return errno_linux_to_bsd(rv);
	rv = fsctl_statx(-100, guest.path, 0, &root);
	if (rv < 0)
		return rv;
	*is_root = root.dev_major == object->dev_major && root.dev_minor == object->dev_minor && root.ino == object->ino;
	return 0;
}

// the Linux path of lpath (resolving /proc/self/fd/N, and /proc/self/fd/N/rest), in buf
static int syncroot_realpath(const char* lpath, char* buf, int size)
{
	static const char procfd[] = "/proc/self/fd/";
	int i;
	for (i = 0; procfd[i]; i++)
		if (lpath[i] != procfd[i])
			break;
	if (procfd[i])
	{
		if (lpath[0] != '/')
			return -1;
		int n = __simple_strlen(lpath);
		if (n >= size)
			return -1;
		for (int k = 0; k <= n; k++)
			buf[k] = lpath[k];
		return n;
	}

	// readlinkat, not readlink: aarch64 Linux has no __NR_readlink
	const char* rest = lpath + i;
	while (*rest >= '0' && *rest <= '9')
		rest++;
	char fdlink[48];
	int plen = (int) (rest - lpath);
	if (plen >= (int) sizeof(fdlink))
		return -1;
	for (int k = 0; k < plen; k++)
		fdlink[k] = lpath[k];
	fdlink[plen] = 0;
	long n = LINUX_SYSCALL(__NR_readlinkat, -100, fdlink, buf, size - 1);
	if (n <= 0)
		return -1;
	int rlen = __simple_strlen(rest);
	if (n + rlen >= size)
		return -1;
	for (int k = 0; k <= rlen; k++)
		buf[n + k] = rest[k];
	return (int) n + rlen;
}

static int is_syncroot(const char* lpath)
{
	int32_t v = 0;
	return LINUX_SYSCALL(__NR_getxattr, lpath, SYNCROOT_XATTR, &v, sizeof(v)) > 0;
}

// the inode of the closest sync root above lpath (not lpath itself), 0 for none
static uint64_t parent_syncroot(const char* lpath)
{
	char buf[4200];
	int n = syncroot_realpath(lpath, buf, sizeof(buf));
	if (n <= 0 || buf[0] != '/')
		return 0;
	for (;;)
	{
		while (n > 1 && buf[n - 1] == '/')
			buf[--n] = 0;
		while (n > 0 && buf[n - 1] != '/')
			n--;
		if (n == 0)
			return 0;
		buf[n > 1 ? n - 1 : 1] = 0;
		n = n > 1 ? n - 1 : 1;
		if (is_syncroot(buf))
		{
			struct linux_stat st;
			return LINUX_SYSCALL(__NR_newfstatat, -100, buf, &st, 0) == 0 ? st.st_ino : 0;
		}
		if (n == 1)
			return 0;
	}
}

// struct linux_stat (conversion/stat/common.h) has the host architecture's layout
static int dirstat_lstat(int dfd, const char* name, uint64_t* ino, uint32_t* mode, uint64_t* size, uint64_t* ctime_ns)
{
	struct linux_stat st;
	// the directory itself is often /proc/self/fd/N (ffsctl): followed; entries below it are not
	if (LINUX_SYSCALL(__NR_newfstatat, dfd, name, &st, dfd == -100 ? 0 : LINUX_AT_SYMLINK_NOFOLLOW) < 0)
		return -1;
	*ino = st.st_ino;
	*mode = st.st_mode;
	*size = st.st_size;
	*ctime_ns = (uint64_t) st.st_ctime * 1000000000ull + st.st_ctime_nsec;
	return 0;
}

static long dirstat_get(const char* lpath, struct apfs_dir_stats_req* req)
{
	uint64_t ino, size, ct;
	uint32_t mode;
	if (dirstat_lstat(-100, lpath, &ino, &mode, &size, &ct) < 0)
		return -ENOENT;
	if ((mode & FSCTL_S_IFMT) != FSCTL_S_IFDIR)
		return -ENOTDIR;
	uint64_t children = 0, total = 0, newest = ct;
	int fds[DIRSTAT_MAX_DEPTH];
	int depth = 0;
	fds[0] = LINUX_SYSCALL(__NR_openat, -100, lpath, 0200000 /* O_DIRECTORY */ | 02000000 /* O_CLOEXEC */, 0);
	if (fds[0] < 0)
		return -EACCES;
	char buf[2048];
	while (depth >= 0)
	{
		long n = LINUX_SYSCALL(__NR_getdents64, fds[depth], buf, sizeof(buf));
		if (n <= 0)
		{
			LINUX_SYSCALL(__NR_close, fds[depth]);
			depth--;
			continue;
		}
		for (long off = 0; off < n;)
		{
			struct { uint64_t ino; int64_t off; unsigned short reclen; unsigned char type; char name[]; }* d = (void*) (buf + off);
			off += d->reclen;
			if (d->name[0] == '.' && (d->name[1] == 0 || (d->name[1] == '.' && d->name[2] == 0)))
				continue;
			if (dirstat_lstat(fds[depth], d->name, &ino, &mode, &size, &ct) < 0)
				continue;
			children++;
			if (ct > newest)
				newest = ct;
			if ((mode & FSCTL_S_IFMT) == FSCTL_S_IFREG)
				total += size;
			else if ((mode & FSCTL_S_IFMT) == FSCTL_S_IFDIR && depth + 1 < DIRSTAT_MAX_DEPTH && children < DIRSTAT_MAX_ENTRIES)
			{
				int sub = LINUX_SYSCALL(__NR_openat, fds[depth], d->name, 0200000 | 02000000 | 0400000 /* O_NOFOLLOW */, 0);
				if (sub >= 0)
				{
					// the rest of this buffer is read again later: rewind the parent to the next entry
					LINUX_SYSCALL(__NR_lseek, fds[depth], d->off, 0 /* SEEK_SET */);
					fds[++depth] = sub;
					break;
				}
			}
		}
	}
	req->num_children = children;
	req->total_size = total;
	req->chained_key = ino;
	if (dirstat_lstat(-100, lpath, &req->chained_key, &mode, &size, &ct) < 0)
		req->chained_key = 0;
	req->gen_count = newest ? newest : 1;
	return 0;
}

// x86Sim: FSIOC_CAS_BSDFLAGS is atomic on XNU. Ours reads and writes an xattr: two processes changing one file's flags
// at once (fileproviderd setting UF_TRACKED with it while the simulator host's fpsim2host marks the file SF_DATALESS)
// could each write back what the other had just replaced, and fileproviderd's UF_TRACKED was lost: the materialized file
// had no document id, fileproviderd's lookup of it timed out and it fetched the file again (with a 1970 date). The
// compare-and-swap runs under an exclusive flock on one lock file in the prefix (it is rare: file tracking / dataless
// marking). Returns the lock's descriptor, or -1 (then unlocked: as before).
int x86sim_bsdflags_lock(void)
{
	int fd = sys_open("/private/var/run/x86sim-bsdflags.lock", 0x0002 /* O_RDWR */ | 0x0200 /* O_CREAT */ | 0x01000000 /* O_CLOEXEC */, 0666);
	if (fd < 0)
		return -1;
	if (LINUX_SYSCALL(__NR_flock, fd, 2 /* LOCK_EX */) < 0)
	{
		sys_close(fd);
		return -1;
	}
	return fd;
}

void x86sim_bsdflags_unlock(int fd)
{
	if (fd >= 0)
		sys_close(fd);   // closing the only descriptor of the open file releases the flock
}

// lpath: Linux path of the file (also an O_PATH descriptor's /proc/self/fd path). link: the object is a symbolic link
// that is not to be followed (FSOPT_NOFOLLOW): Linux keeps no user xattrs on one, so its flags are 0 and a change is
// refused (lsetxattr's error), and lpath is never followed to the link's target.
static long fsctl_cas_bsdflags(const char* lpath, void* data, int link)
{
	struct fsioc_cas_bsdflags* cas = data;
	if (cas == NULL)
		return -EFAULT;
	int lk = x86sim_bsdflags_lock();
	uint32_t cur = darling_bsdflags_get(lpath, link);
	if (cur == cas->expected_flags && cur != cas->new_flags)
	{
		long r;
		if (link)
		{
			uint32_t v = cas->new_flags;
			r = v ? LINUX_SYSCALL(__NR_lsetxattr, lpath, DARLING_BSDFLAGS_XATTR, &v, sizeof(v), 0) : 0;
		}
		else
			r = darling_bsdflags_set(lpath, cas->new_flags);
		if (r < 0)
		{
			x86sim_bsdflags_unlock(lk);
			return errno_linux_to_bsd(r);
		}
	}
	x86sim_bsdflags_unlock(lk);
	cas->actual_flags = cur;
	return 0;
}

// FSIOC_SYNC_VOLUME on a descriptor of the volume: the file system's buffered data is written out, and only that of this
// volume (not the whole machine's, as sync() does). The writes are always waited for, which is what both values of the
// option allow; a full sync (to the platter) is as far as the Linux file system goes. A NULL value is EFAULT, as the
// request's data is read before anything is done.
static long fsctl_sync_volume_fd(int fd, void* data)
{
	if (data == NULL)
		return -EFAULT;
	long rv = LINUX_SYSCALL(__NR_syncfs, fd);
	return rv < 0 ? errno_linux_to_bsd(rv) : 0;
}

// The same for the object at the (Linux) path
static long fsctl_sync_volume_path(int dfd, const char* lpath, void* data)
{
	if (data == NULL)
		return -EFAULT;
	long fd = LINUX_SYSCALL(__NR_openat, dfd, lpath, FSCTL_LINUX_O_RDONLY | FSCTL_LINUX_O_NONBLOCK | FSCTL_LINUX_O_CLOEXEC);
	if (fd < 0)
		return errno_linux_to_bsd(fd);
	long rv = fsctl_sync_volume_fd((int) fd, data);
	LINUX_SYSCALL(__NR_close, fd);
	return rv;
}

// A request nothing here answers: logged once (to stderr), as unsupported proc_info flavors are, and ENOTTY
static long fsctl_unsupported(unsigned long cmd)
{
	static unsigned long seen[16];
	unsigned int i;
	for (i = 0; i < 16 && seen[i] && seen[i] != cmd; i++);
	if (i < 16 && !seen[i])
	{
		seen[i] = cmd;
		__simple_printf("fsctl: unsupported request 0x%lx ('%c' %lu, %lu bytes)\n", cmd,
			(int) ((cmd >> 8) & 0xff), cmd & 0xff, (cmd >> 16) & 0x1fff);
	}
	return -ENOTTY;
}

static int fsctl_is_answered(unsigned long cmd)
{
	switch (cmd & 0xffffffffUL)
	{
		case FSIOC_SYNC_VOLUME:
		case FSIOC_CAS_BSDFLAGS:
		case APFSIOC_GET_PARENT_SYNCROOT:
		case APFSIOC_MAINTAIN_DIR_STATS:
		case APFSIOC_GET_DIR_STATS:
		case APFSIOC_GET_SYNCROOT:
		case APFSIOC_MARK_PURGEABLE:
		case APFSIOC_GET_PURGEABLE_FLAGS:
		case APFSIOC_GET_PURGEABLE_INFO:
		case APFSIOC_GET_PRISTINE:
		case APFSIOC_PURGE_SINGLE_FILE:
			return 1;
		default:
			return 0;
	}
}

// The file system requests (all but FSIOC_SYNC_VOLUME, which fsctl and ffsctl answer themselves), for the object at
// (dfd, path, flags) of statx, which lpath also names as one Linux path (a /proc/self/fd path for a descriptor).
// link: the object is a symbolic link that is not followed (FSOPT_NOFOLLOW); it has no extended attributes on Linux,
// and lpath is not handed to a call that would follow it to the link's target (a guest path, meaningless to Linux).
static long fsctl_request(unsigned long cmd, void* data, int dfd, const char* path, int flags, const char* lpath, int link)
{
	struct fsctl_statx object;
	long rv;

	switch (cmd & 0xffffffffUL)
	{
		case FSIOC_CAS_BSDFLAGS:
			return fsctl_cas_bsdflags(lpath, data, link);
		case APFSIOC_GET_PARENT_SYNCROOT:
		{
			int root;
			if (data == NULL)
				return -EFAULT;
			rv = fsctl_statx(dfd, path, flags, &object);
			if (rv < 0)
				return rv;
			rv = fsctl_is_volume_root(&object, &root);
			if (rv < 0)
				return rv;
			if (root)
				return -EINVAL;
			*((uint64_t*) data) = parent_syncroot(lpath);
			return 0;
		}
		case APFSIOC_MAINTAIN_DIR_STATS:
			if (data == NULL)
				return -EFAULT;
			rv = fsctl_statx(dfd, path, flags, &object);
			if (rv < 0)
				return rv;
			return (object.mode & FSCTL_S_IFMT) == FSCTL_S_IFDIR ? 0 : -EINVAL;
		case APFSIOC_GET_DIR_STATS:
			if (data == NULL)
				return -EFAULT;
			if (link)
				return -ENOTDIR;
			return dirstat_get(lpath, data);
		case APFSIOC_MARK_PURGEABLE:
		{
			if (data == NULL)
				return -EFAULT;
			if (link)
				return -EINVAL;
			uint64_t pflags = *(uint64_t*) data;
			struct x86sim_purgeable pr;
			x86sim_purgeable_get(lpath, &pr);   // (the sync root of an earlier mark stays)
			pr.mark = pflags;
			long r = pflags ? LINUX_SYSCALL(__NR_setxattr, lpath, X86SIM_PURGEABLE_XATTR, &pr, sizeof(pr), 0)
				: LINUX_SYSCALL(__NR_removexattr, lpath, X86SIM_PURGEABLE_XATTR);
			if (r < 0 && !(pflags == 0 && r == -61 /* Linux ENODATA: was not purgeable */))
				return errno_linux_to_bsd(r);
			return 0;
		}
		case APFSIOC_GET_PURGEABLE_FLAGS:
		{
			if (data == NULL)
				return -EFAULT;
			struct x86sim_purgeable pr = { 0, 0 };
			if (!link)
				x86sim_purgeable_get(lpath, &pr);
			*(uint64_t*) data = x86sim_purgeable_flags(&pr);
			return 0;
		}
		case APFSIOC_GET_PURGEABLE_INFO:
		{
			if (data == NULL)
				return -EFAULT;
			struct x86sim_purgeable pr;
			struct x86sim_purgeable_info* info = data;
			info->flags = info->reserved = info->atime_ns = info->gencount = info->syncroot = info->size = 0;
			if (link || !x86sim_purgeable_get(lpath, &pr))
				return 0;   // APFS: all zero for a file that is not purgeable
			struct linux_stat lst;
			info->flags = x86sim_purgeable_flags(&pr);
			info->gencount = pr.mark >> 32;
			info->syncroot = pr.syncroot;
			if (LINUX_SYSCALL(__NR_newfstatat, -100, lpath, &lst, 0) == 0)
			{
				info->atime_ns = (uint64_t) lst.st_atime * 1000000000ull + lst.st_atime_nsec;
				info->size = (uint64_t) lst.st_blocks * 512;
			}
			return 0;
		}
		case APFSIOC_GET_PRISTINE:
			return -ENOTSUP;
		case APFSIOC_PURGE_SINGLE_FILE:
		{
			if (data == NULL)
				return -EFAULT;
			if (link)
				return -EINVAL;   // not a regular file
			struct { uint32_t magic, type; uint64_t size; uint8_t attr[48]; } hdr;
			struct linux_stat lst;
			if (LINUX_SYSCALL(__NR_getxattr, lpath, DECMPFS_XATTR, &hdr, sizeof(hdr)) < 16)
				return -EINVAL;
			if (hdr.magic != DECMPFS_MAGIC || !(hdr.type & 0x80000000u))
				return -EINVAL;   // not a dataless header: nothing purges a file's data here
			if (LINUX_SYSCALL(__NR_newfstatat, -100, lpath, &lst, 0) < 0 || (lst.st_mode & FSCTL_S_IFMT) != FSCTL_S_IFREG)
				return -EINVAL;
			uint64_t freed = (uint64_t) lst.st_blocks * 512;
			long r = LINUX_SYSCALL(__NR_truncate, lpath, 0);
			if (r == 0)
				r = LINUX_SYSCALL(__NR_truncate, lpath, (long) hdr.size);
			if (r < 0)
				return errno_linux_to_bsd(r);
			struct { long sec, nsec; } ts[2] = { { (long) lst.st_atime, (long) lst.st_atime_nsec },
				{ (long) lst.st_mtime, (long) lst.st_mtime_nsec } };
			LINUX_SYSCALL(__NR_utimensat, -100, lpath, ts, 0);
			int lk = x86sim_bsdflags_lock();
			uint32_t bflags = darling_bsdflags_get(lpath, 0);
			r = darling_bsdflags_set(lpath, bflags | 0x40000000u /* SF_DATALESS */);
			x86sim_bsdflags_unlock(lk);
			if (r < 0)
				return errno_linux_to_bsd(r);
			LINUX_SYSCALL(__NR_removexattr, lpath, X86SIM_PURGEABLE_XATTR);
			((uint64_t*) data)[3] = freed;
			return 0;
		}
		case APFSIOC_GET_SYNCROOT:
			if (data == NULL)
				return -EFAULT;
			*(uint32_t*) data = link ? 0 : is_syncroot(lpath);
			return 0;
		default:
			return fsctl_unsupported(cmd);
	}
}

long sys_fsctl(const char* path, unsigned long cmd, void* data, unsigned int options)
{
	// by definition the file is not open through fsctl(), so "am I the only opener" is refused
	if (cmd == FSIOC_FD_ONLY_OPEN_ONCE)
		return -EINVAL;
	if (path == NULL)
		return -EFAULT;
	// xnu follows a symbolic link at the end of the path unless FSOPT_NOFOLLOW is given
	// darling_stat64_t is an incomplete type in the emulation headers (<sys/stat.h> cannot be included here), and the result
	// is not needed: a buffer larger than the BSD struct stat (144 bytes) receives it
	char info[256] __attribute__((aligned(8)));
	long error = sys_fstatat64(get_perthread_wd(), path, (darling_stat64_t*) info, (options & FSOPT_NOFOLLOW) ? BSD_AT_SYMLINK_NOFOLLOW : 0);
	if (error < 0)
		return error;

	if (!fsctl_is_answered(cmd))
		return fsctl_unsupported(cmd);

	struct vchroot_expand_args vc;
	vc.flags = (options & FSOPT_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = get_perthread_wd();
	strcpy(vc.path, path);
	long rv = vchroot_expand(&vc);
	if (rv < 0)
		return errno_linux_to_bsd(rv);

	if ((cmd & 0xffffffffUL) == FSIOC_SYNC_VOLUME)
		return fsctl_sync_volume_path(vc.dfd, vc.path, data);

	int statx_flags = (options & FSOPT_NOFOLLOW) ? LINUX_AT_SYMLINK_NOFOLLOW : 0;
	int link = 0;
	if (options & FSOPT_NOFOLLOW)
	{
		struct fsctl_statx st;
		link = fsctl_statx(vc.dfd, vc.path, LINUX_AT_SYMLINK_NOFOLLOW, &st) == 0 && (st.mode & FSCTL_S_IFMT) == FSCTL_S_IFLNK;
	}

	char buf[sizeof(vc.path) + 32];
	const char* lpath = vc.path;
	if (vc.path[0] != '/' && vc.dfd != -100)
	{
		__simple_snprintf(buf, sizeof(buf), "/proc/self/fd/%d/%s", vc.dfd, vc.path);
		lpath = buf;
	}
	return fsctl_request(cmd, data, vc.dfd, vc.path, statx_flags, lpath, link);
}

long sys_ffsctl(int fd, unsigned long cmd, void* data, unsigned int options)
{
	// Unlike fsctl(), xnu's ffsctl() does answer FSIOC_FD_ONLY_OPEN_ONCE (whether the descriptor is the only open of the
	// file); here it is a file system command like the others and fails with ENOTTY.
	long error = sys_fcntl(fd, F_GETFD_COMMAND, 0);
	if (error < 0)
		return error;
	if ((cmd & 0xffffffffUL) == FSIOC_SYNC_VOLUME)
		return fsctl_sync_volume_fd(fd, data);
	char buf[32];
	return fsctl_request(cmd, data, fd, "", FSCTL_AT_EMPTY_PATH, darling_bsdflags_fd_path(fd, buf), 0);
}
