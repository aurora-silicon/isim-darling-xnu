"""arm64: a program that ends of a signal leaves one line that says where.

SIGTRAP and SIGABRT come from checks of the program and its libraries, which often say nothing
themselves. The line has the pc and the link register, each with its file and the offset in it.
Nothing is written when a debugger or a handler of the program takes the signal, or when it is
ignored, and the signal is delivered as before.

The test compiles that part of sigexc.c from the emulation source and records the syscalls that
deliver the signal; Darling is not started.
"""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SIGEXC = ROOT / 'darling/src/libsystem_kernel/emulation/src/linux_premigration/signal/sigexc.c'


def part(source, first, last):
    start = source.index(first)
    return source[start:source.index(last, start)]


def emulation():
    source = SIGEXC.read_text()
    return '\n'.join([
        part(source, 'static bool mapped_file(', '#endif\n\nvoid sigexc_handler('),
        'static void deliver(int linux_signum, int bsd_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)\n{',
        # from the answer of the server, which a debugger may have changed, to the end of the delivery
        part(source, '\tif (!bsd_signum)\n', 'out:\n\tif (ctxt)'),
        'out:\n\treturn;\n}',
    ]).replace('defined(__aarch64__) || defined(__arm64__)', '1')


HARNESS = r'''
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#define LINUX_SIGILL 4
#define LINUX_SIGTRAP 5
#define LINUX_SIGABRT 6
#define LINUX_SIGBUS 7
#define LINUX_SIGSEGV 11
#define LINUX_SIGTERM 15
#define LINUX_SIGSTOP 19
#define LINUX_AT_FDCWD AT_FDCWD
#define LINUX_O_RDONLY O_RDONLY
#define LINUX_O_CLOEXEC O_CLOEXEC
#define LINUX_SA_RESTORER 0x04000000
#define LINUX_SA_SIGINFO 4
#define LINUX_SA_RESTART 0x10000000
#define LINUX_SA_ONSTACK 0x08000000
#define BSD_SA_NODEFER 0x10
#define SIGEXC_MAX_TAPS 1

#undef sa_sigaction /* a macro of the host */
struct linux_siginfo { int si_signo; };
struct linux_gregset { unsigned long long fault_address, regs[31], sp, pc, pstate; };
struct linux_ucontext { struct { struct linux_gregset gregs; } uc_mcontext; };
typedef uint64_t linux_sigset_t;
typedef void linux_sig_handler(int, void*, void*);
struct linux_sigaction { linux_sig_handler* sa_sigaction; unsigned long sa_flags; void (*sa_restorer)(void); linux_sigset_t sa_mask; };
static void sig_restorer(void) {}
static void (*sig_handlers[32])(int);
static void (*sigexc_taps[SIGEXC_MAX_TAPS])(int);
static sigset_t sig_masks[32];
static int sig_flags[32], app_handler_runs, lines, unmask;
static char line[4096], calls[4096];
#define kern_printf(...) ((void) 0)
static int signum_bsd_to_linux(int bsd) { return bsd; }
static bool default_action_ignores(int bsd) { return bsd == SIGURG; }
static void psynch_inproc_signal_arrived(void) {}
static void sigset_bsd_to_linux(const sigset_t* bsd, linux_sigset_t* set) { *set = 0; }
static int guard_signal(void) { return 0; }
static void set_guard_signal(int linux_signum) {}
static void sigexc_run_app_handler(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt, linux_sigset_t* set) { app_handler_runs++; }

/* what reads the list of mappings is done, everything else is only written down */
static long linux_syscall(long number, ...)
{
	va_list list;
	long a[6];
	va_start(list, number);
	for (int i = 0; i < 6; i++)
		a[i] = va_arg(list, long);
	va_end(list);
	if (number == SYS_openat || number == SYS_read || number == SYS_close) {
		long got = syscall(number, a[0], a[1], a[2], a[3]);
		return got < 0 ? -errno : got;
	}
	if (number == SYS_getpid || number == SYS_gettid)
		return syscall(number);
	sprintf(calls + strlen(calls), number == SYS_rt_sigaction ? "default(%ld) " : number == SYS_rt_sigprocmask ? "unblock " : number == SYS_tgkill ? "tgkill(self) " :
		number == SYS_kill ? "kill " : "OTHER ", a[0]);
	if (number == SYS_tgkill && (a[0] != getpid() || a[1] != syscall(SYS_gettid)))
		strcat(calls, "to another thread ");
	return 0;
}
#define LINUX_SYSCALL(number, ...) linux_syscall((long) (number), __VA_OPT__(ARGS(__VA_ARGS__),) 0L, 0L, 0L, 0L, 0L, 0L)
#define LINUX_SYSCALL0(number) linux_syscall((long) (number), 0L, 0L, 0L, 0L, 0L, 0L)
#define ARGS(...) PICK(__VA_ARGS__, A5, A4, A3, A2, A1)(__VA_ARGS__)
#define PICK(a, b, c, d, e, name, ...) name
#define A1(a) (long) (a)
#define A2(a, b) (long) (a), (long) (b)
#define A3(a, b, c) A2(a, b), (long) (c)
#define A4(a, b, c, d) A3(a, b, c), (long) (d)
#define A5(a, b, c, d, e) A4(a, b, c, d), (long) (e)

static void __simple_kprintf(const char* format, ...)
{
	va_list list;
	va_start(list, format);
	/* Darling's buffer for it has 512 bytes */
	if (vsnprintf(line, sizeof(line), format, list) >= 512) { puts("the line is too long"); exit(1); }
	va_end(list);
	lines++;
}

@SOURCE@

static int failed;
#define expect(what, is) do { if (!(is)) { printf("%d: %s; line: %s calls: %s\n", __LINE__, what, line, calls); failed = 1; } } while (0)
static void app_handler(int signum) {}
static struct linux_ucontext context;
static void signaled(int linux_signum, int bsd_signum)
{
	lines = app_handler_runs = 0;
	line[0] = calls[0] = 0;
	deliver(linux_signum, bsd_signum, NULL, &context);
}

int main(int argc, char** argv)
{
	const char* what = argv[1];
	size_t page = sysconf(_SC_PAGESIZE);
	int fd = open(argv[2], O_RDWR);
	const char* name = strrchr(argv[2], '/') + 1;
	/* many mappings before and after, so that the lines lie across the ends of the buffer in every way */
	char* many = mmap(NULL, 600 * page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	for (int i = 0; i < 600; i += 2)
		mprotect(many + i * page, page, PROT_NONE);
	char* file[100];
	for (int i = 0; i < 100; i++)
		file[i] = mmap(many + (3 * i + 100) * page, page, i & 1 ? PROT_READ : PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, (i % 7) * page);
	char* gone = mmap(NULL, 3 * page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	munmap(gone + page, page);

	char got[96], cut[8];
	uint64_t offset;
	if (!strcmp(what, "files")) {
		for (int i = 0; i < 100; i++) {
			memset(got, 'x', sizeof(got));
			expect("a file is found", mapped_file((uintptr_t) file[i] + 0x123, got, sizeof(got), &offset));
			expect("its name", !strcmp(got, name));
			expect("the offset", offset == (i % 7) * page + 0x123);
		}
		expect("first byte", mapped_file((uintptr_t) file[8], got, sizeof(got), &offset) && offset == page && !strcmp(got, name));
		expect("last byte", mapped_file((uintptr_t) file[8] + page - 1, got, sizeof(got), &offset) && offset == 2 * page - 1);
		expect("a short buffer", mapped_file((uintptr_t) file[8], cut, sizeof(cut), &offset) && strlen(cut) == 7 && !strncmp(cut, name, 7));
		expect("memory of no file", mapped_file((uintptr_t) many + page, got, sizeof(got), &offset) && !got[0]);
		expect("nothing mapped", !mapped_file((uintptr_t) gone + page, got, sizeof(got), &offset));
		expect("address 0", !mapped_file(0, got, sizeof(got), &offset));
		expect("no address", !mapped_file(~0ull, got, sizeof(got), &offset));
		return failed;
	}

	context.uc_mcontext.gregs.pc = (uintptr_t) file[9] + 0x40;
	context.uc_mcontext.gregs.regs[30] = (uintptr_t) file[10] + 0x80;
	context.uc_mcontext.gregs.sp = 0x7000;
	context.uc_mcontext.gregs.fault_address = 0x10;
	char want[1024], end[64];
	struct rlimit files;
	int fatal[] = { LINUX_SIGILL, LINUX_SIGTRAP, LINUX_SIGABRT, LINUX_SIGBUS, LINUX_SIGSEGV };
	if (!strcmp(what, "no list")) { /* no free descriptor: the line comes without the files */
		getrlimit(RLIMIT_NOFILE, &files);
		setrlimit(RLIMIT_NOFILE, &(struct rlimit) { 0, files.rlim_max });
		name = "?";
	}
	bool no_list = name[0] == '?';
	for (int i = 0; i < 5; i++) {
		sig_handlers[fatal[i]] = SIG_DFL;
		signaled(fatal[i], fatal[i]);
		sprintf(want, "sigexc: fatal signal %d in PID %d at PC 0x%llx, fault_addr 0x10, SP 0x7000, LR 0x%llx, PC in %s + 0x%zx, LR in %s + 0x%zx\n", fatal[i], getpid(),
			context.uc_mcontext.gregs.pc, context.uc_mcontext.gregs.regs[30], name, no_list ? 0 : 2 * page + 0x40, name, no_list ? 0 : 3 * page + 0x80);
		expect("one line", lines == 1 && !strcmp(line, want));
		sprintf(end, "default(%d) unblock tgkill(self) ", fatal[i]);
		expect("delivered as before", !strcmp(calls, end));
		if (no_list)
			continue;

		signaled(fatal[i], 0);
		expect("a debugger took it: no line", lines == 0 && !calls[0] && !app_handler_runs);
		sig_handlers[fatal[i]] = app_handler;
		signaled(fatal[i], fatal[i]);
		expect("the program's handler took it: no line", lines == 0 && !calls[0] && app_handler_runs == 1);
		sig_handlers[fatal[i]] = SIG_IGN;
		signaled(fatal[i], fatal[i]);
		expect("ignored: no line", lines == 0 && !calls[0] && !app_handler_runs);
	}
	if (no_list) {
		setrlimit(RLIMIT_NOFILE, &files); /* the sanitizer's last check needs some */
		return failed;
	}
	signaled(LINUX_SIGTERM, LINUX_SIGTERM);
	expect("another signal: no line", lines == 0 && !strcmp(calls, "default(15) unblock tgkill(self) "));
	lines = calls[0] = 0;
	sig_handlers[LINUX_SIGTRAP] = SIG_DFL;
	deliver(LINUX_SIGTRAP, LINUX_SIGTRAP, NULL, NULL);
	expect("no registers: no line", lines == 0 && !strcmp(calls, "default(5) unblock tgkill(self) "));
	return failed;
}
'''


class FatalSignalLine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        source = Path(cls.tmp.name) / 'test.c'
        cls.binary = source.with_suffix('')
        source.write_text(HARNESS.replace('@SOURCE@', emulation()))
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-g', '-w', '-fsanitize=address,undefined', '-fno-sanitize-recover=undefined', '-D_GNU_SOURCE',
                        '-o', str(cls.binary), str(source)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, what, name='libexample image.dylib'):
        image = Path(self.tmp.name) / name
        image.write_bytes(bytes(1 << 20))
        run = subprocess.run([str(self.binary), what, str(image)], capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr[-3000:])

    def test_the_file_at_an_address(self):
        self.check('files')

    def test_one_line_and_the_same_delivery(self):
        self.check('signals')

    def test_the_line_comes_without_the_list_of_mappings(self):
        self.check('no list')


if __name__ == '__main__':
    unittest.main()
