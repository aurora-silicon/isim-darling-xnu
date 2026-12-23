#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.h>

#include <sys/errno.h>
#include <stdint.h>
#include <pthread/tsd_private.h>
#include <darling/emulation/common/tsd.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/tsd.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/simple.h>

#include <darlingserver/rpc.h>

int pthread_obj_size;
bsdthread_entry_t pthread_entry_point;
bsdwqthread_entry_t wqueue_entry_point;

#define PTHREAD_FEATURE_DISPATCHFUNC 1
#define PTHREAD_FEATURE_QOS_MAINTENANCE 0x10
#define PTHREAD_FEATURE_QOS_DEFAULT 0x40000000
#define WORKQ_FEATURE_FINEPRIO 0x02
#define WORKQ_FEATURE_KEVENT 0x40
#define WORKQ_FEATURE_WORKLOOP 0x80
#define PTHREAD_FEATURE_BSDTHREADCTL 0x04
#define PTHREAD_FEATURE_SETSELF 0x08

struct _pthread_registration_data {
	uint64_t version;

	uint64_t dispatch_queue_offset;
	uint64_t main_qos;
	uint32_t tsd_offset;
	uint32_t return_to_kernel_offset;
	uint32_t mach_thread_self_offset;
} __attribute__ ((packed));

static struct _pthread_registration_data g_pth_regdata;
static bool g_registered = false;

bool bsdthread_registered(void)
{
	return g_registered;
}

static uintptr_t* cancel_marked_slot(uintptr_t pthread_handle)
{
	uintptr_t tsd = pthread_handle + g_pth_regdata.tsd_offset;
	return (uintptr_t*) tsd + __PTK_DARLING_CANCEL_MARKED;
}

uintptr_t* bsdthread_cancel_marked_slot(void)
{
	return cancel_marked_slot(_pthread_getspecific_direct(_PTHREAD_TSD_SLOT_PTHREAD_SELF));
}

void set_thread_handles(uintptr_t pthread_handle)
{
	uintptr_t tsd = pthread_handle + g_pth_regdata.tsd_offset;
	uintptr_t dispatch_qaddr = tsd + g_pth_regdata.dispatch_queue_offset;
	uintptr_t* cancel_marked = cancel_marked_slot(pthread_handle);

	*cancel_marked = 0;
	if (dserver_rpc_set_thread_handles(pthread_handle, dispatch_qaddr, (uintptr_t) cancel_marked) < 0) {
		__simple_abort();
	}
}

#ifndef VARIANT_DYLD
extern bool darling_foreign_libsystem(void);
#endif

long sys_bsdthread_register(void* thread_start, void* wqthread, int pthsize,
		const struct _pthread_registration_data* pth_regdata,
		unsigned long pth_regdata_len, unsigned long long dpq_offset)
{
	pthread_obj_size = pthsize;
	pthread_entry_point = (bsdthread_entry_t) thread_start;
	wqueue_entry_point = (bsdwqthread_entry_t) wqthread;
	g_pth_regdata = *pth_regdata;

	// x86Sim: as XNU's bsdthread_register: the kernel copies the main thread's QoS out into the registration data
	// (the thread's requested QoS, THREAD_QOS_LEGACY = QOS_CLASS_DEFAULT when none was requested), and libpthread
	// keeps it as qos_class_main(). Darling left it 0 (QOS_CLASS_UNSPECIFIED), so +[BSServiceQuality main]
	// (BoardServices) hit its "invalid QoS class" assertion: mobiletimerd (AlarmKit) trapped at every start and apps'
	// AlarmManager.requestAuthorization() never answered. Encoding: _pthread_priority_make_from_thread_qos(4, 0, 0).
	if (pth_regdata_len >= __builtin_offsetof(struct _pthread_registration_data, main_qos) + sizeof(uint64_t)) {
		const uint64_t legacy_qos_pp = (1ull << (8 + 4 - 1)) | 0xff;
		((struct _pthread_registration_data*)pth_regdata)->main_qos = legacy_qos_pp;
		g_pth_regdata.main_qos = legacy_qos_pp;
	}

	set_thread_handles(_pthread_getspecific_direct(_PTHREAD_TSD_SLOT_PTHREAD_SELF));

	// libpthread has set up the TSD of this thread, and it does so for every thread it creates later
	g_registered = true;

#ifndef VARIANT_DYLD
	// The iOS simulator's libdispatch requires QoS maintenance and kevent workqueues;
	// those processes get the XNU-style asynchronous kevent workq (see kevent_qos.c).
	// libpthread insists on BSDTHREADCTL and SETSELF whenever any feature is reported.
	if (darling_foreign_libsystem())
		return WORKQ_FEATURE_KEVENT | WORKQ_FEATURE_WORKLOOP | WORKQ_FEATURE_FINEPRIO | PTHREAD_FEATURE_QOS_MAINTENANCE
			| PTHREAD_FEATURE_DISPATCHFUNC | PTHREAD_FEATURE_QOS_DEFAULT
			| PTHREAD_FEATURE_BSDTHREADCTL | PTHREAD_FEATURE_SETSELF;
#endif
	return /* WORKQ_FEATURE_KEVENT | WORKQ_FEATURE_FINEPRIO | PTHREAD_FEATURE_QOS_MAINTENANCE 
		| PTHREAD_FEATURE_DISPATCHFUNC | PTHREAD_FEATURE_QOS_DEFAULT */ 0;
}

// Before you make any changes to the assembly code, I strongly recommend looking at the `_thread_start`
// code. `_thread_start` does not follow the usual calling conventions you would expect. You can find the
// source in `libpthread/src/pthread_asm.S`.
void pthread_entry_point_wrapper(void* self, int thread_port, void* funptr,
		void* funarg, unsigned long stack_addr, unsigned int flags)
{
	sigexc_thread_setup();

	set_thread_handles((uintptr_t) self);

	// No additional function calls should occur beyond this point. Otherwise, we will risk our
	// registers being call-clobbered. I recommend reading the following doc for more details:
	// https://gcc.gnu.org/onlinedocs/gcc/Local-Register-Variables.html
#if __x86_64__
	register void*         arg1 asm("rdi") = self;
	register int           arg2 asm("esi") = thread_port;
	register void*         arg3 asm("rdx") = funptr;
	register void*         arg4 asm("rcx") = funarg;
	register unsigned long arg5 asm("r8")  = stack_addr;
	register unsigned int  arg6 asm("r9d") = flags;
#elif __i386__
	register void*         arg1 asm("eax") = self;
	register int           arg2 asm("ebx") = thread_port;
	register void*         arg3 asm("ecx") = funptr;
	register void*         arg4 asm("edx") = funarg;
	register unsigned long arg5 asm("edi") = stack_addr;
	register unsigned int  arg6 asm("esi") = flags;
#elif defined(__aarch64__) || defined(__arm64__)
	register void*         arg1 asm("x0") = self;
	register int           arg2 asm("w1") = thread_port;
	register void*         arg3 asm("x2") = funptr;
	register void*         arg4 asm("x3") = funarg;
	register unsigned long arg5 asm("x4") = stack_addr;
	register unsigned int  arg6 asm("w5") = flags;
#elif defined(__ppc__)
	register void*         arg1 asm("r3") = self;
	register int           arg2 asm("r4") = thread_port;
	register void*         arg3 asm("r5") = funptr;
	register void*         arg4 asm("r6") = funarg;
	register unsigned long arg5 asm("r7") = stack_addr;
	register unsigned int  arg6 asm("r8") = flags;
#endif

#if __x86_64__
	__asm__ __volatile__ (
		// `_thread_start` does not expect the stack to be aligned (using the
		// call instruction will add the return address to the stack, causing
		// it to be aligned).
		"jmpq *%[pthread_entry_point]\n"
		::
		// Arguments follow the usual x86_64 calling conventions.
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[pthread_entry_point] "r"(pthread_entry_point)
	);
#elif __i386__
	__asm__ __volatile__ (
		// `_thread_start` does not expect the stack to be aligned.
		"jmpl *%[pthread_entry_point]\n"
		::
		// `_thread_start` does not follow the i386 calling conventions
		// for arguments. Instead of storing the arguments into the stack,
		// the arguments are stored in the registers.
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[pthread_entry_point] "rmi"(pthread_entry_point)
	);
#elif defined(__aarch64__) || defined(__arm64__)
	__asm__ __volatile__ (
		"br %[pthread_entry_point]\n"
		::
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[pthread_entry_point] "r"(pthread_entry_point)
	);
#elif defined(__ppc__)
	__asm__ __volatile__ (
		// `_thread_start` takes its arguments in r3-r8, as a C function does.
		"mtctr %[pthread_entry_point]\n"
		"bctr\n"
		::
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[pthread_entry_point] "r"(pthread_entry_point)
		: "ctr"
	);
#else
	#error "Missing assembly for architecture"
	// pthread_entry_point(self, thread_port, funptr, funarg, stack_addr, flags);
#endif

	// `_thread_start` actually does actually return, but since we are jumping to 
	// (instead of calling) `_thread_start`, `_thread_start` will return to the 
	// method that called this method.
	__builtin_unreachable();
}

static void wqueue_entry_point_asm_jump(void* self, int thread_port, void* stackaddr,
		void* item, int reuse, int nevents, uintptr_t sp);

/*
 * x86Sim: a workqueue thread starts, new or reused, on an empty stack that ends at `top`. The messages of its events come
 * first (see wq_message_size), and _start_wqthread begins below them, as in XNU.
 */
static __attribute__((noinline)) void wqueue_enter_with_messages(void* self, int thread_port, void* stackaddr,
		void* item, int reuse, int nevents, uintptr_t top, int nmessages)
{
	unsigned long size;

	wq_messages_fit(item, nmessages, WQ_MESSAGES_MAX, &size);
	wq_take_messages(item, nmessages, (char*) (top - size));
	wq_mark_last(item, nevents);
	wqueue_entry_point_asm_jump(self, thread_port, stackaddr, item, reuse, nevents, top - size);
}

static void __attribute__((noreturn)) wqueue_enter(void* self, int thread_port, void* stackaddr,
		void* item, int reuse, int nevents, uintptr_t top)
{
	unsigned long size = 0;
	int nmessages = 0;

	top &= ~(uintptr_t) 15;
	if (item != NULL && nevents > 0) // (WORKQ_EXIT_THREAD_NKEVENT is negative)
		nmessages = wq_messages_fit(item, nevents, WQ_MESSAGES_MAX, &size);
	if (size != 0)
	{
		// Nothing returns into the frames there are now, so the messages may go over them, but not over the frame of the
		// function that moves them. It is called from below their place.
		const uintptr_t here = (uintptr_t) __builtin_frame_address(0), below = top - size - 256;
		if (here > below)
			*(volatile char*) __builtin_alloca(here - below) = 0;
		wqueue_enter_with_messages(self, thread_port, stackaddr, item, reuse, nevents, top, nmessages);
		__builtin_trap(); // (it doesn't return. A call at the very end could give the stack back first)
	}
	if (item != NULL && nevents > 0)
		wq_mark_last(item, nevents);
	wqueue_entry_point_asm_jump(self, thread_port, stackaddr, item, reuse, nevents, top);
	__builtin_unreachable();
}

// Called once when a workqueue thread starts; reused threads come in through wqueue_entry_point_asm_jump_entry_stack.
void wqueue_entry_point_wrapper(void* self, int thread_port, void* stackaddr,
		void* item, int reuse, int nevents)
{
	uintptr_t sp;

	sigexc_thread_setup();
	// x86Sim: remember where this thread entered _start_wqthread, so a reused thread can
	// re-enter on the same (empty) stack, see wqueue_entry_point_asm_jump_entry_stack
#if defined(__x86_64__)
	__asm__ __volatile__ ("movq %%rsp, %0" : "=r"(sp));
#elif defined(__aarch64__) || defined(__arm64__)
	__asm__ __volatile__ ("mov %0, sp" : "=r"(sp));
#else
	sp = 0;
#endif
	_pthread_setspecific_direct(__PTK_DARLING_WQ_ENTRY_SP, sp);
	_pthread_setspecific_direct(__PTK_DARLING_WQ_FLAGS, reuse); // x86Sim: see wq_mgr_* in workq_kernreturn.c
	set_thread_handles((uintptr_t) self);
	// self sits right above the usable stack
	wqueue_enter(self, thread_port, stackaddr, item, reuse, nevents, (uintptr_t) self);
}

// x86Sim: re-enter _start_wqthread for a reused workqueue thread with rsp reset to where the
// thread first entered it, as XNU's kernel starts each workqueue invocation on a fresh stack.
// Jumping from deep inside the WQOPS_THREAD_RETURN call chain leaked that chain on every
// reuse until a busy daemon's stack overflowed (notifyd after ~450 reuses).
void wqueue_entry_point_asm_jump_entry_stack(void* self, int thread_port, void* stackaddr,
		void* item, int reuse, int nevents) {
	uintptr_t entry_sp = _pthread_getspecific_direct(__PTK_DARLING_WQ_ENTRY_SP);
	_pthread_setspecific_direct(__PTK_DARLING_WQ_FLAGS, reuse); // x86Sim: see wq_mgr_* in workq_kernreturn.c
#if !defined(__x86_64__)
	// On aarch64 and i386, _start_wqthread starts right below self every time
	entry_sp = 0;
#endif
	wqueue_enter(self, thread_port, stackaddr, item, reuse, nevents, entry_sp != 0 ? entry_sp : (uintptr_t) self);
}

// Before you make any changes to the assembly code, I strongly recommend looking at the `_start_wqthread`
// code. `_start_wqthread` does not follow the usual calling conventions you would expect. You can find the
// source in `libpthread/src/pthread_asm.S`.
// x86Sim: `sp` is where the empty stack ends that it starts on, 16-byte aligned.
static void wqueue_entry_point_asm_jump(void* self, int thread_port, void* stackaddr,
		void* item, int reuse, int nevents, uintptr_t sp) {
	
	// No additional function calls should occur beyond this point. Otherwise, we will risk our
	// registers being call-clobbered. I recommend reading the following doc for more details:
	// https://gcc.gnu.org/onlinedocs/gcc/Local-Register-Variables.html
#if __x86_64__
	register void* arg1 asm("rdi") = self;
	register int   arg2 asm("esi") = thread_port;
	register void* arg3 asm("rdx") = stackaddr;
	register void* arg4 asm("rcx") = item;
	register int   arg5 asm("r8d") = reuse;
	register int   arg6 asm("r9d") = nevents;
	register uintptr_t to_sp asm("r10") = sp;
	register void* entry asm("r11") = wqueue_entry_point;
#elif __i386__
	register void* arg1 asm("eax") = self;
	register int   arg2 asm("ebx") = thread_port;
	register void* arg3 asm("ecx") = stackaddr;
	register void* arg4 asm("edx") = item;
	register int   arg5 asm("edi") = reuse;
	register int   arg6 asm("esi") = nevents;
	const uintptr_t to[2] = { (uintptr_t) wqueue_entry_point, sp };
#elif defined(__aarch64__) || defined(__arm64__)
	register void* arg1 asm("x0") = self;
	register int   arg2 asm("w1") = thread_port;
	register void* arg3 asm("x2") = stackaddr;
	register void* arg4 asm("x3") = item;
	register int   arg5 asm("w4") = reuse;
	register int   arg6 asm("w5") = nevents;
#endif

#if __x86_64__
	__asm__ __volatile__ (
		// `_start_wqthread` does not expect the stack to be aligned (using the
		// call instruction will add the return address to the stack, causing
		// it to be aligned).
		// The kernel enters a workqueue thread on an empty stack, including when reusing one.
		// Without this, every reuse of a thread keeps the frames of the syscall that
		// parked it, until the stack overflows.
		"movq %[sp], %%rsp\n"
		"xorq %%rbp, %%rbp\n"
		"jmpq *%[wqueue_entry_point]\n"
		::
		// Arguments follow the usual x86_64 calling conventions.
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[sp] "r"(to_sp), [wqueue_entry_point] "r"(entry)
	);
#elif __i386__
	__asm__ __volatile__ (
		// As on x86_64, the kernel enters a workqueue thread on an empty stack whose top
		// is 16-byte aligned. `_start_wqthread` relies on that alignment
		// to keep every frame below it aligned. The frame of this function is not
		// aligned when it is called from `workq_kernreturn` on a reused thread, and SSE
		// spills to the stack then fault with SIGSEGV. Staying on this stack would also
		// leak the frames of the syscall that parked the thread.
		// All general purpose registers but ebp carry arguments, and `to` may be addressed
		// relative to esp or ebp. The entry point is copied to the top of the new
		// stack while the old one is still current, and entered with ret.
		"leal %[to], %%ebp\n"
		"pushl (%%ebp)\n"
		"movl 4(%%ebp), %%ebp\n"
		"popl -4(%%ebp)\n"
		"leal -4(%%ebp), %%esp\n"
		"xorl %%ebp, %%ebp\n"
		"ret\n"
		::
		// `_start_wqthread` does not follow the i386 calling conventions
		// for arguments. Instead of storing the arguments into the stack,
		// the arguments are stored in the registers.
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[to] "m"(to)
		: "memory"
	);
#elif defined(__aarch64__) || defined(__arm64__)
	__asm__ __volatile__ (
		// Re-entry must discard the previous workqueue frames;
		// stackaddr (x2) is the bottom, not the top, of that stack.
		// Use the operands before clearing FP/LR in case the compiler used
		// either register for them.
		"mov x16, %[wqueue_entry_point]\n"
		"mov sp, %[stack_top]\n"
		"mov x29, xzr\n"
		"mov x30, xzr\n"
		"br x16\n"
		::
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[stack_top] "r"(sp),
		[wqueue_entry_point] "r"(wqueue_entry_point)
		: "memory", "x16"
	);
#elif defined(__ppc__)
	// The ppc slice has no workqueue threads (no libdispatch; libpthread's _start_wqthread is not built for it).
	(void)self; (void)thread_port; (void)stackaddr; (void)item; (void)reuse; (void)nevents; (void)sp;
	__builtin_trap();
#else
	#error "Missing assembly for architecture"
	// wqueue_entry_point(self, thread_port, stackaddr, item, reuse, nevents);
#endif

	// _start_wqthread never returns
	__builtin_unreachable();
}

