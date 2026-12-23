#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.h>

#include <sys/errno.h>
#include <stddef.h>
#include <sys/queue.h>
#include <os/lock.h>
#include <pthread/tsd_private.h>

#define __PTHREAD_EXPOSE_INTERNALS__ 1
#include <pthread/priority_private.h>

#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_create.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/ext/futex.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/machdep/impl/tls.h>
#include <darling/emulation/xnu_syscall/mach/impl/mach_traps.h>
#include <darling/emulation/common/guarded/table.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>

#include <elfcalls/threads.h>
#include <darlingserver/rpc.h>

// much easier to include than libpthread's `internal.h`
#include <darling/mldr/elfcalls/dthreads.h>
#include <darling/emulation/common/tsd.h>

// x86Sim: XNU's limits: at most 64 constrained threads (wq_max_constrained_threads, WORKQUEUE_MAXTHREADS / 8), and
// 512 in all (WORKQUEUE_MAXTHREADS). Overcommit, kevent, workloop and event manager requests may start threads past
// the constrained limit: with one limit of 64 for every thread, a serial queue's work item (an NSTask's exit) could
// not start while 64 dispatch_apply workers waited for it (SwiftLint's workers on SourceKitten's `xcrun -find swift`)
#define WQ_MAX_THREADS	512
#define WQ_MAX_CONSTRAINED	64
// x86Sim: these limits are for threads that run. With those that wait in a dispatch_sync there can be this many more
#define WQ_MAX_WAITING	64
// x86Sim: the limits of a translated process, see wq_spawn. The last is for all its threads, also those that wait
#define WQ_MAX_CONSTRAINED_TRANSLATED	24
#define WQ_MAX_THREADS_TRANSLATED	64
#define WQ_MAX_ALL_TRANSLATED	256
extern void wq_dbg_line(const char* what, long a, long b, long c); // x86Sim debug (kevent_qos.c)

#define WQOPS_QUEUE_ADD 1
#define WQOPS_QUEUE_REMOVE 2
#define WQOPS_THREAD_RETURN 4
#define WQOPS_THREAD_SETCONC  8
#define WQOPS_THREAD_KEVENT_RETURN 0x40
#define WQOPS_THREAD_WORKLOOP_RETURN 0x100
#define WQOPS_QUEUE_NEWSPISUPP  0x10
#define WQOPS_QUEUE_REQTHREADS  0x20
#define WQOPS_QUEUE_REQTHREADS2    0x30
#define WQOPS_SET_EVENT_MANAGER_PRIORITY 0x80
#define WQOPS_SETUP_DISPATCH 0x400

// Flags for the newly spawned thread:
// WQ_FLAG_THREAD_NEWSPI
// WQ_FLAG_THREAD_REUSE (0 if thread is newly spawned)
// item is unused in "new SPI"

#define WQ_FLAG_THREAD_PRIO_SCHED    0x00008000
#define WQ_FLAG_THREAD_PRIO_QOS      0x00004000
#define WQ_FLAG_THREAD_PRIO_MASK     0x00000fff

#define WQ_FLAG_THREAD_OVERCOMMIT    0x00010000
#define WQ_FLAG_THREAD_REUSE         0x00020000
#define WQ_FLAG_THREAD_NEWSPI        0x00040000
#define WQ_FLAG_THREAD_KEVENT        0x00080000
#define WQ_FLAG_THREAD_EVENT_MANAGER 0x00100000
#define WQ_FLAG_THREAD_TSD_BASE_SET  0x00200000
#define WQ_FLAG_THREAD_WORKLOOP      0x00400000
#define WQ_FLAG_THREAD_OUTSIDEQOS    0x00800000
// x86Sim: Swift concurrency's cooperative pool (XNU: WQOPS_QUEUE_REQTHREADS2 asks for these)
#define WQ_FLAG_THREAD_COOPERATIVE   0x01000000
#ifndef _PTHREAD_PRIORITY_COOPERATIVE_FLAG
#define _PTHREAD_PRIORITY_COOPERATIVE_FLAG 0x08000000u
#endif

#define WORKQ_EXIT_THREAD_NKEVENT (-1)

// x86Sim: free slots, for threads that run and for all threads. Nothing sleeps on any of these four: a request that gets
// no slot is kept (wq_drain).
static int workq_sem = WQ_MAX_THREADS; // max 512 threads in use
static int workq_all_sem = WQ_MAX_THREADS + WQ_MAX_WAITING;
// x86Sim: constrained (not overcommit / kevent / workloop / event manager) threads in use, see wq_spawn
static int workq_constrained_sem = WQ_MAX_CONSTRAINED;
static int workq_constrained_all_sem = WQ_MAX_CONSTRAINED + WQ_MAX_WAITING;
static os_unfair_lock workq_parked_lock = OS_UNFAIR_LOCK_INIT;
// static int workq_parked_threads = 0; // num spawned, but unused threads
static int workq_parked[WQ_MAX_THREADS];
static int workq_parked_prio[WQ_MAX_THREADS];

TAILQ_HEAD(tailhead, parked_thread) workq_parked_head = TAILQ_HEAD_INITIALIZER(workq_parked_head);

struct parked_thread
{
	int sem, flags;
	struct wq_kevent_data* event;
	TAILQ_ENTRY(parked_thread) entries;
};

static void list_add(struct parked_thread* head, struct parked_thread* item);
static void list_remove(struct parked_thread* head, struct parked_thread* item);

struct timespec
{
	long tv_sec;
	long tv_nsec;
};

// x86Sim: libsystem_kernel must not export os_unfair_lock_{lock,unlock}: its weak
// stubs shadowed libsystem_platform's real locks for foreign libSystems (iOS simulator).
// Use libsimple's lock here instead (same 32-bit, zero-initialised layout).
#include <libsimple/lock.h>
_Static_assert(sizeof(os_unfair_lock) == sizeof(libsimple_lock_t), "lock layout");
static void darling_unfair_lock_lock(os_unfair_lock_t lock) { libsimple_lock_lock((libsimple_lock_t*) lock); }
static void darling_unfair_lock_unlock(os_unfair_lock_t lock) { libsimple_lock_unlock((libsimple_lock_t*) lock); }
#define os_unfair_lock_lock darling_unfair_lock_lock
#define os_unfair_lock_unlock darling_unfair_lock_unlock

//void* __attribute__((weak)) __attribute__((visibility("default"))) pthread_getspecific(unsigned long key) { return NULL; }
//int __attribute__((weak)) __attribute__((visibility("default"))) pthread_setspecific(unsigned long key, const void* value) { return 1; }

static int priority_to_class(int prio);

// x86Sim: kevent batches handed to workqueue threads, matched on return by the
// events pointer (libpthread passes the same keventlist back). There is room for
// every one there can be (kevent_qos.c checks that).
static struct wq_kevent_data* wq_events_inflight[WQ_MAX_INFLIGHT];
static libsimple_lock_t wq_events_inflight_lock = LIBSIMPLE_LOCK_INITIALIZER;

static void wq_event_inflight_add(struct wq_kevent_data* ev)
{
	int i;
	libsimple_lock_lock(&wq_events_inflight_lock);
	for (i = 0; i < WQ_MAX_INFLIGHT; i++)
	{
		if (wq_events_inflight[i] == NULL)
		{
			wq_events_inflight[i] = ev;
			break;
		}
	}
	libsimple_lock_unlock(&wq_events_inflight_lock);
	if (i == WQ_MAX_INFLIGHT)
		__simple_printf("workq: no room for one more batch of events: its changes will be lost\n");
}

static struct wq_kevent_data* wq_event_inflight_take(const void* events)
{
	struct wq_kevent_data* ev = NULL;
	int i;
	libsimple_lock_lock(&wq_events_inflight_lock);
	for (i = 0; i < WQ_MAX_INFLIGHT; i++)
	{
		ev = wq_events_inflight[i];
		if (ev != NULL && (ev->events == events || ((const char*) events >= (const char*) ev->events
				&& (const char*) events < (const char*) (ev->events + ev->capacity))))
		{
			wq_events_inflight[i] = NULL;
			break;
		}
		ev = NULL;
	}
	libsimple_lock_unlock(&wq_events_inflight_lock);
	return ev;
}

static void rpc_guard(int fd) {
	guard_entry_options_t options;
	options.close = __dserver_close_socket;
	guard_table_add(fd, guard_flag_prevent_close | guard_flag_close_on_fork, &options);
};

static void rpc_unguard(int fd) {
	guard_table_remove(fd);
};

static const struct darling_thread_create_callbacks callbacks = {
	.thread_self_trap = &thread_self_trap_impl,
	.thread_set_tsd_base = &sys_thread_set_tsd_base,
	.rpc_guard = rpc_guard,
	.rpc_unguard = rpc_unguard,
};

static int extract_wq_flags(int priority) {
	int flags = 0;
	int qos = _pthread_priority_thread_qos(priority);

	flags = WQ_FLAG_THREAD_NEWSPI | qos | WQ_FLAG_THREAD_PRIO_QOS;

	// Events for knotes registered at the event-manager priority go to the
	// event manager thread (kevent workq, see kevent_qos.c)
	if (priority & _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG) {
		flags = WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_EVENT_MANAGER;
	}

	if (priority & _PTHREAD_PRIORITY_OVERCOMMIT_FLAG) {
		flags |= WQ_FLAG_THREAD_OVERCOMMIT;
	}

	// x86Sim: a cooperative pool thread stays one when it is parked and reused
	if (priority & _PTHREAD_PRIORITY_COOPERATIVE_FLAG) {
		flags |= WQ_FLAG_THREAD_COOPERATIVE;
	}

	return flags;
};

#ifndef VARIANT_DYLD
static bool wq_flags_constrained(uintptr_t flags)
{
	return !(flags & (WQ_FLAG_THREAD_OVERCOMMIT | WQ_FLAG_THREAD_KEVENT | WQ_FLAG_THREAD_WORKLOOP | WQ_FLAG_THREAD_EVENT_MANAGER));
}

static void wq_cap_init(void)
{
	extern bool darling_x86sim_arm64;
	static int capped;
	if (darling_x86sim_arm64 && !__atomic_exchange_n(&capped, 1, __ATOMIC_ACQ_REL))
	{
		__atomic_fetch_sub(&workq_constrained_sem, WQ_MAX_CONSTRAINED - WQ_MAX_CONSTRAINED_TRANSLATED, __ATOMIC_ACQ_REL);
		__atomic_fetch_sub(&workq_constrained_all_sem, WQ_MAX_CONSTRAINED - WQ_MAX_CONSTRAINED_TRANSLATED, __ATOMIC_ACQ_REL);
		// each thread's JIT state is large, also while it waits
		__atomic_fetch_sub(&workq_sem, WQ_MAX_THREADS - WQ_MAX_THREADS_TRANSLATED, __ATOMIC_ACQ_REL);
		__atomic_fetch_sub(&workq_all_sem, WQ_MAX_THREADS + WQ_MAX_WAITING - WQ_MAX_ALL_TRANSLATED, __ATOMIC_ACQ_REL);
	}
}

static int sem_trydown(int* sem)
{
	int v = __atomic_load_n(sem, __ATOMIC_ACQUIRE);
	while (v > 0)
	{
		if (__atomic_compare_exchange_n(sem, &v, v - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			return 1;
	}
	return 0;
}

static bool wq_slot_take(int* running, int* all)
{
	if (!sem_trydown(all))
		return false;
	if (sem_trydown(running))
		return true;
	__atomic_add_fetch(all, 1, __ATOMIC_ACQ_REL);
	return false;
}

static void wq_slot_give(int* running, int* all)
{
	__atomic_add_fetch(running, 1, __ATOMIC_ACQ_REL);
	__atomic_add_fetch(all, 1, __ATOMIC_ACQ_REL);
}

static bool wq_start_one(int flags, struct wq_kevent_data* wq_event);
static void wq_request(int flags, struct wq_kevent_data* wq_event, int affinity);
static bool wq_drain(void);
static void wq_mgr_release(void);

// x86Sim: a workqueue thread blocking in a workloop sync wait (dispatch_sync on a queue another thread owns) doesn't
// count as running until it is woken. Each such waiter held a slot:
// in a no-cache boot (everything translated on first use) BulletinBoard's dataProviderForSectionID: dispatch_sync'd
// from 50 workers at once, the 64 were gone, and the queue's owner, ending its ownership, needed a thread that
// could never start: SpringBoard stalled on the Apple logo for good. Woken, the thread runs at once (the count may go
// below 0 for a while: no new thread starts until enough runs end).
//
// It still counts as one of all threads. Without that limit an app with 1,000 blocks on a global queue that all wait
// for one serial queue would get 1,000 threads. XNU doesn't stop earlier than this: there waiting threads count, 64
// constrained ones and 512 in all.
void wq_sync_wait(int* sem, const bool* woken)
{
	const bool worker = _pthread_getspecific_direct(__PTK_DARLING_WQ_ENTRY_SP) != 0; // others hold no slot
	const bool constrained = worker && wq_flags_constrained((uintptr_t) _pthread_getspecific_direct(__PTK_DARLING_WQ_FLAGS));

	if (worker)
		__atomic_add_fetch(&workq_sem, 1, __ATOMIC_ACQ_REL);
	if (constrained)
		__atomic_add_fetch(&workq_constrained_sem, 1, __ATOMIC_ACQ_REL);
	// requests kept while the slots were taken start now; without a thread for one there is another try each second
	while (!__atomic_load_n(woken, __ATOMIC_ACQUIRE))
		sem_down(sem, !worker || wq_drain() ? -1 : 1);
	if (worker)
		__atomic_sub_fetch(&workq_sem, 1, __ATOMIC_ACQ_REL);
	if (constrained)
		__atomic_sub_fetch(&workq_constrained_sem, 1, __ATOMIC_ACQ_REL);
}

// x86Sim: what waits for a thread. A request that finds no free slot is kept here, as XNU keeps it, and whoever gives a
// slot back starts it. The thread that asks is never held. It was, in sem_down, and it could be the one all the others
// waited for: geod sat with 24 workers in futex waits and Maps' main thread black for good (Speed 17 run fb), any
// dispatch_async of the main thread waited while the workers were busy, and a queue whose waiters hold every slot
// never got the thread for its next block, because the waiter that handed it over waited for that slot itself.
static libsimple_lock_t wq_request_lock = LIBSIMPLE_LOCK_INITIALIZER;
static struct wq_kevent_data* wq_batch_first; // batches of events, in their order
static struct wq_kevent_data** wq_batch_last = &wq_batch_first;
// Requests without events, counted by their flags. These are extract_wq_flags': a QoS (3 bits), overcommit, cooperative;
// or the event manager's.
#define WQ_KINDS	40
static struct { int flags, count; } wq_wanted[WQ_KINDS];

// Which of two kinds starts first, as in XNU: the event manager, then the higher QoS, then a cooperative request (a pool
// that keeps asking would keep Swift's tasks waiting). But first what needs no constrained slot.
static int wq_rank(int flags)
{
	if (flags & WQ_FLAG_THREAD_EVENT_MANAGER)
		return 1 << 30;
	return (wq_flags_constrained(flags) ? 0 : 1 << 20) + (flags & WQ_FLAG_THREAD_PRIO_MASK) * 2 + !!(flags & WQ_FLAG_THREAD_COOPERATIVE);
}

// Called with wq_request_lock held: takes the next request and the slots it needs, or returns false
static bool wq_request_take_locked(int* flags, struct wq_kevent_data** wq_event)
{
	int i, best = -1;

	if (!wq_slot_take(&workq_sem, &workq_all_sem))
		return false;

	for (i = 0; i < WQ_KINDS; i++)
		if (wq_wanted[i].count > 0 && (best == -1 || wq_rank(wq_wanted[i].flags) > wq_rank(wq_wanted[best].flags)))
			best = i;

	*wq_event = wq_batch_first;
	if (*wq_event != NULL && (best == -1 || !(wq_wanted[best].flags & WQ_FLAG_THREAD_EVENT_MANAGER)))
	{
		if ((wq_batch_first = (*wq_event)->next) == NULL)
			wq_batch_last = &wq_batch_first;
		*flags = (*wq_event)->flags;
		return true;
	}

	*wq_event = NULL;
	if (best == -1 || (wq_flags_constrained(wq_wanted[best].flags)
			&& !wq_slot_take(&workq_constrained_sem, &workq_constrained_all_sem)))
	{
		wq_slot_give(&workq_sem, &workq_all_sem);
		return false;
	}
	*flags = wq_wanted[best].flags;
	wq_wanted[best].count--;
	return true;
}

// No memory for a thread, or the process may not have more: the request and its slots go back
static void wq_not_started(int flags, struct wq_kevent_data* wq_event)
{
	if (wq_event != NULL)
	{
		wq_event_inflight_take(wq_event->events);
		if (wq_event->not_started != NULL)
			wq_event->not_started(wq_event);
	}
	wq_request(flags, wq_event, 1);
	if (wq_flags_constrained(flags))
		wq_slot_give(&workq_constrained_sem, &workq_constrained_all_sem);
	wq_slot_give(&workq_sem, &workq_all_sem);
}

// To be called after a request is kept and after a slot is given back. False: a request that could start is still kept,
// because no thread could be created
static bool wq_drain(void)
{
	for (;;)
	{
		struct wq_kevent_data* wq_event;
		int flags;
		bool start;

		libsimple_lock_lock(&wq_request_lock);
		start = wq_request_take_locked(&flags, &wq_event);
		libsimple_lock_unlock(&wq_request_lock);
		if (!start)
			return true;
		if (wq_event != NULL)
		{
			// Only now the batch gets its events. While it waited, the source of one can have been cancelled and freed
			if (wq_event->starting != NULL && !wq_event->starting(wq_event))
			{
				if (flags & WQ_FLAG_THREAD_EVENT_MANAGER)
					wq_mgr_release();
				wq_slot_give(&workq_sem, &workq_all_sem);
				continue;
			}
			wq_event_inflight_add(wq_event);
		}
		if (!wq_start_one(flags, wq_event))
		{
			wq_not_started(flags, wq_event);
			return false;
		}
	}
}

// Keeps a request; wq_drain starts it
static void wq_request(int flags, struct wq_kevent_data* wq_event, int affinity)
{
	int i;

	// x86Sim: arm64 simulator processes (every thread runs a JIT with its own code cache and translation state,
	// ~20 MB) get at most 24 constrained workqueue threads instead of 64: a slow JIT let backlogs grow
	// launchd_sim to 66 threads and the boot past its memory budget.
	// Speed 15: the cap covers constrained requests only, as XNU's constrained pool does. Overcommit, kevent,
	// workloop and event manager requests (XPC replies, dispatch_sync wakeups, serial queues) keep the 64 thread
	// limit. With them under the cap too, the requester deadlocked once 24 workers sat in synchronous XPC waits whose
	// replies needed one more thread: geod at Maps' first open (its main thread waits in GEOConfigGetDictionary),
	// black for ~60 s.
	wq_cap_init();

	libsimple_lock_lock(&wq_request_lock);
	if (wq_event != NULL)
	{
		wq_event->flags = flags;
		// the event manager's is first in line, too: there is one at most
		struct wq_kevent_data** place = (flags & WQ_FLAG_THREAD_EVENT_MANAGER) ? &wq_batch_first : wq_batch_last;
		if ((wq_event->next = *place) == NULL)
			wq_batch_last = &wq_event->next;
		*place = wq_event;
	}
	else if (affinity > 0)
	{
		for (i = 0; i < WQ_KINDS - 1 && wq_wanted[i].flags != flags && wq_wanted[i].flags != 0; i++);
		wq_wanted[i].flags = flags;
		wq_wanted[i].count += affinity;
	}
	libsimple_lock_unlock(&wq_request_lock);
}

// x86Sim: wake a parked workqueue thread (or create one) per requested thread
static void wq_spawn(int flags, struct wq_kevent_data* wq_event, int affinity)
{
	static int never;
	wq_request(flags, wq_event, affinity);
	// Without a thread for it, libdispatch waits a second where it creates its threads itself, and tries again. A worker
	// goes on: at the latest when it returns, it can run the request itself.
	while (!wq_drain() && _pthread_getspecific_direct(__PTK_DARLING_WQ_ENTRY_SP) == 0)
		sem_down(&never, 1);
}

// The caller has taken the slots. False: no thread could be created
static bool wq_start_one(int flags, struct wq_kevent_data* wq_event)
{
	{
		if (flags & WQ_FLAG_THREAD_EVENT_MANAGER)
			wq_dbg_line("mgr-start", (long) wq_event, flags, workq_sem);

		os_unfair_lock_lock(&workq_parked_lock);

		if (workq_parked_head.tqh_first != NULL)
		{
			struct parked_thread* thread;

			thread = workq_parked_head.tqh_first;

			// Resume an existing thread
			// __simple_printf("Resuming thread %d\n", id);

			thread->flags = flags;
			thread->event = wq_event;

			// Dequeue
			TAILQ_REMOVE(&workq_parked_head, thread, entries);

			// Resume the thread
			sem_up(&thread->sem);
			os_unfair_lock_unlock(&workq_parked_lock);

			return true;
		}

		os_unfair_lock_unlock(&workq_parked_lock);

		// __simple_printf("Spawning a new thread, nevents=%d\n", (wq_event != NULL) ? wq_event->nevents : -1);
		return __darling_thread_create(512*1024, pthread_obj_size, wqueue_entry_point_wrapper, 0,
				(wq_event != NULL) ? wq_event->events : NULL, flags,
				(wq_event != NULL) ? wq_event->nevents : 0,
				&callbacks, NULL) != NULL;
	}
}

// x86Sim: XNU runs at most one event manager thread per process (the manager queue and
// libdispatch's muxnotes, mach-port/proc/signal knotes shared by several sources, are only
// touched there). We started one for every manager thread request: _dispatch_mgr_queue_poke
// (WQOPS_QUEUE_REQTHREADS) and kevent batches (WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, kevent_qos.c)
// each got their own, so one thread unregistered a source (freeing it / its muxnote) while
// another merged an event for it: "API MISUSE: Resurrection of an object" in
// _dispatch_kevent_merge and SIGSEGVs on stale unotes (backboardd, when a client died).
// Requests made while a manager runs are queued and started when it returns.
static libsimple_lock_t wq_mgr_lock = LIBSIMPLE_LOCK_INITIALIZER;
static bool wq_mgr_active = false;
static bool wq_mgr_pending_plain = false;
static struct wq_kevent_data* wq_mgr_pending_kevent[WQ_MAX_THREADS];
static int wq_mgr_npending_kevent = 0;

static bool wq_mgr_claim(struct wq_kevent_data* wq_event)
{
	bool claimed = false;
	libsimple_lock_lock(&wq_mgr_lock);
	if (!wq_mgr_active)
		claimed = wq_mgr_active = true;
	else if (wq_event == NULL)
		wq_mgr_pending_plain = true;
	else if (wq_mgr_npending_kevent < WQ_MAX_THREADS)
		wq_mgr_pending_kevent[wq_mgr_npending_kevent++] = wq_event;
	else
	{
		__simple_printf("workq: too many pending event manager batches\n");
		claimed = true;
	}
	libsimple_lock_unlock(&wq_mgr_lock);
	wq_dbg_line(claimed ? "mgr-claim" : "mgr-queued", (long) wq_event, wq_mgr_npending_kevent, wq_mgr_pending_plain);
	return claimed;
}

// Called when an event manager thread finishes a run: the next queued request may start. The caller calls wq_drain
static void wq_mgr_release(void)
{
	struct wq_kevent_data* next = NULL;
	bool plain = false;
	int i;

	libsimple_lock_lock(&wq_mgr_lock);
	if (wq_mgr_npending_kevent > 0)
	{
		next = wq_mgr_pending_kevent[0];
		for (i = 1; i < wq_mgr_npending_kevent; i++)
			wq_mgr_pending_kevent[i - 1] = wq_mgr_pending_kevent[i];
		wq_mgr_npending_kevent--;
	}
	else if (wq_mgr_pending_plain)
	{
		wq_mgr_pending_plain = false;
		plain = true;
	}
	else
		wq_mgr_active = false;
	libsimple_lock_unlock(&wq_mgr_lock);
	wq_dbg_line("mgr-release", (long) next, plain, wq_mgr_npending_kevent);

	if (next != NULL)
		wq_request(WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_EVENT_MANAGER | WQ_FLAG_THREAD_KEVENT, next, 1);
	else if (plain)
		wq_request(WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_EVENT_MANAGER, NULL, 1);
}
#endif

long sys_workq_kernreturn(int options, void* item, int affinity, int prio)
{
#ifndef VARIANT_DYLD
	struct wq_kevent_data* wq_event = NULL;
	
	// __simple_printf("workq_kernreturn: 0x%x, %p, 0x%x, 0x%x\n", options, item, affinity, prio);

	// item is only used with WQOPS_QUEUE_ADD
	switch (options)
	{
		case WQOPS_THREAD_WORKLOOP_RETURN: // x86Sim: same hand-back as kevent threads
		case WQOPS_THREAD_KEVENT_RETURN:
		{
			struct kevent_qos_s* keventlist = item;
			int nkevents = affinity;
			
			// __simple_printf("kevent return, obj=%p, nkevents=%d\n", wq_event, nkevents);

			struct wq_kevent_data* returning = wq_event_inflight_take(keventlist);
			if (returning != NULL)
			{
				if (nkevents > 0 && returning->events != keventlist)
					memmove(returning->events, keventlist, nkevents * sizeof(struct kevent_qos_s));
				returning->nevents = nkevents;
				if (returning->returned != NULL)
					returning->returned(returning);
				else
					sem_up(&returning->sem);
			}
			else // x86Sim: there was a guess here, the last batch started: that could be another queue's
				__simple_printf("workq: a thread returned events (%p, %d changes) of no batch\n", keventlist, nkevents);
		}
		case WQOPS_THREAD_RETURN:
		{
			// Signalizes that the thread has completed its job
			// and can be either recycled or terminated

			int thread_self;
			struct parked_thread me;
			dthread_t dthread;
			bool terminating = false;

			// x86Sim: the run's flags (wq_spawn's) say which limits it counted against
			const uintptr_t run_flags = (uintptr_t) _pthread_getspecific_direct(__PTK_DARLING_WQ_FLAGS);
			// x86Sim: an event manager thread's run ends here
			if (run_flags & WQ_FLAG_THREAD_EVENT_MANAGER)
			{
				_pthread_setspecific_direct(__PTK_DARLING_WQ_FLAGS, 0);
				wq_mgr_release();
			}

			os_unfair_lock_lock(&workq_parked_lock);

			// Semaphore locked state (wait for wakeup)
			me.sem = 0;

			// extract initial flags
			// (in case we only get created and used once and then terminate; `_pthread_wqthread` requires a valid `flags` argument)
			dthread = _pthread_getspecific_direct(_PTHREAD_TSD_SLOT_PTHREAD_SELF);
			prio = _pthread_getspecific_direct(_PTHREAD_TSD_SLOT_PTHREAD_QOS_CLASS);
			// doesn't extract `WQ_FLAG_THREAD_KEVENT` if we had it set, but that shouldn't matter
			// like i said before, the only case where we actually need these flags to be set here is when the thread is going to die immediately after creation
			me.flags = extract_wq_flags(prio);

			// Enqueue for future WQOPS_QUEUE_REQTHREADS
			TAILQ_INSERT_HEAD(&workq_parked_head, &me, entries);

			// Decrease the amount of running threads
			wq_slot_give(&workq_sem, &workq_all_sem);
			if (wq_flags_constrained(run_flags))
				wq_slot_give(&workq_constrained_sem, &workq_constrained_all_sem);

			os_unfair_lock_unlock(&workq_parked_lock);
			wq_drain(); // false: then this thread is not parked any more, but has a run itself

			// Wait until someone calls WQOPS_QUEUE_REQTHREADS
			// and wakes us up
			// (x86Sim note: keep the idle timeout. Each reuse leaks a stack frame cycle,
			// see FINDINGS; exiting idle threads is what keeps that bounded.)
			if (!sem_down(&me.sem, 15))
			{
				// Make sure we haven't just been woken up before locking the queue
				// and remove us from the queue if not.
				os_unfair_lock_lock(&workq_parked_lock);
	
				if (me.sem > 0)
				{
					os_unfair_lock_unlock(&workq_parked_lock);
					goto wakeup;
				}

				TAILQ_REMOVE(&workq_parked_head, &me, entries);

				os_unfair_lock_unlock(&workq_parked_lock);

				terminating = true;

				// resume the thread; it'll call `_pthread_wqthread_exit` and kill itself
				goto resume_thread;
			}

wakeup: // we actually want to go back into the thread to do work
			// __simple_printf("Thread %d woken up, prio=%d\n", thread_self, me.flags & WQ_FLAG_THREAD_PRIOMASK);

resume_thread: // we want the thread to resume, but it might be just to die
			// reset stack and call entry point again with WQ_FLAG_THREAD_REUSE
			thread_self = _pthread_getspecific_direct(_PTHREAD_TSD_SLOT_MACH_THREAD_SELF);
			dthread = _pthread_getspecific_direct(_PTHREAD_TSD_SLOT_PTHREAD_SELF);

			// x86Sim: re-enter on the thread's entry stack (not this deep one)
			wqueue_entry_point_asm_jump_entry_stack(dthread, thread_self, dthread->stackbottom, 
				(!terminating && me.event) ? me.event->events : NULL, 
				me.flags | WQ_FLAG_THREAD_REUSE,
				terminating ? WORKQ_EXIT_THREAD_NKEVENT : (me.event ? me.event->nevents : 0)
			);
			
			__builtin_unreachable();

			return 0;
		}
		case WQOPS_SET_EVENT_MANAGER_PRIORITY:
		case WQOPS_QUEUE_NEWSPISUPP:
			return 0;
		case WQOPS_QUEUE_REQTHREAD_FOR_KEVENT:
		{
			wq_event = (struct wq_kevent_data*) item;
			affinity = 1;
		}
		case WQOPS_QUEUE_REQTHREADS2: // with prop bucket
		case WQOPS_QUEUE_REQTHREADS:
		{
			// affinity contains thread count

			int i, flags = extract_wq_flags(prio);

			// x86Sim: REQTHREADS2 asks for cooperative pool threads (XNU's workq_reqthreads(..., cooperative =
			// true)): their upcall carries WQ_FLAG_THREAD_COOPERATIVE, so libpthread hands libdispatch a priority
			// with _PTHREAD_PRIORITY_COOPERATIVE_FLAG and the worker drains the cooperative root queue. Without
			// it the worker drained the plain root queue of that QoS, and work on the cooperative queues (every
			// Swift concurrency job on the global executor: Task.detached, async let, continuations resumed off
			// the main actor) never ran: WebKit's BrowserEngineKit process launches never completed.
			if (options == WQOPS_QUEUE_REQTHREADS2 && wq_event == NULL)
				flags = (flags & ~WQ_FLAG_THREAD_OVERCOMMIT) | WQ_FLAG_THREAD_COOPERATIVE;

			if (wq_event != NULL)
				flags |= WQ_FLAG_THREAD_KEVENT;
			if (wq_event != NULL && wq_event->workloop)
				flags |= WQ_FLAG_THREAD_WORKLOOP;
			
			// __simple_printf("Thread requested with prio %d\n", prio & WQ_FLAG_THREAD_PRIOMASK);

			// x86Sim: one event manager thread at a time (as XNU)
			if ((flags & WQ_FLAG_THREAD_EVENT_MANAGER) && !wq_mgr_claim(wq_event))
				return 0;
			wq_spawn(flags, wq_event, affinity);
			return 0;
		}
		case WQOPS_SETUP_DISPATCH: {
			// TODO: actually do something with the info passed in
			// XNU just tacks it onto the process its called for and uses it later when someone asks for it

			/*
			struct workq_dispatch_config cfg = {0};

			// `affinity` contains the size of the config structure passed in
			memcpy(&cfg, item, (affinity < sizeof(struct workq_dispatch_config)) ? affinity : sizeof(struct workq_dispatch_config));
			*/

			return 0;
		} break;
		default:
			return -ENOTSUP;
	}
#else
	return -ENOSYS;
#endif
}

// x86Sim: a counting semaphore that cannot lose a post. The old one stored -1 after
// decrementing (and 1 after incrementing), so a post that landed between a waiter's
// decrement and its store was overwritten and the waiter slept on. A parked workqueue
// thread then missed its WQOPS_QUEUE_REQTHREADS wakeup: the request was dropped and the
// queue it was for (e.g. launchd_sim's after "uncorking domain") ran only when some later
// event poked the workqueue again. It also took EINTR/EAGAIN from the futex as a post or
// a timeout. Now the value is never negative, waiters sleep while it is 0, and only
// ETIMEDOUT ends a wait without taking a post.
int sem_down(int* sem, int timeout)
{
	struct timespec ts = { timeout, 0 };

	for (;;)
	{
		int v = __atomic_load_n(sem, __ATOMIC_ACQUIRE);
		while (v > 0)
		{
			if (__atomic_compare_exchange_n(sem, &v, v - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
				return 1;
		}

		int r = __linux_futex_reterr(sem, FUTEX_WAIT, v, (timeout != -1) ? &ts : NULL, 0, 0);
		if (r == -ETIMEDOUT)
		{
			v = __atomic_load_n(sem, __ATOMIC_ACQUIRE);
			while (v > 0)
			{
				if (__atomic_compare_exchange_n(sem, &v, v - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
					return 1;
			}
			return 0;
		}
	}
}

void sem_up(int* sem)
{
	__atomic_add_fetch(sem, 1, __ATOMIC_RELEASE);
	__linux_futex_reterr(sem, FUTEX_WAKE, 1, NULL, 0, 0);
}

#define __PTHREAD_PRIORITY_CBIT_USER_INTERACTIVE 0x20
#define __PTHREAD_PRIORITY_CBIT_USER_INITIATED 0x10
#define __PTHREAD_PRIORITY_CBIT_DEFAULT 0x8
#define __PTHREAD_PRIORITY_CBIT_UTILITY 0x4
#define __PTHREAD_PRIORITY_CBIT_BACKGROUND 0x2
#define __PTHREAD_PRIORITY_CBIT_MAINTENANCE 0x1
#define __PTHREAD_PRIORITY_CBIT_UNSPECIFIED 0x0

#define QOS_CLASS_USER_INTERACTIVE 0x21
#define QOS_CLASS_USER_INITIATED 0x19
#define QOS_CLASS_DEFAULT 0x15
#define QOS_CLASS_UTILITY 0x11
#define QOS_CLASS_BACKGROUND 0x09
#define QOS_CLASS_MAINTENANCE 0x05
#define QOS_CLASS_UNSPECIFIED 0x0

static int priority_to_class(int prio)
{
	int dec_prio = (prio & 0xff00) >> 8;
	switch (dec_prio)
	{
		case __PTHREAD_PRIORITY_CBIT_USER_INTERACTIVE:
			return __PTHREAD_PRIORITY_CBIT_MAINTENANCE;
		case __PTHREAD_PRIORITY_CBIT_USER_INITIATED:
			return QOS_CLASS_USER_INITIATED;
		case __PTHREAD_PRIORITY_CBIT_DEFAULT:
			return QOS_CLASS_DEFAULT;
		case __PTHREAD_PRIORITY_CBIT_UTILITY:
			return QOS_CLASS_UTILITY;
		case __PTHREAD_PRIORITY_CBIT_BACKGROUND:
			return QOS_CLASS_BACKGROUND;
		case __PTHREAD_PRIORITY_CBIT_MAINTENANCE:
			return QOS_CLASS_MAINTENANCE;
		default:
			return QOS_CLASS_UNSPECIFIED;
	}
}
