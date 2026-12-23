"""dispatch_sync with many waiting threads must neither end the process nor stall it.

A thread that waits for a serial queue takes an entry in kevent_qos.c's table of
waiters. There were 64 for the whole process; the 65th thread got ENOMEM, which
libdispatch answers with a trap. A waiting workqueue thread also gives up its slot
in workq_kernreturn.c, so that the queue it waits for can still get a thread.

The tests compile both from the emulation source, with real threads and futexes, and
run a small serial queue on them; Darling is not started. Workers start, return, park
and start again through the real workq_kernreturn; what libpthread does in between is
the harness's.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
EMU = ROOT / 'darling/src/libsystem_kernel/emulation'
KEVENT = EMU / 'src/xnu_syscall/bsd/impl/kqueue/kevent_qos.c'
WORKQ = EMU / 'src/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.c'
HEADER = EMU / 'include/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.h'


def part(source, first, last):
    start = source.index(first)
    return source[start:source.index(last, start)]


def emulation():
    workq, kevent = WORKQ.read_text(), KEVENT.read_text()
    return '\n'.join([
        part(HEADER.read_text(), '#define WQOPS_', '#endif // WORKQ'),
        *(l for l in workq.splitlines() if l.startswith(('#define WQ_', '#define WQOPS_', '#define WORKQ_'))),
        part(workq, 'static int workq_sem = ', 'struct timespec\n{'),
        part(workq, '// x86Sim: kevent batches handed to workqueue threads', 'static void rpc_guard('),
        # an idle worker ends after 15 s: a test has it end sooner
        part(workq, 'static int extract_wq_flags(', '#define __PTHREAD_PRIORITY_CBIT_USER_INTERACTIVE').replace(
            'sem_down(&me.sem, 15)', 'sem_down(&me.sem, idle_seconds)'),
        *(l for l in kevent.splitlines() if l.startswith('#define WQ_KEVENT_')),
        part(kevent, 'void kevent_64_to_qos(const struct kevent64_s* ev64, struct kevent_qos_s *ev)\n', '#ifndef VARIANT_DYLD'),
        part(kevent, '// Takes the event out of those that wait', '// Apply a changelist to the workq kqueue'),
        part(kevent, 'struct wq_batch_slot\n', 'extern void sigexc_setup2(void);'),
        part(kevent, '#define WL_EVENTS ', 'static int wl_log_fd'),
        part(kevent, 'static struct workloop* wl_get_locked(', '#else\nlong sys_kevent_id('),
        part(kevent, 'static void* wq_kevent_manager(void* unused)\n', '#endif\n'),
    ])


HARNESS = r'''
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define EV_ADD 0x0001
#define EV_DELETE 0x0002
#define EV_ENABLE 0x0004
#define EV_DISABLE 0x0008
#define EV_ONESHOT 0x0010
#define EV_RECEIPT 0x0040
#define EV_VANISHED 0x0200
#define EV_ERROR 0x4000
#define NOTE_WL_THREAD_REQUEST 0x00000001
#define NOTE_WL_SYNC_WAIT 0x00000004
#define NOTE_WL_SYNC_WAKE 0x00000008
#define NOTE_WL_COMMANDS_MASK 0x0000000f
#define NOTE_WL_UPDATE_QOS 0x00000010
#define NOTE_WL_END_OWNERSHIP 0x00000020
#define NOTE_WL_DISCOVER_OWNER 0x00000080
#define NOTE_WL_IGNORE_ESTALE 0x00000100
#define EV_EXTIDX_WL_ADDR 1
#define EV_EXTIDX_WL_MASK 2
#define EV_EXTIDX_WL_VALUE 3
#define EV_UDATA_SPECIFIC 0x0100
#define EVFILT_READ (-1)
#define EVFILT_TIMER (-7)
#define EVFILT_MACHPORT (-8)
#define EVFILT_WORKLOOP (-17)
#define KEVENT_FLAG_STACK_DATA 0x08
#define KEVENT_FLAG_PARKING 0x10
#define KEVENT_FLAG_ERROR_EVENTS 0x20
#define KEVENT_FLAG_WORKLOOP 0x400
#define _PTHREAD_PRIORITY_OVERCOMMIT_FLAG 0x80000000u
#define _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG 0x02000000u
#define _PTHREAD_PRIORITY_COOPERATIVE_FLAG 0x08000000u
#define _pthread_priority_thread_qos(priority) ((priority) >> 8 & 7)
#define PTHREAD_PRIORITY_EVENT_MANAGER_FLAG 0x02000000

struct kevent_qos_s { uint64_t ident; int16_t filter; uint16_t flags; int32_t qos; uint64_t udata;
	uint32_t fflags, xflags; int64_t data; uint64_t ext[4]; };
struct kevent64_s { uint64_t ident; int16_t filter; uint16_t flags; uint32_t fflags; int64_t data; uint64_t udata, ext[2]; };

typedef pthread_mutex_t libsimple_lock_t;
#define LIBSIMPLE_LOCK_INITIALIZER PTHREAD_MUTEX_INITIALIZER
#define libsimple_lock_lock pthread_mutex_lock
#define libsimple_lock_unlock pthread_mutex_unlock
typedef pthread_mutex_t os_unfair_lock;
#define OS_UNFAIR_LOCK_INIT PTHREAD_MUTEX_INITIALIZER
#define os_unfair_lock_lock pthread_mutex_lock
#define os_unfair_lock_unlock pthread_mutex_unlock

typedef struct { void* stackbottom; } *dthread_t;
enum { __PTK_DARLING_WQ_ENTRY_SP, __PTK_DARLING_WQ_FLAGS, _PTHREAD_TSD_SLOT_PTHREAD_SELF,
	_PTHREAD_TSD_SLOT_PTHREAD_QOS_CLASS, _PTHREAD_TSD_SLOT_MACH_THREAD_SELF, SLOTS };
static __thread uintptr_t tsd[SLOTS];
#define _pthread_getspecific_direct(slot) tsd[slot]
#define _pthread_setspecific_direct(slot, value) (tsd[slot] = (uintptr_t) (value))
static __thread uint32_t my_name;
static uint32_t wl_port_mask(uint64_t name) { return (uint32_t) name & ~3u; }
static uint32_t wl_self(void) { return my_name; }

static int __linux_futex_reterr(int* a, int op, int v, struct timespec* t, int x, int y)
{
	return syscall(SYS_futex, a, op, v, t, x, y) < 0 ? -errno : 0;
}
static int complaints; /* what the emulation prints */
static void __simple_printf(const char* format, ...)
{
	va_list list;
	va_start(list, format);
	if (!__atomic_fetch_add(&complaints, 1, __ATOMIC_ACQ_REL))
		vfprintf(stderr, format, list);
	va_end(list);
}
#define wq_dbg_line(...) ((void) 0)
#define WLTRACE(...) ((void) 0)
#define WLLOG(...) ((void) 0)
#define WQDBG(...) ((void) 0)
#define is_sync_ipc(change) false
/* The sources of events, by ident. One that is deleted is freed in libdispatch: no worker may get its event any more */
#define SOURCES 64
static bool deleted[SOURCES];
static void wq_mark_last(struct kevent_qos_s* events, int n) {}
static bool wq_knote_live(const struct kevent_qos_s* event)
{
	return event->ident < SOURCES && !__atomic_load_n(&deleted[event->ident], __ATOMIC_ACQUIRE);
}
static int wq_apply_changes(const struct kevent_qos_s* changes, int n, struct kevent64_s* results, uint64_t workloop)
{
	for (int i = 0; i < n; i++)
		if (changes[i].flags & EV_DELETE)
			__atomic_store_n(&deleted[changes[i].ident], true, __ATOMIC_RELEASE);
	return 0;
}
#define darling_foreign_libsystem() true
#define libsimple_once(...) ((void) 0)
bool darling_x86sim_arm64;
static int idle_seconds = 15;
/* The workq kqueue: one timer, and events of sources, each read alone. An event's udata is its queue */
static int default_kq = 3;
static long sys_kevent64(int kq, const struct kevent64_s* changes, int nchanges, struct kevent64_s* events, int nevents,
	unsigned int flags, const struct timespec* timeout);
static uint32_t wq_qos_lookup(struct kevent_qos_s* event, uint64_t* workloop) { *workloop = event->udata; return 0; }
static void sigexc_setup2(void) { }
static void* darling_foreign_hook(const char* name) { return !strcmp(name, "pthread_create") ? pthread_create : NULL; }
#define wq_dbg_event(...) ((void) 0)
struct wq_kevent_data;
static void wl_returned(struct wq_kevent_data* data);
long sys_kevent_id(unsigned long long id, const struct kevent_qos_s* changelist, int nchanges, struct kevent_qos_s* eventlist,
	int nevents, void* data_out, unsigned long* data_available, unsigned int flags);
static void* start_thread(struct kevent_qos_s* events, int flags, int nevents);
#define __darling_thread_create(stack, size, entry, a, events, flags, nevents, callbacks, b) start_thread(events, flags, nevents)
static _Noreturn void start_again(struct kevent_qos_s* events, int flags, int nevents);
#define wqueue_entry_point_asm_jump_entry_stack(self, port, stack, events, flags, nevents) start_again(events, flags, nevents)

@SOURCE@

/* What libdispatch does with it: a serial queue whose waiters and blocks take turns, and a global queue. */
#define QUEUE 0x100000
struct turn { uint32_t name; bool block, waited; struct turn* next; };
static pthread_mutex_t q_lock = PTHREAD_MUTEX_INITIALIZER;
static struct turn *q_first, **q_last = &q_first;
static bool q_busy;
static int errors, synced, blocks_run, waiting, workers, constrained, most_workers, most_constrained, names = 0x1000;
static int created, ended, seen[SOURCES];

static struct kevent_qos_s knote(uint64_t ident, int flags, uint32_t fflags)
{
	return (struct kevent_qos_s) { .ident = ident, .filter = EVFILT_WORKLOOP, .flags = flags, .fflags = fflags };
}

static int change(uint64_t id, uint64_t ident, int flags, uint32_t fflags)
{
	struct kevent_qos_s ch = knote(ident, flags, fflags), error;
	int n = sys_kevent_id(id, &ch, 1, &error, 1, NULL, NULL, KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_ERROR_EVENTS);
	int err = n < 0 ? -n : n ? error.data : 0;
	if (err) {
		if (!__atomic_fetch_add(&errors, 1, __ATOMIC_ACQ_REL))
			fprintf(stderr, "refused: errno %d\n", err);
	}
	return err;
}

/* The owner is done: the next in line gets the queue, a waiting thread directly, a block through a new worker. */
static bool next_in_line(struct kevent_qos_s* ch)
{
	pthread_mutex_lock(&q_lock);
	struct turn* t = q_first;
	if (t == NULL)
		q_busy = false;
	else if ((q_first = t->next) == NULL)
		q_last = &q_first;
	pthread_mutex_unlock(&q_lock);
	if (t == NULL)
		return false;
	*ch = t->block ? knote(0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST) : knote(t->name, EV_ADD | EV_ENABLE, NOTE_WL_SYNC_WAKE);
	if (t->block)
		free(t);
	return true;
}

static void hand_over(void)
{
	struct kevent_qos_s ch;
	if (next_in_line(&ch))
		change(QUEUE, ch.ident, ch.flags, ch.fflags);
}

static bool line_up(struct turn* t)
{
	pthread_mutex_lock(&q_lock);
	bool mine = !q_busy;
	q_busy = true;
	if (!mine) {
		t->next = NULL;
		*q_last = t;
		q_last = &t->next;
	}
	pthread_mutex_unlock(&q_lock);
	return mine;
}

static bool sync_on_queue(void)
{
	struct turn me = { .name = my_name };
	if (!line_up(&me)) {
		me.waited = true;
		__atomic_add_fetch(&waiting, 1, __ATOMIC_ACQ_REL);
		if (change(QUEUE, my_name, EV_ADD | EV_ENABLE, NOTE_WL_SYNC_WAIT))
			return false; /* the app would be gone here */
		__atomic_sub_fetch(&waiting, 1, __ATOMIC_ACQ_REL);
	}
	__atomic_add_fetch(&synced, 1, __ATOMIC_ACQ_REL);
	hand_over();
	if (me.waited) /* as in libdispatch, only now */
		change(QUEUE, my_name, EV_DELETE, NOTE_WL_SYNC_WAKE);
	return true;
}

static void async_on_queue(void)
{
	struct turn* t = calloc(1, sizeof(*t));
	t->block = true;
	if (line_up(t))
		abort(); /* the tests hold the queue */
}

/* Threads: plain ones, and workers as XNU's workqueue starts them */
static void grow(int* count, int* most)
{
	int now = __atomic_add_fetch(count, 1, __ATOMIC_ACQ_REL), old = __atomic_load_n(most, __ATOMIC_ACQUIRE);
	while (now > old && !__atomic_compare_exchange_n(most, &old, now, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
}

static void* detached(void* (*body)(void*), void* arg)
{
	pthread_t t;
	pthread_attr_t a;
	pthread_attr_init(&a);
	pthread_attr_setstacksize(&a, 128 << 10);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
	if (pthread_create(&t, &a, body, arg)) {
		perror("pthread_create");
		exit(3);
	}
	return NULL;
}

static void (*item_does)(void); /* instead of waiting for the queue */
static int items, item_flags, needed_ran; /* blocks on the global queue */
static bool need, hold; /* hold: a serial queue's block runs until go_on */
static int go_on, go_item;
static bool hold_item; /* the same for the global queue's */
struct start { struct kevent_qos_s* events; int flags, nevents; };
static __thread struct start run;
static __thread jmp_buf entry;

static char order[16]; /* the runs, when only one slot is free */
static int order_n = -1;
static char kind(void)
{
	if (run.flags & WQ_FLAG_THREAD_EVENT_MANAGER)
		return 'M';
	if (run.events != NULL)
		return 'e';
	if (run.flags & WQ_FLAG_THREAD_OVERCOMMIT)
		return 'o';
	return ((run.flags & 7) == 5 ? 'H' : 'L') + (run.flags & WQ_FLAG_THREAD_COOPERATIVE ? 'a' - 'A' : 0);
}

/* One run of a worker, as libpthread and libdispatch do it. It ends in the kernel. */
static void* worker_runs(void)
{
	const bool counts = wq_flags_constrained(run.flags);
	const int at = __atomic_load_n(&order_n, __ATOMIC_ACQUIRE);
	if (at >= 0) {
		order[at & 15] = kind();
		__atomic_store_n(&order_n, at + 1, __ATOMIC_RELEASE);
	}
	grow(&workers, &most_workers);
	if (counts)
		grow(&constrained, &most_constrained);
	if (run.events != NULL) {
		const bool workloop = run.flags & WQ_FLAG_THREAD_WORKLOOP;
		const uint64_t id = workloop ? ((uint64_t*) run.events)[-1] : 0;
		int changes = 0;
		bool block = false;
		for (int i = 0; i < run.nevents; i++) {
			if (run.events[i].filter == EVFILT_WORKLOOP)
				block = true;
			else
				__atomic_add_fetch(&seen[run.events[i].ident], 1, __ATOMIC_ACQ_REL);
		}
		if (!block) {
			__atomic_sub_fetch(&workers, 1, __ATOMIC_ACQ_REL);
			sys_workq_kernreturn(workloop ? WQOPS_THREAD_WORKLOOP_RETURN : WQOPS_THREAD_KEVENT_RETURN, run.events, 0, 0);
		}
		__atomic_add_fetch(&blocks_run, 1, __ATOMIC_ACQ_REL);
		if (__atomic_load_n(&hold, __ATOMIC_ACQUIRE))
			sem_down(&go_on, -1);
		change(id, 0, EV_DELETE, NOTE_WL_THREAD_REQUEST);
		if (id == QUEUE)
			changes = next_in_line(&run.events[0]); /* goes back with the thread */
		__atomic_sub_fetch(&workers, 1, __ATOMIC_ACQ_REL);
		sys_workq_kernreturn(WQOPS_THREAD_WORKLOOP_RETURN, run.events, changes, 0);
	} else {
		int left;
		/* A worker of a global queue takes its next block, too; a serial queue's ends */
		for (int turn = 0; (turn == 0 || counts) && (left = __atomic_fetch_sub(&items, 1, __ATOMIC_ACQ_REL)) > 0; turn++) {
			if (left > 1 && turn == 0)
				wq_spawn(item_flags, NULL, 1); /* as the root queue asks for one more while blocks are left */
			if (hold_item)
				sem_down(&go_item, -1);
			if (left == 1 && __atomic_load_n(&need, __ATOMIC_ACQUIRE))
				__atomic_store_n(&needed_ran, 1, __ATOMIC_RELEASE);
			else if (__atomic_load_n(&item_does, __ATOMIC_ACQUIRE))
				__atomic_load_n(&item_does, __ATOMIC_ACQUIRE)();
			else if (!sync_on_queue())
				return NULL;
		}
		if (counts)
			__atomic_sub_fetch(&constrained, 1, __ATOMIC_ACQ_REL);
		__atomic_sub_fetch(&workers, 1, __ATOMIC_ACQ_REL);
		sys_workq_kernreturn(WQOPS_THREAD_RETURN, NULL, 0, 0);
	}
	abort();
}

static void* worker(void* arg)
{
	static int self[4];
	run = *(struct start*) arg;
	free(arg);
	tsd[__PTK_DARLING_WQ_ENTRY_SP] = 1;
	tsd[_PTHREAD_TSD_SLOT_PTHREAD_SELF] = (uintptr_t) self;
	my_name = __atomic_add_fetch(&names, 4, __ATOMIC_ACQ_REL);
	setjmp(entry); /* a worker that is used again comes back here */
	tsd[__PTK_DARLING_WQ_FLAGS] = run.flags;
	if (run.nevents != WORKQ_EXIT_THREAD_NKEVENT)
		return worker_runs();
	__atomic_add_fetch(&ended, 1, __ATOMIC_ACQ_REL);
	return NULL;
}

static int no_threads; /* so many can't be created */
static void (*before_failure)(void);
static void* start_thread(struct kevent_qos_s* events, int flags, int nevents)
{
	if (__atomic_load_n(&no_threads, __ATOMIC_ACQUIRE) > 0) {
		__atomic_sub_fetch(&no_threads, 1, __ATOMIC_ACQ_REL);
		if (before_failure)
			before_failure();
		return NULL;
	}
	struct start* s = malloc(sizeof(*s));
	*s = (struct start) { events, flags, nevents };
	__atomic_add_fetch(&created, 1, __ATOMIC_ACQ_REL);
	detached(worker, s);
	return s;
}

static _Noreturn void start_again(struct kevent_qos_s* events, int flags, int nevents)
{
	run = (struct start) { events, flags, nevents };
	longjmp(entry, 1);
}

static void* plain(void* arg)
{
	(void) arg;
	my_name = __atomic_add_fetch(&names, 4, __ATOMIC_ACQ_REL);
	sync_on_queue();
	return NULL;
}

static bool wait_for(int* value, int wanted)
{
	for (int i = 0; i < 40000 && !__atomic_load_n(&errors, __ATOMIC_ACQUIRE); i++) {
		int now = __atomic_load_n(value, __ATOMIC_ACQUIRE);
		if (wanted ? now >= wanted : now == 0)
			return true;
		usleep(500);
	}
	return false;
}

static int entries(void)
{
	int n = 0;
	libsimple_lock_lock(&wl_lock);
	for (int i = 0; i < WL_WAITERS; i++)
		n += wl_waiters[i].used;
	libsimple_lock_unlock(&wl_lock);
	return n;
}

static int in_flight(void)
{
	int n = 0;
	libsimple_lock_lock(&wq_events_inflight_lock);
	for (int i = 0; i < WQ_MAX_INFLIGHT; i++)
		n += wq_events_inflight[i] != NULL;
	libsimple_lock_unlock(&wq_events_inflight_lock);
	return n;
}

static int parked(void)
{
	struct parked_thread* t;
	int n = 0;
	os_unfair_lock_lock(&workq_parked_lock);
	TAILQ_FOREACH(t, &workq_parked_head, entries)
		n++;
	os_unfair_lock_unlock(&workq_parked_lock);
	return n;
}

static int done(const char* what, bool ok)
{
	if (ok && complaints)
		what = "the emulation complained", ok = false;
	printf("%s; %d synced, %d blocks, %d refused, %d entries left; at most %d workers, %d constrained; %d created, %d parked; "
		"slots %d and %d; %d batches with threads\n",
		ok ? "ok" : what, synced, blocks_run, errors, entries(), most_workers, most_constrained, created, parked(),
		__atomic_load_n(&workq_sem, __ATOMIC_ACQUIRE), __atomic_load_n(&workq_constrained_sem, __ATOMIC_ACQUIRE), in_flight());
	fflush(stdout);
	_exit(!ok);
}

/* The workers are back: all parked, every slot free, and no batch is with one */
static bool all_back(int limit, int limit_constrained)
{
	for (int i = 0; i < 20000; i++) {
		if (parked() + __atomic_load_n(&ended, __ATOMIC_ACQUIRE) == __atomic_load_n(&created, __ATOMIC_ACQUIRE)
				&& __atomic_load_n(&workq_sem, __ATOMIC_ACQUIRE) == limit
				&& __atomic_load_n(&workq_constrained_sem, __ATOMIC_ACQUIRE) == limit_constrained)
			return in_flight() == 0;
		usleep(500);
	}
	return false;
}

/* The first in line is one whose entry has no place in the table yet; nobody leaves the table before it is woken */
static bool first_has_no_place(int places)
{
	struct turn **at, *t;
	bool found = false;
	for (int i = 0; i < 20000 && entries() < places; i++)
		usleep(500);
	pthread_mutex_lock(&q_lock);
	libsimple_lock_lock(&wl_lock);
	for (at = &q_first; (t = *at) != NULL && !found; at = found ? at : &t->next) {
		found = true;
		for (int i = 0; i < WL_WAITERS; i++)
			found &= !wl_waiters[i].used || wl_waiters[i].ident != t->name;
		if (found) {
			if ((*at = t->next) == NULL)
				q_last = at;
			t->next = q_first;
			q_first = t;
		}
	}
	libsimple_lock_unlock(&wl_lock);
	pthread_mutex_unlock(&q_lock);
	return found;
}

/* N plain threads wait for a queue at once */
#ifndef WL_WAKES
#define WL_WAKES 0
#endif
static int threads(int n)
{
	const int places = WL_WAITERS - WL_WAKES;
	q_busy = true;
	for (int i = 0; i < n; i++)
		detached(plain, NULL);
	if (!wait_for(&waiting, n))
		return done("not all threads could wait", false);
	if (n > WL_WAITERS && !first_has_no_place(places))
		return done("every thread has a place", false);
	hand_over();
	if (!wait_for(&synced, n) || !wait_for(&waiting, 0))
		return done("not all threads were woken", false);
	for (int i = 0; i < 4000 && entries(); i++)
		usleep(500);
	return done("entries were left", entries() == 0);
}

/* N blocks on a global queue (constrained workers) or on serial queues of their own (overcommit) wait for a queue. WAIT
 * of them get a thread; behind the tenth waiter there is a block, which needs one more. NEED: the queue's owner first
 * waits for another block of the global queue. ASKS: it adds a block, for which there is no slot, and must not be held. */
static int pool(int n, int flags, int wait, const char* extra)
{
	const bool needs = !strcmp(extra, "needs");
	int limit, limit_constrained;
	q_busy = true;
	wq_cap_init();
	limit = workq_sem, limit_constrained = workq_constrained_sem;
	need = needs;
	items = n + needs, item_flags = flags;
	wq_spawn(flags, NULL, 1);
	if (!wait_for(&waiting, wait < 10 ? wait : 10))
		return done("no waiters", false);
	async_on_queue();
	if (!wait_for(&waiting, wait))
		return done("not as many threads wait as should", false);
	if (needs && !wait_for(&needed_ran, 1))
		return done("the block the owner waits for got no thread", false);
	if (!strcmp(extra, "asks")) {
		__atomic_add_fetch(&items, 1, __ATOMIC_ACQ_REL);
		wq_spawn(flags, NULL, 1);
		n++;
	}
	hand_over();
	if (!wait_for(&synced, n) || !wait_for(&blocks_run, 1) || !wait_for(&workers, 0))
		return done("stalled", false);
	return done("slots or entries were not given back", all_back(limit, limit_constrained) && entries() == 0);
}

/* N serial queues have a block at the same time, each from a thread of its own; as many as there are slots run at once.
 * Then the same queues again, on the same workers, then other queues. */
static int asked, one_asks;
static void* asker(void* id)
{
	__atomic_add_fetch(&asked, 1, __ATOMIC_ACQ_REL);
	change((uintptr_t) id, 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
	return NULL;
}
static int queues(int n, int idle)
{
	const int at_once = n < WQ_MAX_THREADS ? n : WQ_MAX_THREADS;
	hold = true;
	if (idle)
		idle_seconds = idle;
	for (int round = 0; round < 3; round++) {
		blocks_run = asked = 0;
		for (int i = 0; i < n && !errors; i++) {
			void* id = (void*) (uintptr_t) (QUEUE + 64 * (1 + i + (round == 2) * n));
			if (one_asks)
				asker(id);
			else
				detached(asker, id);
		}
		if (!wait_for(&asked, n) || !wait_for(&blocks_run, at_once))
			return done("not every queue's block runs", false);
		usleep(200000); /* so that those without a slot have asked */
		if (!idle && created > at_once)
			return done("parked workers were not used again", false);
		for (int i = 0; i < n; i++)
			sem_up(&go_on);
		if (!wait_for(&blocks_run, n) || !wait_for(&workers, 0) || !all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED) || blocks_run != n)
			return done("stalled", false);
		if (idle && !wait_for(&ended, created))
			return done("idle workers did not end", false);
	}
	change(QUEUE, 0, EV_DELETE, NOTE_WL_THREAD_REQUEST);
	return done("queues that are idle are still searched", wl_table_end == 1);
}

/* While every slot is taken, events come and sources are deleted. What is left is delivered once, the rest never. */
static struct kevent_qos_s event(uint64_t ident)
{
	return (struct kevent_qos_s) { .ident = ident, .filter = EVFILT_READ, .flags = EV_ADD };
}
static void post(uint64_t queue, uint64_t ident)
{
	struct kevent_qos_s ev = event(ident);
	if (queue)
		wl_post_event(queue, &ev);
	else
		wq_deliver(&ev, 1, WQ_KEVENT_PRIORITY);
}
static void delete_source(uint64_t queue, uint64_t ident)
{
	struct kevent_qos_s ch = event(ident);
	ch.flags = EV_DELETE;
	sys_kevent_id(queue, &ch, 1, NULL, 0, NULL, NULL, KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_ERROR_EVENTS);
}
static bool every_slot_taken(void)
{
	const int taken = __atomic_load_n(&workers, __ATOMIC_ACQUIRE);
	__atomic_store_n(&hold, true, __ATOMIC_RELEASE);
	for (int i = 0; i < WQ_MAX_THREADS; i++)
		change(QUEUE + 64 * (1 + i), 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
	return wait_for(&blocks_run, WQ_MAX_THREADS - taken);
}
static bool every_slot_free(void)
{
	__atomic_store_n(&hold, false, __ATOMIC_RELEASE);
	for (int i = 0; i < WQ_MAX_THREADS; i++)
		sem_up(&go_on);
	return all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED);
}
static int sources(const char* where)
{
	const uint64_t queue = !strcmp(where, "queue") ? QUEUE : 0, other = QUEUE - 64;
	struct kevent_qos_s two[] = { event(2), event(3) };
	int used = 0;
	if (!every_slot_taken())
		return done("not every slot is taken", false);
	post(queue, 1);
	if (queue) {
		post(other, 2), post(other, 3);
		change(QUEUE + 32, 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
		change(QUEUE + 32, 0, EV_DELETE, NOTE_WL_THREAD_REQUEST);
	} else
		wq_deliver(two, 2, WQ_KEVENT_PRIORITY);
	delete_source(queue, 1);
	delete_source(other, 2);
	if (!every_slot_free())
		return done("stalled", false);
	if (seen[1] || seen[2])
		return done("a worker got the event of a deleted source", false);
	if (seen[3] != 1)
		return done("an event was not delivered once", false);
	if (blocks_run != WQ_MAX_THREADS)
		return done("a deleted request ran", false);
	for (int i = 1; i <= 100; i++) {
		post(queue, 4);
		if (!wait_for(&seen[4], i))
			return done("a later event was not delivered", false);
	}
	if (!all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED) || seen[4] != 100)
		return done("a later event was not delivered once", false);
	for (int i = 0; i < WQ_BATCH_SLOTS; i++)
		used += wq_batch_slots[i].used;
	return done("a batch was not given back", used == 0);
}

/* Every slot is taken; then one gets free, and the requests kept meanwhile run on it one after the other */
static int in_order(const char* wanted)
{
	struct kevent_qos_s ev = event(1);
	if (!every_slot_taken())
		return done("not every slot is taken", false);
	__atomic_store_n(&order_n, 0, __ATOMIC_RELEASE);
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREADS, NULL, 1, 2 << 8);
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREADS2, NULL, 1, 2 << 8);
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREADS, NULL, 1, 5 << 8);
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREADS2, NULL, 1, 5 << 8);
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREADS, NULL, 1, 2 << 8 | _PTHREAD_PRIORITY_OVERCOMMIT_FLAG);
	wq_deliver(&ev, 1, WQ_KEVENT_PRIORITY);
	wq_deliver(&ev, 1, PTHREAD_PRIORITY_EVENT_MANAGER_FLAG);
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREADS, NULL, 1, _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG);
	sem_up(&go_on);
	wait_for(&order_n, strlen(wanted));
	usleep(100000);
	fprintf(stderr, "order %s\n", order);
	return done("another order", !strcmp(order, wanted));
}

/* No thread can be created for a while: what was asked for runs later, once, and each slot is given back */
static void* posts(void* queue)
{
	post((uintptr_t) queue, 1);
	return NULL;
}
static int shortage(const char* where)
{
	if (!strcmp(where, "return")) {
		/* the worker that makes the request is the only one there ever is: it runs the request itself */
		__atomic_store_n(&hold, true, __ATOMIC_RELEASE);
		q_busy = true;
		for (int i = 0; i < 3; i++)
			async_on_queue();
		hand_over();
		if (!wait_for(&blocks_run, 1))
			return done("the block did not run", false);
		__atomic_store_n(&no_threads, 1000000, __ATOMIC_RELEASE);
		for (int i = 0; i < 3; i++)
			sem_up(&go_on);
		return done("the worker did not run the next blocks", wait_for(&blocks_run, 3)
			&& all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED) && blocks_run == 3);
	}
	if (!strcmp(where, "wait")) {
		/* a worker frees the last slot when it waits for a queue, whose next block needs it */
		q_busy = true, items = 1, hold_item = true;
		wq_spawn(WQ_FLAG_THREAD_OVERCOMMIT, NULL, 1);
		if (!wait_for(&workers, 1) || !every_slot_taken())
			return done("not every slot is taken", false);
		async_on_queue();
		hand_over(); /* the last of every_slot_taken's queues waits for a slot, then this block */
		__atomic_store_n(&no_threads, 1, __ATOMIC_RELEASE);
		sem_up(&go_item);
		if (!wait_for(&blocks_run, WQ_MAX_THREADS))
			return done("the slot of the waiting worker was not used", false);
		return done("stalled", every_slot_free() && synced == 1);
	}
	no_threads = 2;
	if (!strcmp(where, "pool")) {
		q_busy = true, items = 1;
		wq_spawn(0, NULL, 1);
		if (!wait_for(&waiting, 1))
			return done("the block did not run", false);
		hand_over();
		return done("slots were not given back", wait_for(&synced, 1) && all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED));
	}
	const uint64_t queue = !strcmp(where, "queue") ? QUEUE : 0;
	if (queue) {
		change(queue, 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
		if (!wait_for(&blocks_run, 1) || !all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED) || blocks_run != 1)
			return done("the queue's block did not run once", false);
	} else {
		post(queue, 2);
		if (!wait_for(&seen[2], 1) || !all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED) || seen[2] != 1)
			return done("the event was not delivered once", false);
	}
	/* and a source that is deleted meanwhile */
	idle_seconds = 0;
	post(queue, 3);
	if (!wait_for(&seen[3], 1) || !wait_for(&ended, created))
		return done("idle workers did not end", false);
	no_threads = 1;
	detached(posts, (void*) (uintptr_t) queue);
	if (!wait_for(&no_threads, 0))
		return done("no thread was asked for", false);
	usleep(100000);
	delete_source(queue, 1);
	usleep(1200000);
	return done("a worker got the event of a deleted source", !seen[1] && all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED));
}

/* The same, but there is an event manager's thread, which tries again: nobody else may be held, and every request runs,
 * also when nobody who asked, waits or returns can do that */
static pthread_mutex_t kq_lock = PTHREAD_MUTEX_INITIALIZER;
static struct kevent64_s kq_timer;
static uint64_t kq_due;
static int kq_ident, kq_first, kq_end, kq_queues; /* events to come: kq_first to kq_end */
static bool manager_sleeps;
static uint64_t now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000000000ull + t.tv_nsec;
}
static long sys_kevent64(int kq, const struct kevent64_s* changes, int nchanges, struct kevent64_s* events, int nevents,
	unsigned int flags, const struct timespec* timeout)
{
	for (int n = 0;; usleep(1000)) {
		pthread_mutex_lock(&kq_lock);
		if (nchanges == 1) {
			kq_timer = *changes;
			kq_due = now() + changes->data * 1000000;
			events[n] = *changes;
			events[n].flags |= EV_ERROR;
			events[n++].data = 0;
		} else if (timeout != NULL || !manager_sleeps) {
			if (kq_due && now() >= kq_due) {
				events[n++] = kq_timer;
				kq_due = 0;
			} else if (kq_first < kq_end) {
				events[n++] = (struct kevent64_s) { .ident = kq_ident ? kq_ident : 1 + kq_first, .filter = EVFILT_READ,
					.flags = EV_ADD, .udata = kq_queues ? QUEUE + 64 * (1 + kq_first) : 0 };
				__atomic_add_fetch(&kq_first, 1, __ATOMIC_ACQ_REL);
			}
		}
		pthread_mutex_unlock(&kq_lock);
		if (n || timeout)
			return n;
	}
}
static void kq_events(int n)
{
	pthread_mutex_lock(&kq_lock);
	kq_end += n;
	pthread_mutex_unlock(&kq_lock);
}
static int go_on_2;
static void asks_and_waits(void)
{
	__atomic_store_n(&no_threads, 1, __ATOMIC_RELEASE);
	change(QUEUE, 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
	wait_for(&blocks_run, 1);
}
static void only_waits(void)
{
	sem_down(&go_on_2, -1);
}
static void other_goes_idle(void)
{
	sem_up(&go_on_2);
	for (int i = 0; i < 20000 && parked() == 0; i++)
		usleep(500);
}
static void one_waits_one_asks(void)
{
	static int n;
	__atomic_fetch_add(&n, 1, __ATOMIC_ACQ_REL) ? asks_and_waits() : only_waits();
}
static bool a_worker(void (*does)(void))
{
	const int before = __atomic_load_n(&workers, __ATOMIC_ACQUIRE);
	__atomic_store_n(&item_does, does, __ATOMIC_RELEASE);
	__atomic_store_n(&items, 1, __ATOMIC_RELEASE);
	wq_spawn(WQ_FLAG_THREAD_OVERCOMMIT, NULL, 1);
	const bool runs = wait_for(&workers, before + 1);
	sem_up(&go_item); /* only now, so that this thread is not in wq_drain any more and can't help */
	return runs;
}
static int retries(const char* who)
{
	const int lasting = 1000000;
	hold_item = true;
	manager_sleeps = !strcmp(who, "reader");
	wq_start_manager(NULL);
	if (!strcmp(who, "worker")) { /* it asks for a block, then waits for it */
		a_worker(asks_and_waits);
		if (!wait_for(&blocks_run, 1))
			return done("the block did not run", false);
	} else if (!strcmp(who, "idle")) { /* another worker goes idle just before the creation fails */
		a_worker(one_waits_one_asks);
		before_failure = other_goes_idle;
		a_worker(one_waits_one_asks);
		if (!wait_for(&blocks_run, 1) || created != 2)
			return done("the idle worker did not run the block", false);
	} else if (!strcmp(who, "main")) { /* the only worker waits for what the main thread does after it asked */
		a_worker(only_waits);
		__atomic_store_n(&no_threads, lasting, __ATOMIC_RELEASE);
		change(QUEUE, 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
		sem_up(&go_on_2);
		if (!wait_for(&blocks_run, 1) || created != 1)
			return done("the block did not run on the only worker", false);
	} else if (!strcmp(who, "manager")) { /* the only worker waits for the second event to be read */
		a_worker(only_waits);
		__atomic_store_n(&no_threads, lasting, __ATOMIC_RELEASE);
		kq_events(2);
		if (!wait_for(&kq_first, 2))
			return done("the event manager's thread is held", false);
		sem_up(&go_on_2);
		if (!wait_for(&seen[1], 1) || !wait_for(&seen[2], 1) || created != 1)
			return done("an event was not delivered", false);
	} else if (!strcmp(who, "reader")) { /* another thread reads the timer's event */
		struct kevent_qos_s events[8];
		__atomic_store_n(&no_threads, 1, __ATOMIC_RELEASE);
		change(QUEUE, 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
		usleep(1100000);
		if (kevent_qos_workq_async(NULL, 0, events, 8, NULL, NULL, 0) != 0)
			return done("it got the timer's event", false);
		if (!wait_for(&blocks_run, 1))
			return done("the block did not run", false);
	} else { /* more events than there are places for batches or queues, before a thread can be created again */
		const int n = !strcmp(who, "batches") ? WQ_BATCH_SLOTS + 10 : WL_MAX + 10;
		kq_ident = 5, kq_queues = n > WL_MAX;
		__atomic_store_n(&no_threads, lasting, __ATOMIC_RELEASE);
		kq_events(n);
		if (!wait_for(&kq_first, n > WL_MAX ? WL_MAX : WQ_BATCH_SLOTS))
			return done("the event manager's thread is held", false);
		usleep(100000);
		__atomic_store_n(&no_threads, 0, __ATOMIC_RELEASE);
		if (!wait_for(&seen[5], n))
			return done("not every event was delivered", false);
	}
	return done("not all came back", all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED));
}

/* A thread owns a serial queue (dispatch_sync without waiting): no worker may run it until that thread ends it */
static int owned_change(uint32_t fflags, uint64_t value)
{
	static uint64_t state = 0x5000;
	struct kevent_qos_s ch = knote(0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST | fflags), error;
	ch.ext[EV_EXTIDX_WL_ADDR] = (uintptr_t) &state;
	ch.ext[EV_EXTIDX_WL_MASK] = ~0ull;
	ch.ext[EV_EXTIDX_WL_VALUE] = value;
	int n = sys_kevent_id(QUEUE, &ch, 1, &error, 1, NULL, NULL, KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_ERROR_EVENTS);
	return n < 0 ? -n : n ? error.data : 0;
}
static int owner(bool late)
{
	const int busy = late ? WQ_MAX_THREADS : 0;
	if (late && !every_slot_taken())
		return done("not every slot is taken", false);
	if (late) /* it waits for a slot when the thread gets the queue */
		change(QUEUE, 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
	if (owned_change(NOTE_WL_DISCOVER_OWNER, 0x5000))
		return done("the change was refused", false);
	post(QUEUE, 1);
	if (late && !every_slot_free())
		return done("stalled", false);
	if (owned_change(NOTE_WL_DISCOVER_OWNER, 0x6000) != ESTALE
			|| owned_change(NOTE_WL_DISCOVER_OWNER | NOTE_WL_IGNORE_ESTALE, 0x6000))
		return done("an old value was not told apart", false);
	my_name = 0x6000;
	owned_change(NOTE_WL_END_OWNERSHIP, 0x5000);
	usleep(100000);
	if (blocks_run != busy || seen[1] || workq_sem != WQ_MAX_THREADS)
		return done("a worker ran the queue of another thread", false);
	my_name = 0x5000;
	owned_change(NOTE_WL_END_OWNERSHIP, 0x5000);
	if (!wait_for(&blocks_run, busy + 1) || !all_back(WQ_MAX_THREADS, WQ_MAX_CONSTRAINED))
		return done("no worker ran the queue afterwards", false);
	return done("the queue did not run once", blocks_run == busy + 1 && seen[1] == 1);
}

/* Pairs: the wake comes before, during or after the wait; the waiter deletes the entry */
struct pair { int turn, back; uint32_t name; };
static int pairs_left, rounds = 300;
static void* pair_waits(void* arg)
{
	struct pair* p = arg;
	my_name = p->name;
	for (int i = 0; i < rounds; i++) {
		if (i % 3 == 1)
			usleep(30);
		if (change(QUEUE + 64 * (p->name % 5), p->name, EV_ADD, NOTE_WL_SYNC_WAIT))
			break;
		change(QUEUE + 64 * (p->name % 5), p->name, EV_DELETE, NOTE_WL_SYNC_WAKE);
		sem_up(&p->back);
	}
	__atomic_sub_fetch(&pairs_left, 1, __ATOMIC_ACQ_REL);
	return NULL;
}
static void* pair_wakes(void* arg)
{
	struct pair* p = arg;
	for (int i = 0; i < rounds; i++) {
		if (i % 3 == 2)
			usleep(30);
		change(QUEUE + 64 * (p->name % 5), p->name, EV_ADD, NOTE_WL_SYNC_WAKE);
		sem_down(&p->back, -1);
	}
	__atomic_sub_fetch(&pairs_left, 1, __ATOMIC_ACQ_REL);
	return NULL;
}
static int pairs(int n)
{
	struct pair* all = calloc(n, sizeof(*all));
	pairs_left = 2 * n;
	for (int i = 0; i < n; i++) {
		all[i].name = 0x1000 + 4 * i;
		detached(pair_waits, &all[i]);
		detached(pair_wakes, &all[i]);
	}
	return done("a wake was lost", wait_for(&pairs_left, 0) && entries() == 0);
}

/* N threads wait and their entries are deleted meanwhile, as libdispatch does to cancel a waiter: each comes back and
 * nothing stays, so that its next wait waits again */
static int returned, once_more;
static void* waits_twice(void* name)
{
	my_name = (uintptr_t) name;
	change(QUEUE, my_name, EV_ADD | EV_ENABLE, NOTE_WL_SYNC_WAIT);
	__atomic_add_fetch(&returned, 1, __ATOMIC_ACQ_REL);
	sem_down(&once_more, -1);
	change(QUEUE, my_name, EV_ADD | EV_ENABLE, NOTE_WL_SYNC_WAIT);
	change(QUEUE, my_name, EV_DELETE, NOTE_WL_SYNC_WAKE);
	__atomic_add_fetch(&returned, 1, __ATOMIC_ACQ_REL);
	return NULL;
}
static bool all_wait(int n)
{
	for (int i = 0; i < 20000; i++) {
		int blocked = 0;
		libsimple_lock_lock(&wl_lock);
		for (int k = 0; k < WL_WAITERS; k++)
			blocked += wl_waiters[k].used && wl_waiters[k].blocked;
		libsimple_lock_unlock(&wl_lock);
		if (blocked == n)
			return true;
		usleep(500);
	}
	return false;
}
static int cancels(int n)
{
	for (int i = 0; i < n; i++)
		detached(waits_twice, (void*) (uintptr_t) (0x1000 + 4 * i));
	if (!all_wait(n))
		return done("not all threads wait", false);
	for (int i = 0; i < n; i++)
		change(QUEUE, 0x1000 + 4 * i, EV_DELETE, NOTE_WL_SYNC_WAKE);
	if (!wait_for(&returned, n) || entries() != 0)
		return done("a deleted waiter did not come back or kept its entry", false);
	for (int i = 0; i < n; i++)
		sem_up(&once_more);
	if (!all_wait(n) || returned != n)
		return done("a wait after a deleted one did not wait", false);
	for (int i = 0; i < n; i++)
		change(QUEUE, 0x1000 + 4 * i, EV_ADD, NOTE_WL_SYNC_WAKE);
	return done("a wake was lost", wait_for(&returned, 2 * n) && entries() == 0);
}

static void* watchdog(void* arg)
{
	(void) arg;
	sleep(20);
	done("stalled for 20 s", false);
	return NULL;
}

int main(int argc, char** argv)
{
	const char* what = argv[1];
	int n = atoi(argv[2]);
	detached(watchdog, NULL);
	my_name = 0x100;
	darling_x86sim_arm64 = argc > 3 && !strcmp(argv[3], "translated");
	if (!strcmp(what, "threads"))
		return threads(n);
	if (!strcmp(what, "pairs"))
		return pairs(n);
	if (!strcmp(what, "cancels"))
		return cancels(n);
	if (!strcmp(what, "sources"))
		return sources(argv[4]);
	if (!strcmp(what, "order"))
		return in_order(argv[4]);
	if (!strcmp(what, "shortage"))
		return shortage(argv[4]);
	if (!strcmp(what, "retries"))
		return retries(argv[4]);
	if (!strcmp(what, "owner"))
		return owner(n);
	one_asks = argc > 5 && !strcmp(argv[5], "one");
	if (!strcmp(what, "queues"))
		return queues(n, atoi(argv[4]));
	return pool(n, !strcmp(what, "serial") ? WQ_FLAG_THREAD_OVERCOMMIT : 0, atoi(argv[4]), argc > 5 ? argv[5] : "");
}
'''


@unittest.skipUnless(shutil.which('cc') and os.uname().sysname == 'Linux', 'needs a C compiler and futexes')
class SyncWaiterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        source = Path(cls.tmp.name) / 'waiters.c'
        source.write_text(HARNESS.replace('@SOURCE@', emulation()))
        cls.binary = Path(cls.tmp.name) / 'waiters'
        subprocess.run(['cc', '-std=gnu11', '-O1', '-w', '-Wno-int-conversion', '-pthread', '-o', str(cls.binary), str(source)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, *args):
        run = subprocess.run([str(self.binary), *map(str, args)], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, f'{args}: {run.stdout}{run.stderr}')
        return run.stdout

    def test_any_number_of_threads_can_wait(self):
        # the table has room for 4,096; the others wait for a place in it, and can be woken before they have one
        for n in (1, 64, 65, 80, 500, 2000, 4200):
            with self.subTest(threads=n):
                self.check('threads', n)

    def test_no_wake_is_lost_and_no_entry_kept(self):
        for n in (5, 100):
            with self.subTest(pairs=n):
                self.check('pairs', n)

    def test_blocks_of_a_global_queue_wait_for_a_serial_queue(self):
        # 64 or 24 constrained workers run; with those that wait there can be 64 more
        for kind, limit in (('native', 128), ('translated', 88)):
            for n in (50, 64, 65, 80, 300):
                with self.subTest(kind=kind, blocks=n):
                    out = self.check('global', n, kind, min(n, limit))
                    self.assertIn(f'{min(n, limit)} constrained', out)

    def test_blocks_of_many_serial_queues_wait_for_another(self):
        # so many threads there can be in all. The last blocks get one when others end, and so does the block between them
        for kind, limit in (('native', 576), ('translated', 256)):
            for n in (65, limit - 1, limit, limit + 1, 1000):
                with self.subTest(kind=kind, blocks=n):
                    out = self.check('serial', n, kind, min(n, limit))
                    if n >= limit:
                        self.assertRegex(out, f'at most {limit} workers')

    def test_the_owner_may_wait_for_one_more_block(self):
        # iOS stops at 64 constrained workers, waiting ones included; here one more still starts
        for kind in ('native', 'translated'):
            for n in (63, 64, 80):
                with self.subTest(kind=kind, blocks=n):
                    self.check('global', n, kind, n, 'needs')

    def test_the_owner_is_not_held_when_it_asks_for_a_worker(self):
        # every constrained slot is taken: the request has to wait, not the thread that makes it
        for kind, limit in (('native', 128), ('translated', 88)):
            with self.subTest(kind=kind):
                self.check('global', limit, kind, limit, 'asks')

    def test_a_waiter_that_is_deleted_comes_back(self):
        for n in (1, 300):
            with self.subTest(threads=n):
                self.check('cancels', n)

    def test_many_serial_queues_are_busy_at_once(self):
        # 512 blocks run; with more queues than that, the batches of the others wait for a thread meanwhile. The table has
        # room for 1,024 busy queues; the threads that ask for more wait for a place in it
        for n in (1, 257, 500, 600, 1000, 1100):
            with self.subTest(queues=n):
                self.check('queues', n, 'native', 0)

    def test_a_thread_is_not_held_when_no_worker_is_free(self):
        # one thread asks for all of them, while 512 blocks run
        for n in (513, 1000):
            with self.subTest(queues=n):
                self.check('queues', n, 'native', 0, 'one')

    def test_a_deleted_source_has_no_event(self):
        # it is deleted while its event waits for a worker
        for where in ('queue', 'no queue'):
            with self.subTest(events=where):
                self.check('sources', 0, 'native', where)

    def test_the_event_manager_and_the_higher_qos_come_first(self):
        # M event manager, e events, o overcommit; the pool's at a high and a low QoS, small letters: cooperative
        self.check('order', 0, 'native', 'MMeohHlL')

    def check_all(self, what, cases):
        with ThreadPoolExecutor() as pool: # they mostly sleep
            runs = [pool.submit(self.check, what, 0, 'native', case) for case in cases]
        for case, run in zip(cases, runs):
            with self.subTest(case=case):
                run.result()

    def test_a_thread_that_cannot_be_created_is_tried_again(self):
        # without the event manager's thread
        self.check_all('shortage', ('queue', 'no queue', 'pool', 'return', 'wait'))

    def test_the_event_manager_tries_again_and_nobody_is_held(self):
        self.check_all('retries', ('worker', 'main', 'idle', 'manager', 'reader', 'batches', 'queues'))

    def test_no_worker_runs_a_queue_that_a_thread_owns(self):
        for late in (0, 1):
            with self.subTest(request_waits_for_a_slot=late):
                self.check('owner', late)

    def test_idle_workers_end_and_new_ones_start(self):
        self.check('queues', 100, 'native', 1)


if __name__ == '__main__':
    unittest.main()
