"""dispatch_sync with many waiting threads must neither end the process nor stall it.

A thread that waits for a serial queue takes an entry in kevent_qos.c's table of
waiters. There were 64 for the whole process; the 65th thread got ENOMEM, which
libdispatch answers with a trap. A waiting workqueue thread also gives up its slot
in workq_kernreturn.c, so that the queue it waits for can still get a thread.

The tests compile both from the emulation source, with real threads and futexes, and
run a small serial queue on them; Darling is not started.
"""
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


def part(source, first, last):
    start = source.index(first)
    return source[start:source.index(last, start)]


def emulation():
    workq, kevent = WORKQ.read_text(), KEVENT.read_text()
    lines = [l for l in workq.splitlines() if l.startswith(('#define WQ_MAX_', '#define WQ_FLAG_', '#define WQ_LENT_'))]
    return '\n'.join([
        *(l for l in lines if 'WQ_MAX_INFLIGHT' not in l),
        part(workq, 'static int workq_sem = ', 'static os_unfair_lock workq_parked_lock'),
        part(workq, 'static bool wq_flags_constrained(', '// x86Sim: XNU runs at most one event manager thread'),
        part(workq, 'int sem_down(int* sem, int timeout)\n{', '\n}\n') + '\n}\n',
        part(workq, 'void sem_up(int* sem)\n{', '\n}\n') + '\n}\n',
        part(kevent, '#define WL_MAX ', 'static int wl_log_fd'),
        part(kevent, 'static struct workloop* wl_get_locked(', '// Drop queued events for a knote'),
        part(kevent, '// Debounce: the change only applies', 'long sys_kevent_id('),
    ])


HARNESS = r'''
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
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
#define EV_RECEIPT 0x0040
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
#define WQOPS_QUEUE_REQTHREAD_FOR_KEVENT 0x100020
#define PTHREAD_PRIORITY_EVENT_MANAGER_FLAG 0x02000000
#define WQ_KEVENT_PRIORITY 0x8ff

struct kevent_qos_s { uint64_t ident; int16_t filter; uint16_t flags; int32_t qos; uint64_t udata;
	uint32_t fflags, xflags; int64_t data; uint64_t ext[4]; };
struct wq_kevent_data { struct kevent_qos_s* events; int nevents, sem, workloop, capacity;
	void (*returned)(struct wq_kevent_data*); };

typedef pthread_mutex_t libsimple_lock_t;
#define LIBSIMPLE_LOCK_INITIALIZER PTHREAD_MUTEX_INITIALIZER
#define libsimple_lock_lock pthread_mutex_lock
#define libsimple_lock_unlock pthread_mutex_unlock
#define os_unfair_lock_lock pthread_mutex_lock
#define os_unfair_lock_unlock pthread_mutex_unlock
static pthread_mutex_t workq_parked_lock = PTHREAD_MUTEX_INITIALIZER;
TAILQ_HEAD(tailhead, parked_thread) workq_parked_head = TAILQ_HEAD_INITIALIZER(workq_parked_head);
struct parked_thread { int sem, flags; struct wq_kevent_data* event; TAILQ_ENTRY(parked_thread) entries; };

enum { __PTK_DARLING_WQ_ENTRY_SP, __PTK_DARLING_WQ_FLAGS, SLOTS };
static __thread uintptr_t tsd[SLOTS];
#define _pthread_getspecific_direct(slot) tsd[slot]
static __thread uint32_t my_name;
static uint32_t wl_port_mask(uint64_t name) { return (uint32_t) name & ~3u; }
static uint32_t wl_self(void) { return my_name; }

static int __linux_futex_reterr(int* a, int op, int v, struct timespec* t, int x, int y)
{
	return syscall(SYS_futex, a, op, v, t, x, y) < 0 ? -errno : 0;
}
int sem_down(int* sem, int timeout);
void sem_up(int* sem);
static struct wq_kevent_data* wq_event_pending;
#define wq_dbg_line(...) ((void) 0)
#define WLTRACE(...) ((void) 0)
#define WLLOG(...) ((void) 0)
static void wl_returned(struct wq_kevent_data* data);
static long sys_workq_kernreturn(int options, void* item, int affinity, int prio);
bool darling_x86sim_arm64;
static void start_thread(int flags, struct wq_kevent_data* event);
#define __darling_thread_create(stack, size, entry, a, events, flags, nevents, callbacks, b) start_thread(flags, wq_event)

@SOURCE@

/* What libdispatch does with it: a serial queue whose waiters and blocks take turns, and a global queue. */
#define QUEUE 0x100000
struct turn { uint32_t name; bool block; struct turn* next; };
static pthread_mutex_t q_lock = PTHREAD_MUTEX_INITIALIZER;
static struct turn *q_first, **q_last = &q_first;
static bool q_busy;
static int errors, synced, blocks_run, waiting, workers, constrained, most_workers, most_constrained, names = 0x1000;

static int change(uint64_t id, uint64_t ident, int flags, uint32_t fflags)
{
	struct kevent_qos_s ch = { .ident = ident, .filter = -17, .flags = flags, .fflags = fflags };
	int err = wl_change(id, &ch);
	if (err) {
		if (!__atomic_fetch_add(&errors, 1, __ATOMIC_ACQ_REL))
			fprintf(stderr, "refused: errno %d\n", err);
	}
	return err;
}

/* The owner is done: the next in line gets the queue, a waiting thread directly, a block through a new worker. */
static void hand_over(void)
{
	pthread_mutex_lock(&q_lock);
	struct turn* t = q_first;
	if (t == NULL)
		q_busy = false;
	else if ((q_first = t->next) == NULL)
		q_last = &q_first;
	pthread_mutex_unlock(&q_lock);
	if (t == NULL)
		return;
	if (t->block) {
		free(t);
		change(QUEUE, 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
	} else
		change(QUEUE, t->name, EV_ADD | EV_ENABLE, NOTE_WL_SYNC_WAKE);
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
		__atomic_add_fetch(&waiting, 1, __ATOMIC_ACQ_REL);
		if (change(QUEUE, my_name, EV_ADD | EV_ENABLE, NOTE_WL_SYNC_WAIT))
			return false; /* the app would be gone here */
		change(QUEUE, my_name, EV_DELETE, NOTE_WL_SYNC_WAKE);
		__atomic_sub_fetch(&waiting, 1, __ATOMIC_ACQ_REL);
	}
	__atomic_add_fetch(&synced, 1, __ATOMIC_ACQ_REL);
	hand_over();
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

static int items, item_flags, needed_ran; /* blocks on the global queue */
static bool need, hold; /* hold: a serial queue's block runs until go_on */
static int go_on;
struct start { int flags; struct wq_kevent_data* event; };

static void* worker(void* arg)
{
	struct start s = *(struct start*) arg;
	free(arg);
	tsd[__PTK_DARLING_WQ_ENTRY_SP] = 1;
	tsd[__PTK_DARLING_WQ_FLAGS] = s.flags;
	my_name = __atomic_add_fetch(&names, 4, __ATOMIC_ACQ_REL);
	const bool counts = wq_flags_constrained(s.flags);
	grow(&workers, &most_workers);
	if (counts)
		grow(&constrained, &most_constrained);
	if (s.event != NULL) {
		__atomic_add_fetch(&blocks_run, 1, __ATOMIC_ACQ_REL);
		if (hold)
			sem_down(&go_on, -1);
		s.event->nevents = 0;
		s.event->returned(s.event);
		if (((struct wl_batch*) ((char*) s.event->events - offsetof(struct wl_batch, events)))->id == QUEUE)
			hand_over();
	} else {
		int left;
		while ((left = __atomic_fetch_sub(&items, 1, __ATOMIC_ACQ_REL)) > 0) {
			if (left > 1)
				wq_spawn(item_flags, NULL, 1); /* as the root queue asks for one more while blocks are left */
			if (left == 1 && __atomic_load_n(&need, __ATOMIC_ACQUIRE))
				__atomic_store_n(&needed_ran, 1, __ATOMIC_RELEASE);
			else if (!sync_on_queue())
				return NULL;
		}
		__atomic_add_fetch(&items, 1, __ATOMIC_ACQ_REL);
	}
	if (counts)
		__atomic_sub_fetch(&constrained, 1, __ATOMIC_ACQ_REL);
	__atomic_sub_fetch(&workers, 1, __ATOMIC_ACQ_REL);
	/* the run ends, as in WQOPS_THREAD_RETURN */
	sem_up(&workq_sem);
	if (counts) {
		sem_up(&workq_constrained_sem);
		wq_cpend_drain();
	}
	return NULL;
}

static void start_thread(int flags, struct wq_kevent_data* event)
{
	struct start* s = malloc(sizeof(*s));
	*s = (struct start) { flags, event };
	detached(worker, s);
}

static long sys_workq_kernreturn(int options, void* item, int affinity, int prio)
{
	(void) options; (void) prio;
	wq_spawn(WQ_FLAG_THREAD_WORKLOOP, item, affinity);
	return 0;
}

static void wl_returned(struct wq_kevent_data* data)
{
	struct workloop* wl = (struct workloop*) ((char*) data - offsetof(struct workloop, data));
	libsimple_lock_lock(&wl_lock);
	wl->servicing = false;
	wl->has_request = false;
	libsimple_lock_unlock(&wl_lock);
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

static int done(const char* what, bool ok)
{
	printf("%s; %d synced, %d blocks, %d refused, %d entries left; at most %d workers, %d constrained; slots %d and %d\n",
		ok ? "ok" : what, synced, blocks_run, errors, entries(), most_workers, most_constrained,
		__atomic_load_n(&workq_sem, __ATOMIC_ACQUIRE), __atomic_load_n(&workq_constrained_sem, __ATOMIC_ACQUIRE));
	fflush(stdout);
	_exit(!ok);
}

/* N plain threads wait for a queue at once */
static int threads(int n)
{
	q_busy = true;
	for (int i = 0; i < n; i++)
		detached(plain, NULL);
	if (!wait_for(&waiting, n))
		return done("not all threads could wait", false);
	hand_over();
	if (!wait_for(&synced, n) || !wait_for(&waiting, 0))
		return done("not all threads were woken", false);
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
	usleep(20000);
	return done("slots or entries were not given back", entries() == 0 && workq_sem == limit && workq_constrained_sem == limit_constrained);
}

/* N serial queues have a block that runs, all at once; then the same with other queues */
static int queues(int n)
{
	hold = true;
	for (int round = 0; round < 3; round++) {
		blocks_run = 0;
		for (int i = 0; i < n && !errors; i++)
			change(QUEUE + 64 * (1 + i + round * n), 0, EV_ADD | EV_ENABLE, NOTE_WL_THREAD_REQUEST);
		if (!wait_for(&blocks_run, n))
			return done("not every queue's block runs", false);
		for (int i = 0; i < n; i++)
			sem_up(&go_on);
		if (!wait_for(&workers, 0))
			return done("stalled", false);
	}
	return done("queues that are idle kept their entries", wl_table_end == n);
}

/* Pairs: the wake comes before, during or after the wait, and the waiter or the waker deletes the entry */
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
	if (!strcmp(what, "queues"))
		return queues(n);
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
        subprocess.run(['cc', '-std=gnu11', '-O1', '-w', '-pthread', '-o', str(cls.binary), str(source)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, *args):
        run = subprocess.run([str(self.binary), *map(str, args)], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, f'{args}: {run.stdout}{run.stderr}')
        return run.stdout

    def test_any_number_of_threads_can_wait(self):
        for n in (1, 64, 65, 80, 500, 2000):
            with self.subTest(threads=n):
                self.check('threads', n)

    def test_no_wake_is_lost_and_no_entry_kept(self):
        for n in (5, 100):
            with self.subTest(pairs=n):
                self.check('pairs', n)

    def test_blocks_of_a_global_queue_wait_for_a_serial_queue(self):
        # 64 waiting workers give up their slots; then come as many as there are constrained slots, 64 or 24
        for kind, limit in (('native', 128), ('translated', 88)):
            for n in (50, 64, 65, 80, 300):
                with self.subTest(kind=kind, blocks=n):
                    out = self.check('global', n, kind, min(n, limit))
                    self.assertIn(f'{min(n, limit)} constrained', out)

    def test_blocks_of_many_serial_queues_wait_for_another(self):
        for kind in ('native', 'translated'):
            for n in (65, 200, 400):
                with self.subTest(kind=kind, blocks=n):
                    self.check('serial', n, kind, n)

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

    def test_many_serial_queues_are_busy_at_once(self):
        for n in (256, 257, 500):
            with self.subTest(queues=n):
                self.check('queues', n, 'native')


if __name__ == '__main__':
    unittest.main()
