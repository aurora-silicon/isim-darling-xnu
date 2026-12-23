"""A worker has the Mach messages of its events in its own memory before libdispatch hears of them.

libkqueue receives a message into a buffer of the port's knote. libdispatch first notes that the
source is not armed any more and only then copies the message; from that moment on another thread
may delete the source, which frees the buffer, or arm it, and the next message is written over
this one. In XNU a message is in the worker's own memory by then.

The test compiles the event part of kevent_qos.c and the workers' entry of bsdthread_register.c
from the emulation source. It plays the kqueue behind them (a deleted knote's buffer is unmapped
at once; libkqueue does it when no thread is in kevent) and the libdispatch in front of them, and
gives the worker a stack of its own as mldr does.
Darling is not started.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_xnu_deferred_delete as events  # noqa: E402

THREAD = events.EMU / 'src/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.c'


def entry():
    source = THREAD.read_text()
    end = 'method that called this method.\n\t__builtin_unreachable();\n}\n'
    # (gcc knows these registers by one name only)
    return source[source.index(end) + len(end):].replace('asm("r8d")', 'asm("r8")').replace('asm("r9d")', 'asm("r9")')


def asking():
    """kevent_qos for the workqueue's kqueue"""
    source = events.KEVENT.read_text()
    first = 'static long kevent_qos_workq_async(const struct kevent_qos_s* changelist, int nchanges,\n'
    start = source.rindex(first)
    return source[start:source.index('#endif', start)]


HARNESS = events.HARNESS[:events.HARNESS.index('/* The kqueue behind')] + r'''
#include <sys/mman.h>
#include <ucontext.h>

static int failed;
static void expect(const char* what, long got, long wanted)
{
	if (got == wanted)
		return;
	failed = 1;
	printf("%s: %ld, not %ld\n", what, got, wanted);
}
static void both(int* here) /* two threads meet */
{
	const int turn = __atomic_load_n(here, __ATOMIC_ACQUIRE) / 2;
	__atomic_add_fetch(here, 1, __ATOMIC_ACQ_REL);
	for (long spins = 0; __atomic_load_n(here, __ATOMIC_ACQUIRE) / 2 == turn; spins++)
		if (spins > 20000)
			sched_yield();
}

/* The kqueue: ports, and what libdispatch has for each of them */
#define PORTS 8
#define LONGEST (16 * 1024)
#define TOO_LARGE 0x10004004
#define SOURCE (EV_DISPATCH | EV_UDATA_SPECIFIC)
#define QUEUE 0x100000
static struct port { uint8_t* buffer; bool armed; int sent, came; } ports[PORTS];
static struct kevent64_s ready[PORTS];
static int default_kq = 3, nready;

static struct port* port_of(uint64_t ident) { return &ports[(ident >> 32 ? ident >> 32 : ident) / 0x100 - 1]; }
static long sys_kevent64(int kq, const struct kevent64_s* changes, int nchanges, struct kevent64_s* events, int nevents,
	unsigned int flags, const struct timespec* timeout)
{
	for (int i = 0; i < nchanges; i++) {
		struct port* port = &ports[changes[i].udata / 0x1000 - 1];
		events[i] = changes[i];
		events[i].flags |= EV_ERROR;
		events[i].data = 0;
		if (changes[i].flags & EV_ADD)
			port->buffer = mmap(NULL, LONGEST, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		else if ((changes[i].flags & (EV_DELETE | EV_ENABLE)) == (EV_DELETE | EV_ENABLE))
			munmap(port->buffer, LONGEST);
		else if (changes[i].flags & EV_DELETE)
			events[i].data = EINPROGRESS;
	}
	if (nchanges > 0)
		return nchanges;
	const int n = nready < nevents ? nready : nevents;
	memmove(events, ready, n * sizeof(*events));
	nready -= n;
	memmove(ready, ready + n, nready * sizeof(*ready));
	return n;
}

static void* sys_mmap(void* start, unsigned long len, int prot, int flags, int fd, long long pos)
{
	void* at = mmap(start, len, prot, flags, fd, pos);
	return at == MAP_FAILED ? (void*) -(long) ENOMEM : at;
}
static long sys_munmap(void* at, unsigned long len) { return munmap(at, len); }

void sem_up(int* sem);
int sem_down(int* sem, int timeout);
long sys_workq_kernreturn(int options, void* item, int affinity, int prio);
bool wq_drain(void);
long sys_kevent_id(unsigned long long id, const struct kevent_qos_s* changelist, int nchanges, struct kevent_qos_s* eventlist,
	int nevents, void* data_out, unsigned long* data_available, unsigned int flags);
static bool wq_is_retry(const struct kevent64_s* ev) { return false; }
static void wq_retry(void) { abort(); }

@SOURCE@

@ASKING@

typedef void (*bsdwqthread_entry_t)(void*, int, void*, void*, int, int);
static bsdwqthread_entry_t wqueue_entry_point;
static uintptr_t slots[2];
#define __PTK_DARLING_WQ_ENTRY_SP 0
#define __PTK_DARLING_WQ_FLAGS 1
#define _pthread_getspecific_direct(slot) slots[slot]
#define _pthread_setspecific_direct(slot, value) (slots[slot] = (value))
#define sigexc_thread_setup() ((void) 0)
#define set_thread_handles(self) ((void) 0)
@ENTRY@

/* Who wants a worker */
static struct wq_kevent_data* asked[PORTS];
static int nasked;
long sys_workq_kernreturn(int options, void* item, int affinity, int prio) { asked[nasked++] = item; return 0; }
int sem_down(int* sem, int timeout) { if (--*sem < 0) abort(); return 1; }
void sem_up(int* sem) { ++*sem; }
void wq_sync_wait(int* sem, const bool* woken) { abort(); }
bool wq_drain(void) { abort(); }

static struct kevent_qos_s knote(int i, int flags)
{
	return (struct kevent_qos_s) { .ident = 0x100 * (i + 1) + 3, .filter = EVFILT_MACHPORT, .flags = SOURCE | flags, .udata = 0x1000 * (i + 1) };
}
static int change(int i, int flags, int workloop)
{
	struct kevent_qos_s ch = knote(i, flags);
	struct kevent64_s receipt;
	wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
	return receipt.data;
}
static uint8_t byte(int i, int number, int at) { return at * 7 + i * 31 + number * 101 + (at >> 8); }

/* The next message for a port: the event that says so. Longer than LONGEST: it stays in the queue */
static struct kevent_qos_s receive(int i, int size)
{
	struct kevent_qos_s event = knote(i, 0);
	const int number = ++ports[i].sent;
	event.ext[1] = size;
	if (size > LONGEST) {
		event.fflags = TOO_LARGE;
		event.ext[0] = (uintptr_t) ports[i].buffer;
		event.data = event.ident;
		return event;
	}
	for (int at = 0; at < size; at++)
		ports[i].buffer[at] = byte(i, number, at);
	event.ext[0] = (uintptr_t) ports[i].buffer;
	return event;
}
static void arm(int i, int workloop)
{
	expect("add", change(i, EV_ADD | EV_ENABLE, workloop), 0);
	__atomic_store_n(&ports[i].armed, true, __ATOMIC_RELEASE);
}

/* libdispatch: it has the event, the source is not armed any more, and then it reads the message */
static enum { CALM, DELETES, ARMS, HURRIES } others;
static int meeting, in_workloop;
static __attribute__((noinline)) void frames(void) /* what the worker calls uses the stack below it */
{
	volatile char below[100 * 1024];
	for (int i = 0; i < sizeof(below); i += 64)
		below[i] = 0x55;
}
static void merge(const struct kevent_qos_s* event)
{
	const int i = event->udata / 0x1000 - 1, number = ++ports[i].came;
	const uint8_t* message = (const uint8_t*) event->ext[0];
	int wrong = 0;

	__atomic_store_n(&ports[i].armed, false, __ATOMIC_SEQ_CST);
	if (event->fflags != 0) {
		expect("the memory named by an event without a message", message == ports[i].buffer, 1);
		expect("the size of what stayed in the queue", event->ext[1] > LONGEST, 1);
		return;
	}
	if (others == DELETES || others == ARMS) {
		both(&meeting);
		both(&meeting);
	}
	else
		frames();
	for (int at = 0; at < event->ext[1]; at++)
		wrong += message[at] != byte(i, number, at);
	expect("wrong bytes in the message", wrong, 0);
}
static void* other(void* unused) /* another thread of the program, with the source of the first port */
{
	do {
		both(&meeting);
		if (others == DELETES)
			expect("the owner's delete", change(0, EV_DELETE | EV_ENABLE, in_workloop), 0);
		else if (others == ARMS) {
			expect("arm", change(0, EV_ENABLE, in_workloop), 0);
			receive(0, 3000);
		}
		both(&meeting);
	} while (others != CALM);
	return NULL;
}

/* The worker: its stack ends where its pthread_t begins. It runs in turns with the test, on one thread */
#define STACK (512 * 1024)
static ucontext_t test, worker;
static char *stack, *self;
static struct kevent_qos_s* batch;
static int nbatch;
static long depth;

__asm__(".text\n.globl start_worker\nstart_worker:\n"
#if defined(__x86_64__)
	"pushq $0\npushq %rbp\nmovq %rsp, %rbp\nsubq $16, %rsp\ncall worker_main\nud2\n"
#elif defined(__aarch64__)
	"stp xzr, xzr, [sp, #-16]!\nmov x29, sp\nbl worker_main\nbrk #1\n"
#endif
);
void start_worker(void*, int, void*, void*, int, int);
__attribute__((used, noinline)) void worker_main(void* me, int thread_port, void* low, struct kevent_qos_s* events, int flags, int n)
{
	depth = self - (char*) __builtin_frame_address(0);
	expect("its pthread_t", me == self, 1);
	expect("its stack", low == stack, 1);
	expect("its port", thread_port, 0x203);
	expect("its flags", flags, 0x77);
	expect("its events", events == batch, 1);
	expect("their number", n, nbatch);
	expect("the stack is aligned", (uintptr_t) __builtin_frame_address(0) % 16, 0);
	for (int i = 0; i < n; i++)
		merge(&events[i]);
	swapcontext(&worker, &test);
	/* it was parked, and there is something to do again */
	wqueue_entry_point_asm_jump_entry_stack(self, 0x203, stack, batch, 0x77, nbatch);
}
static void new_worker(void) { wqueue_entry_point_wrapper(self, 0x203, stack, batch, 0x77, nbatch); }
static void run(struct kevent_qos_s* events, int n)
{
	batch = events;
	nbatch = n;
	if (stack == NULL) {
		stack = mmap(NULL, STACK + 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		self = stack + STACK;
		wqueue_entry_point = start_worker;
		getcontext(&worker);
		worker.uc_stack.ss_sp = stack;
		worker.uc_stack.ss_size = STACK;
		makecontext(&worker, new_worker, 0);
	}
	swapcontext(&test, &worker);
}
/* The worker that was asked for first. How many events it got */
static int work(void)
{
	if (nasked == 0)
		return 0;
	struct wq_kevent_data* data = asked[0];
	memmove(asked, asked + 1, --nasked * sizeof(*asked));
	if (!data->starting(data))
		return 0;
	const int n = data->nevents;
	run(data->events, n);
	data->nevents = 0;
	data->returned(data);
	return n;
}
static void deliver(struct kevent_qos_s* events, int n, int workloop)
{
	if (!workloop)
		wq_deliver(events, n, 0);
	for (int i = 0; workloop && i < n; i++)
		wl_post_event(QUEUE, &events[i]);
}

/* As soon as libdispatch has the event, another thread deletes the source, or arms it and gets the next message */
static int between(int workloop, int what)
{
	pthread_t thread;

	in_workloop = workloop;
	others = what;
	pthread_create(&thread, NULL, other, NULL);
	for (int turn = 0; turn < 20 && !failed; turn++) { /* the first time with a new worker, then with the same one */
		if (turn == 0 || what == DELETES)
			arm(0, workloop);
		struct kevent_qos_s event = receive(0, turn % 3 == 0 ? LONGEST : turn % 3 == 1 ? 1200 : 100);
		deliver(&event, 1, workloop);
		expect("events for the worker", work(), 1);
		if (what == ARMS) { /* the message that came after it is for later */
			expect("messages", ports[0].sent, 2 * turn + 2);
			ports[0].came = ports[0].sent;
		}
	}
	others = CALM;
	both(&meeting);
	both(&meeting);
	pthread_join(thread, NULL);
	return failed;
}

/* The same without an order: the other thread deletes the source as libdispatch does, from any moment on */
static int entering, tries, early, deferred;
static void* hurries(void* unused)
{
	for (;;) {
		both(&meeting);
		if (others == CALM)
			return NULL;
		for (;;) {
			const bool now = __atomic_load_n(&entering, __ATOMIC_SEQ_CST);
			if (!__atomic_load_n(&ports[0].armed, __ATOMIC_SEQ_CST))
				break;
			if (change(0, EV_DELETE, in_workloop) != EINPROGRESS)
				early++;
			deferred += now;
			__atomic_add_fetch(&tries, 1, __ATOMIC_SEQ_CST);
		}
		change(0, EV_DELETE | EV_ENABLE, in_workloop);
		__atomic_store_n(&entering, 0, __ATOMIC_SEQ_CST);
		both(&meeting);
	}
}
static int race(int workloop)
{
	const time_t end = time(NULL) + 5;
	pthread_t thread;
	int turns = 0;

	in_workloop = workloop;
	others = HURRIES;
	pthread_create(&thread, NULL, hurries, NULL);
	for (; turns < 5000 && time(NULL) < end && !failed; turns++) {
		struct kevent_qos_s event[2];
		for (int i = 0; i < 2; i++) {
			arm(i, workloop);
			event[i] = receive(i, LONGEST);
		}
		deliver(event, 2, workloop);
		struct wq_kevent_data* data = asked[0];
		nasked = 0;
		tries = 0;
		both(&meeting);
		expect("a worker starts", data->starting(data), 1);
		expect("its events", data->nevents, 2);
		while (__atomic_load_n(&tries, __ATOMIC_SEQ_CST) < 2) /* the other thread is at it */
			sched_yield();
		__atomic_store_n(&entering, 1, __ATOMIC_SEQ_CST);
		run(data->events, 2);
		both(&meeting);
		data->nevents = 0;
		data->returned(data);
		change(1, EV_DELETE | EV_ENABLE, workloop);
	}
	others = CALM;
	both(&meeting);
	pthread_join(thread, NULL);
	expect("deletes that were not deferred", early, 0);
	printf("%d turns, %d deletes while the worker came in\n", turns, deferred);
	expect("some came while the worker did", deferred > 0, 1);
	return failed;
}

/* More messages than a worker has room for, and one that stayed in the queue: each event comes once, the rest later */
static int several(int workloop)
{
	const int sizes[] = { LONGEST, 100, LONGEST, LONGEST + 1, LONGEST - 1 };
	struct kevent_qos_s event[5];
	int n;

	for (int turn = 0; turn < 3 * WQ_BATCH_SLOTS && !failed; turn++) {
		for (int i = 0; i < 5; i++) {
			arm(i, workloop);
			event[i] = receive(i, sizes[i]);
		}
		deliver(event, 5, workloop);
		expect("events for the first worker", work(), 2);
		expect("events for the next one", work(), 3);
		expect("events for one more", work(), 0);
		for (int i = 0; i < 5; i++) {
			expect("the event came", ports[i].came, turn + 1);
			change(i, EV_DELETE | EV_ENABLE, workloop);
		}
	}
	expect("free places for batches", wq_batch_free_sem, WQ_BATCH_SLOTS);
	return failed;
}

/* A thread that asks for events gets the messages in the memory that it names */
static int asks(int workloop)
{
	enum { ROOM = 32 * 1024 };
	const int sizes[] = { LONGEST, 101, 3000, LONGEST + 1, LONGEST };
	static _Alignas(16) char room[ROOM];
	struct kevent_qos_s event[5], got[PORTS];

	for (int flags = 0; flags <= KEVENT_FLAG_STACK_DATA; flags += KEVENT_FLAG_STACK_DATA) {
		int all = 0;
		for (int i = 0; i < 5; i++) {
			arm(i, workloop);
			event[i] = receive(i, sizes[i]);
			if (workloop)
				wl_post_event(QUEUE, &event[i]);
			else
				kevent_qos_to_64(&event[i], &ready[nready++]);
		}
		for (int turn = 0; turn < 5 && all < 5 && !failed; turn++) {
			/* the first time too little for the first message */
			const unsigned long given = turn == 0 ? 10000 : ROOM;
			unsigned long left = given, used = 0;
			memset(room, 0xee, ROOM);
			const int n = workloop ? sys_kevent_id(QUEUE, NULL, 0, got, PORTS, room, &left, KEVENT_FLAG_WORKLOOP | flags)
				: kevent_qos_workq_async(NULL, 0, got, PORTS, room, &left, flags);
			expect("events", n, turn == 0 ? 0 : workloop ? (turn == 1 ? 4 : 1) : all < 4 ? 2 : 1);
			for (int i = 0; i < n && !failed; i++) {
				const char* message = (const char*) got[i].ext[0];
				expect("in order", got[i].udata, event[all].udata);
				if (got[i].fflags == 0) {
					expect("the message is in the room", message >= room && message + got[i].ext[1] <= room + given, 1);
					expect("in the part that is taken", flags ? message >= room + left : message + got[i].ext[1] <= room + given - left, 1);
					used += (got[i].ext[1] + 15) / 16 * 16;
				}
				/* the source goes as soon as libdispatch has the event */
				change(all, EV_DELETE | EV_ENABLE, workloop);
				merge(&got[i]);
				all++;
			}
			expect("room that is left", left, given - used);
		}
		expect("all events", all, 5);
	}
	/* without room, the messages are where they were */
	arm(0, workloop);
	event[0] = receive(0, 500);
	if (workloop)
		wl_post_event(QUEUE, &event[0]);
	else
		kevent_qos_to_64(&event[0], &ready[nready++]);
	expect("an event", workloop ? sys_kevent_id(QUEUE, NULL, 0, got, PORTS, NULL, NULL, KEVENT_FLAG_WORKLOOP)
		: kevent_qos_workq_async(NULL, 0, got, PORTS, NULL, NULL, 0), 1);
	expect("its message is still there", got[0].ext[0], (long) ports[0].buffer);
	return failed;
}

/* A thread that is used again and again starts on an empty stack each time, with its messages and what it calls below them */
static int again(int unused)
{
	struct kevent_qos_s event[3];
	long empty = 0;

	run(NULL, 0);
	run(NULL, -1); /* (it is to end) */
	empty = depth;
	expect("little stack in use", empty >= 0 && empty < 1024, 1);
	for (int i = 0; i < 3; i++)
		arm(i, 0);
	for (int turn = 0; turn < 3000 && !failed; turn++) {
		const int n = turn % 4;
		long size = 0;
		for (int i = 0; i < n; i++) {
			event[i] = receive(i, 1 + (turn * 37 + i * 4001) % (i == 0 ? LONGEST : 5000));
			size += (event[i].ext[1] + 15) / 16 * 16;
		}
		run(event, n);
		expect("stack in use", depth, empty + size);
	}
	/* a message in memory of the caller's own, longer than any other, stays there */
	static uint8_t own[LONGEST + 16];
	event[0] = receive(0, 0);
	event[0].ext[0] = (uintptr_t) own;
	event[0].ext[1] = sizeof(own);
	for (int at = 0; at < sizeof(own); at++)
		own[at] = byte(0, ports[0].sent, at);
	run(event, 1);
	expect("where it is", event[0].ext[0], (long) own);
	return failed;
}

int main(int argc, char** argv)
{
	const int workloop = atoi(argv[1]);
	const char* what = argv[2];
	return !strcmp(what, "delete") ? between(workloop, DELETES) : !strcmp(what, "arm") ? between(workloop, ARMS) : !strcmp(what, "race") ? race(workloop)
		: !strcmp(what, "several") ? several(workloop) : !strcmp(what, "asks") ? asks(workloop) : again(workloop);
}
'''


class WorkerMessages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        source = Path(cls.tmp.name) / 'test.c'
        cls.binary = source.with_suffix('')
        source.write_text(HARNESS.replace('@SOURCE@', events.emulation()).replace('@ASKING@', asking()).replace('@ENTRY@', entry()))
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O2', '-g', '-w', '-D_GNU_SOURCE',
                        '-o', str(cls.binary), str(source), '-lpthread'], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, what, workloops=(1, 0)):
        for workloop in workloops:
            with self.subTest(workloop=workloop):
                run = subprocess.run([str(self.binary), str(workloop), what], capture_output=True, text=True, timeout=20)
                self.assertEqual(run.returncode, 0, run.stdout[-3000:] + run.stderr[-3000:])

    def test_the_source_is_deleted_before_libdispatch_reads_the_message(self):
        self.check('delete')

    def test_the_source_is_armed_and_the_next_message_comes_before_that(self):
        self.check('arm')

    def test_the_source_is_deleted_at_any_moment(self):
        self.check('race')

    def test_more_messages_than_a_worker_has_room_for(self):
        self.check('several')

    def test_a_thread_that_asks_for_events(self):
        self.check('asks')

    def test_a_worker_that_is_used_again(self):
        self.check('again', (0,))


if __name__ == '__main__':
    unittest.main()
