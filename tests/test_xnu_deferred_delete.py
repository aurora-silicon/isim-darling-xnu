"""kevent_qos, kevent_id: which event sources are live, and what becomes of an event whose source is deleted.

A deleted source's queued event goes with it, unless the deletion is deferred.

A deletion that gets EINPROGRESS is deferred: libdispatch keeps the source until its event
has come. The event may wait in the workloop's queue at that moment, and nothing else ends
the source, so it has to stay there. It says that it is the last one (EV_ONESHOT), or
libdispatch never ends a canceled Mach channel; not EV_DELETE, as the owner's delete is still
to come. The same holds for an event that waits for a worker outside of the workloops. After
every other answer libdispatch frees the source, and no event may follow.

The test compiles the event part of kevent_qos.c from the emulation source and answers for
the kqueue behind it; Darling is not started.
"""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
EMU = ROOT / 'darling/src/libsystem_kernel/emulation'
KEVENT = EMU / 'src/xnu_syscall/bsd/impl/kqueue/kevent_qos.c'
HEADER = EMU / 'include/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.h'


def part(source, first, last):
    start = source.index(first)
    return source[start:source.index(last, start)]


def emulation():
    kevent, header = KEVENT.read_text(), HEADER.read_text()
    return '\n'.join([
        part(header, '#define WQOPS_', '#endif // WORKQ'),
        *(l for l in kevent.splitlines() if l.startswith(('#define WQ_', '#define PTHREAD_PRIORITY_'))),
        part(kevent, 'void kevent_qos_to_64(const struct kevent_qos_s *ev, struct kevent64_s* ev64)\n{', '#ifndef VARIANT_DYLD'),
        part(kevent, 'struct wq_knote_qos\n{', '// x86Sim: no thread could be created for a request'),
        *(l for l in kevent.splitlines() if l.startswith('#define WL_MAX ')),
        part(kevent, '#define WL_EVENTS ', 'static int wl_log_fd'),
        # a worker's batch may be put together only when the worker starts
        '#define STARTING(batch) ' + ('(batch)->starting(batch)' if '(*starting)' in header else 'true'),
        'static void wl_returned(struct wq_kevent_data* data);',
        part(kevent, 'static struct workloop* wl_get_locked(', '#else\nlong sys_kevent_id('),
    ])


HARNESS = r'''
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#define EV_ADD 0x0001
#define EV_DELETE 0x0002
#define EV_ENABLE 0x0004
#define EV_DISABLE 0x0008
#define EV_ONESHOT 0x0010
#define EV_RECEIPT 0x0040
#define EV_DISPATCH 0x0080
#define EV_UDATA_SPECIFIC 0x0100
#define EV_VANISHED 0x0200
#define EV_ERROR 0x4000
#define EVFILT_READ (-1)
#define EVFILT_WRITE (-2)
#define EVFILT_VNODE (-4)
#define EVFILT_TIMER (-7)
#define EVFILT_MACHPORT (-8)
#define EVFILT_SOCK (-13)
#define EVFILT_EXCEPT (-15)
#define EVFILT_WORKLOOP (-17)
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
#define KEVENT_FLAG_STACK_DATA 0x08
#define KEVENT_FLAG_PARKING 0x10
#define KEVENT_FLAG_ERROR_EVENTS 0x20
#define KEVENT_FLAG_WORKLOOP 0x400

struct kevent_qos_s { uint64_t ident; int16_t filter; uint16_t flags; int32_t qos; uint64_t udata;
	uint32_t fflags, xflags; int64_t data; uint64_t ext[4]; };
struct kevent64_s { uint64_t ident; int16_t filter; uint16_t flags; uint32_t fflags; int64_t data; uint64_t udata, ext[2]; };

typedef pthread_mutex_t libsimple_lock_t;
#define LIBSIMPLE_LOCK_INITIALIZER PTHREAD_MUTEX_INITIALIZER
#define libsimple_lock_lock pthread_mutex_lock
#define libsimple_lock_unlock pthread_mutex_unlock
#define libsimple_lock_init(lock) pthread_mutex_init(lock, NULL)
#define libsimple_once(...) ((void) 0)
#define darling_foreign_libsystem() true
#define is_sync_ipc(change) false
#define __simple_printf printf
#define wq_dbg_line(...) ((void) 0)
#define WLTRACE(...) ((void) 0)
#define WLLOG(...) ((void) 0)
#define WQDBG(...) ((void) 0)
static uint32_t wl_port_mask(uint64_t name) { return (uint32_t) name & ~3u; }
static uint32_t wl_self(void) { return 0x100; }

/* The kqueue behind the workloops: it gives the answer the test wants. The owner's delete is never deferred */
static int default_kq = 3, answer, ended_knotes;
static long sys_kevent64(int kq, const struct kevent64_s* changes, int nchanges, struct kevent64_s* events, int nevents,
	unsigned int flags, const struct timespec* timeout)
{
	for (int i = 0; i < nchanges; i++) {
		events[i] = changes[i];
		events[i].flags |= EV_ERROR;
		const bool owners = (changes[i].flags & (EV_DELETE | EV_ENABLE)) == (EV_DELETE | EV_ENABLE);
		ended_knotes += owners;
		events[i].data = changes[i].filter == 0 ? EINVAL : owners && answer == EINPROGRESS ? 0 : answer;
	}
	return nchanges;
}

static bool no_memory;
static void* sys_mmap(void* start, unsigned long len, int prot, int flags, int fd, long long pos)
{
	void* at = no_memory ? MAP_FAILED : mmap(start, len, prot, flags, fd, pos);
	return at == MAP_FAILED ? (void*) -(long) ENOMEM : at;
}
static long sys_munmap(void* at, unsigned long len) { return munmap(at, len); }

void sem_up(int* sem);
int sem_down(int* sem, int timeout);
long sys_workq_kernreturn(int options, void* item, int affinity, int prio);
bool wq_drain(void);
long sys_kevent_id(unsigned long long id, const struct kevent_qos_s* changelist, int nchanges, struct kevent_qos_s* eventlist,
	int nevents, void* data_out, unsigned long* data_available, unsigned int flags);

@SOURCE@

/* No worker starts by itself: the test is the one worker, and takes the batch when it is asked for */
static struct wq_kevent_data* asked;
static int batch(void) { return asked != NULL && STARTING(asked) ? asked->nevents : 0; }
long sys_workq_kernreturn(int options, void* item, int affinity, int prio) { asked = item; return 0; }
int sem_down(int* sem, int timeout) { if (--*sem < 0) abort(); return 1; }
void sem_up(int* sem) { ++*sem; }
bool wq_sync_wait_begin(void) { abort(); }
void wq_sync_wait_end(void) { abort(); }
void wq_sync_wait(int* sem, const bool* woken) { abort(); }
bool wq_drain(void) { abort(); }

#define QUEUE 0x100000
#define SOURCE (EV_DISPATCH | EV_UDATA_SPECIFIC)

static struct kevent_qos_s knote(int flags)
{
	return (struct kevent_qos_s) { .ident = 0x903, .filter = EVFILT_MACHPORT, .flags = SOURCE | flags, .udata = 0x7000 };
}
static int change(int flags, int kqueue_says)
{
	struct kevent_qos_s ch = knote(flags), error;
	answer = kqueue_says;
	int n = sys_kevent_id(QUEUE, &ch, 1, &error, 1, NULL, NULL, KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_ERROR_EVENTS);
	return n < 0 ? -n : n ? error.data : 0;
}
static int failed;
static void expect(const char* what, int got, int wanted)
{
	if (got == wanted)
		return;
	failed = 1;
	printf("%s: %d, not %d\n", what, got, wanted);
}

/* The events the worker gets when it comes back for more */
static int next_batch(void)
{
	struct wq_kevent_data* mine = asked;
	asked = NULL;
	mine->nevents = 0;
	mine->returned(mine);
	return batch();
}

/* An event of a source on no workloop, while no worker has it yet */
static int outside(int deletion)
{
	struct kevent_qos_s ch = knote(EV_ADD | EV_ENABLE), event = knote(0);
	struct kevent64_s receipt;

	answer = 0;
	wq_apply_changes(&ch, 1, &receipt, 0);
	wq_deliver(&event, 1, 0);
	ch = knote(EV_DELETE);
	answer = deletion;
	wq_apply_changes(&ch, 1, &receipt, 0);
	const int wanted = deletion == EINPROGRESS;
	expect("events of a batch after the deletion", batch(), wanted);
	if (wanted && !failed)
		expect("its flags", asked->events[0].flags, SOURCE | EV_ONESHOT);
	return failed;
}

/* The answer to a change of a source on no workloop */
static int say(struct kevent_qos_s ch, int flags, int kqueue_says)
{
	struct kevent64_s receipt;

	ch.flags |= flags;
	answer = kqueue_says;
	return wq_apply_changes(&ch, 1, &receipt, 0) == 1 ? receipt.data : -1;
}
static struct kevent_qos_s source(int filter, uint64_t ident, uint64_t udata)
{
	return (struct kevent_qos_s) { .ident = ident, .filter = filter, .flags = SOURCE, .udata = udata };
}

/* The kqueue refuses file watches: nobody deletes those, and nothing of them may stay */
static int refused(int error)
{
	struct kevent_qos_s good = source(EVFILT_VNODE, 7, 0x100), bad, late = source(EVFILT_MACHPORT, 0x903, 0x200);

	expect("add", say(good, EV_ADD | EV_ENABLE, 0), 0);
	for (int i = 0; i < 5000; i++) {
		bad = source(EVFILT_VNODE, 8 + i % 50, 0x1000 + 16 * i);
		expect("a refused add", say(bad, EV_ADD | EV_ENABLE, error), error);
		expect("a refused source is live", wq_knote_live(&bad), 0);
	}
	expect("add after them", say(late, EV_ADD | EV_ENABLE, 0), 0);
	expect("the last source is live", wq_knote_live(&late), 1);
	expect("delete", say(late, EV_DELETE, 0), 0);
	expect("the deleted source is live", wq_knote_live(&late), 0);
	/* one that was there before is still there */
	expect("a change that is refused", say(good, EV_ADD | EV_ENABLE, error), error);
	expect("the first source is live", wq_knote_live(&good), 1);
	return failed;
}

/* As many sources as a process likes. Each keeps its own workloop, and its own mark of a deferred delete */
#define MANY 5000
static struct kevent_qos_s nth(int i)
{
	/* ports, some of them with two sources; files; and timers, of which each workloop has one with the same number */
	struct kevent_qos_s ev = i % 100 == 0 ? source(EVFILT_TIMER, 0x10, 0x100000 + i) : i % 3 == 0 ? source(EVFILT_VNODE, 3 + i % 500, 0x100000 + i)
		: source(EVFILT_MACHPORT, 0x103 + (i / 2) * 0x100, 0x100000 + i);
	ev.qos = 1 + i;
	return ev;
}
static uint64_t home(int i) { return i % 5 == 1 ? 0 : QUEUE + 0x100 * i; }
static int many(int unused)
{
	struct kevent_qos_s ev, one = source(EVFILT_MACHPORT, 0x99999903, 0x100);
	struct kevent64_s receipt;
	uint64_t workloop;

	for (int turn = 0; turn < 2 && !failed; turn++) {
		answer = 0;
		for (int i = 0; i < MANY; i++) {
			ev = nth(i);
			ev.flags |= EV_ADD | EV_ENABLE;
			wq_apply_changes(&ev, 1, &receipt, home(i));
			expect("add", receipt.data, 0);
		}
		answer = EINPROGRESS;
		for (int i = 0; i < MANY; i += 7) {
			ev = nth(i);
			ev.flags |= EV_DELETE;
			wq_apply_changes(&ev, 1, &receipt, home(i));
		}
		answer = 0;
		for (int i = 0; i < MANY && !failed; i++) {
			ev = nth(i);
			ev.qos = 0;
			ev.ident = wl_kq_ident(home(i), &ev); /* as the kqueue has it */
			expect("it is live", wq_knote_live(&ev), 1);
			expect("its qos", wq_qos_lookup(&ev, &workloop), 1 + i);
			expect("its workloop", workloop == home(i), 1);
			expect("its number", ev.ident == nth(i).ident, 1);
			wq_mark_last(&ev, 1);
			expect("its last event says so", !!(ev.flags & EV_ONESHOT), i % 7 == 0);
		}
		for (int i = turn; i < MANY && !failed; i += 2) { /* (the second turn finds half of them already there) */
			ev = nth(i);
			ev.flags |= EV_DELETE | EV_ENABLE;
			wq_apply_changes(&ev, 1, &receipt, home(i));
			ev = nth(i);
			expect("it is live after its end", wq_knote_live(&ev), 0);
			ev = nth(i ^ 1);
			expect("its neighbour is live", wq_knote_live(&ev), 1);
		}
	}
	/* without memory for one more it is refused, as XNU does it, and the others stay */
	no_memory = true;
	int n = 0, error = 0;
	while (n < 100000 && !error) {
		one.udata = 0x1000000 + n;
		if (!(error = say(one, EV_ADD | EV_ENABLE, 0)))
			n++;
	}
	expect("the answer without memory", error, ENOMEM);
	expect("a source that had no memory is live", wq_knote_live(&one), 0);
	one.udata = 0x1000000;
	expect("the first one is live", wq_knote_live(&one), 1);
	expect("delete", say(one, EV_DELETE, 0), 0);
	one.udata = 0x1000000 + n;
	expect("then there is room for it", say(one, EV_ADD | EV_ENABLE, 0), 0);
	return failed;
}

/* A file is closed: its sources are gone, and only they. Then the process is forked */
static int closed(int file)
{
	static const int files[] = { EVFILT_READ, EVFILT_WRITE, EVFILT_VNODE, EVFILT_SOCK, EVFILT_EXCEPT };
	struct kevent_qos_s ev, port = source(EVFILT_MACHPORT, file, 0x100);

	expect("add", say(port, EV_ADD | EV_ENABLE, 0), 0);
	for (int i = 0; i < 400; i++)
		say(source(files[i % 5], file + i / 5 % 2, 0x1000 + i), EV_ADD | EV_ENABLE, 0);
	wq_qos_closed_fd(file);
	for (int i = 0; i < 400; i++) {
		ev = source(files[i % 5], file + i / 5 % 2, 0x1000 + i);
		expect("a file's source is live", wq_knote_live(&ev), i / 5 % 2);
	}
	expect("the port's source is live", wq_knote_live(&port), 1);

	/* another thread has the lock while this one forks */
	libsimple_lock_lock(&wq_qos_lock);
	wq_qos_atfork_child();
	wq_qos_closed_fd(file + 1);
	expect("the parent's source is live in a child", wq_knote_live(&port), 0);
	for (int i = 0; i < 1000; i++) {
		ev = source(files[i % 5], i, 0x1000 + i);
		expect("add in a child", say(ev, EV_ADD | EV_ENABLE, 0), 0);
		expect("its source is live", wq_knote_live(&ev), 1);
		wq_qos_closed_fd(i);
		expect("its source is live after the close", wq_knote_live(&ev), 0);
	}
	return failed;
}

/* A file is closed while the last event of a source's deferred delete waits for a worker: the event still comes */
static int closing(int on_workloop)
{
	struct kevent_qos_s canceled = source(EVFILT_READ, 7, 0x100), other = source(EVFILT_WRITE, 7, 0x200);
	struct kevent64_s receipt;
	const uint64_t id = on_workloop ? QUEUE : 0;

	answer = 0;
	canceled.flags |= EV_ADD | EV_ENABLE;
	wq_apply_changes(&canceled, 1, &receipt, id);
	expect("add", receipt.data, 0);
	expect("add another", say(other, EV_ADD | EV_ENABLE, 0), 0);
	canceled.flags = SOURCE;
	if (on_workloop)
		wl_post_event(QUEUE, &canceled);
	else
		wq_deliver(&canceled, 1, 0);
	expect("delete", say(canceled, EV_DELETE, EINPROGRESS), EINPROGRESS);
	wq_qos_closed_fd(7);
	expect("the other source is live", wq_knote_live(&other), 0);
	expect("events after the close", batch(), 1);
	if (failed)
		return 1;
	expect("the event's flags", asked->events[0].flags, SOURCE | EV_ONESHOT);
	expect("the owner's delete", say(canceled, EV_DELETE | EV_ENABLE, ENOENT), ENOENT);
	expect("the source is live after its end", wq_knote_live(&canceled), 0);
	return failed;
}

/*
 * A file's source on a workloop ends with an event that says so, and its file is closed. The next file has the same number,
 * and its source the same address, but it is on no workloop
 */
static int followed(int error)
{
	struct kevent_qos_s ended = source(EVFILT_READ, 9, 0x100), next = ended;
	struct kevent64_s receipt;
	uint64_t workloop;

	ended.flags |= EV_ADD | EV_ENABLE;
	ended.qos = 5;
	answer = 0;
	wq_apply_changes(&ended, 1, &receipt, QUEUE);
	expect("add", receipt.data, 0);
	expect("delete", say(next, EV_DELETE, EINPROGRESS), EINPROGRESS);
	expect("the late enable", say(next, EV_ENABLE, 0), 0);
	ended.flags = SOURCE | EV_ONESHOT | EV_DELETE;
	wq_deliver(&ended, 1, 0);
	expect("a worker's events", batch(), 1);
	wq_qos_closed_fd(9);
	expect("and when the worker didn't start before the close", batch(), 1);

	expect("add the next one", say(next, EV_ADD | EV_ENABLE, error), error);
	expect("it is live", wq_knote_live(&next), error == 0);
	if (error == 0) {
		expect("its qos", wq_qos_lookup(&next, &workloop), 0);
		expect("its workloop", workloop, 0);
		wq_mark_last(&next, 1);
		expect("its event's flags", next.flags, SOURCE);
	}
	return failed;
}

/*
 * The worker of a workloop comes back with a change that is refused, or asks for more events itself (kevent_id with room
 * for some), while the last event of a deferred delete waits. That event says so; the refused change, which goes back to
 * the worker as well, is no event and keeps the flags it had.
 */
static int worker(int asks)
{
	struct kevent_qos_s event = knote(0), got[4];

	expect("add", change(EV_ADD | EV_ENABLE, 0), 0);
	wl_post_event(QUEUE, &event);
	expect("a worker's events", batch(), 1);
	if (failed)
		return 1;
	wl_post_event(QUEUE, &event);
	if (asks) {
		expect("delete", change(EV_DELETE, EINPROGRESS), EINPROGRESS);
		expect("events it gets", sys_kevent_id(QUEUE, NULL, 0, got, 4, NULL, NULL, KEVENT_FLAG_WORKLOOP), 1);
		expect("the event's flags", got[0].flags, SOURCE | EV_ONESHOT);
		return failed;
	}
	struct wq_kevent_data* mine = asked;
	asked = NULL;
	mine->events[0] = knote(EV_DELETE);
	mine->nevents = 1;
	answer = EINPROGRESS;
	mine->returned(mine);
	expect("the answer and the event", batch(), 2);
	if (failed)
		return 1;
	expect("the answer", asked->events[0].data, EINPROGRESS);
	expect("the answer's flags", asked->events[0].flags, SOURCE | EV_DELETE | EV_ERROR);
	expect("the event's flags", asked->events[1].flags, SOURCE | EV_ONESHOT);
	return failed;
}

/* A deferred delete can end with an event that says so (EV_DELETE). Nobody deletes such a source, and its place is free again */
static int ended(int unused)
{
	const uint32_t size = wq_qos_size;
	struct kevent_qos_s keeps[100], ev;

	for (int i = 0; i < 100; i++)
		expect("add", say(keeps[i] = source(EVFILT_MACHPORT, 0x3 + 0x100 * i, 0x100), EV_ADD | EV_ENABLE, 0), 0);
	for (int i = 0; i < 5000 && !failed; i++) {
		ev = source(EVFILT_MACHPORT, 0x100003 + 0x100 * i, 0x1000 + 16 * i);
		expect("add", say(ev, EV_ADD | EV_ENABLE, 0), 0);
		expect("delete", say(ev, EV_DELETE, EINPROGRESS), EINPROGRESS);
		expect("the late enable", say(ev, EV_ENABLE, 0), 0);
		if (i % 10 == 0) { /* its owner was faster: the event is for nobody */
			struct kevent_qos_s last = ev;
			last.flags |= EV_ONESHOT | EV_DELETE;
			wq_deliver(&last, 1, 0);
			expect("delete", say(ev, EV_DELETE, ENOENT), ENOENT);
			expect("events of a deleted source", batch(), 0);
			continue;
		}
		ev.flags |= EV_ONESHOT | EV_DELETE;
		wq_deliver(&ev, 1, 0);
		expect("a worker's events", batch(), 1);
		expect("and when the worker didn't start", batch(), 1);
		if (failed)
			break;
		expect("the event's flags", asked->events[0].flags, SOURCE | EV_ONESHOT | EV_DELETE);
		asked->nevents = 0;
		asked->returned(asked);
	}
	expect("the table's size", wq_qos_size, 2 * size);
	for (int i = 0; i < 100; i++)
		expect("another source is live", wq_knote_live(&keeps[i]), 1);
	return failed;
}

/*
 * The port of a source has vanished. While that event waits for a worker, the delete takes it back and is finished, and the
 * event beside it stays. Once a worker has it, the delete is deferred like any other.
 */
static int vanished(int workloop)
{
	struct kevent_qos_s sources[] = { knote(0), knote(0), knote(0) }, events[3], ch;
	struct kevent64_s receipt;

	for (int turn = 0; turn < 2 * WQ_BATCH_SLOTS && !failed; turn++) {
		answer = ended_knotes = 0;
		for (int i = 0; i < 3; i++) {
			sources[i].ident += 0x100 * i;
			sources[i].udata += 0x10 * i;
			ch = sources[i];
			ch.flags |= EV_ADD | EV_ENABLE | EV_VANISHED;
			wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
			events[i] = sources[i];
			events[i].flags |= EV_ONESHOT | (i == 1 ? 0 : EV_VANISHED);
		}
		if (workloop)
			for (int i = 0; i < 3; i++)
				wl_post_event(QUEUE, &events[i]);
		else
			wq_deliver(events, 3, 0);
		answer = EINPROGRESS;
		ch = sources[0];
		ch.flags |= EV_DELETE;
		wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		expect("the delete of the vanished port's source", receipt.data, 0);
		expect("the knote is gone", ended_knotes, 1);
		expect("the source is live", wq_knote_live(&sources[0]), 0);
		ch = sources[1];
		ch.flags |= EV_DELETE;
		wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		expect("the delete of a source with a message", receipt.data, EINPROGRESS);
		expect("its source is live", wq_knote_live(&sources[1]), 1);
		expect("events for the worker", batch(), 2);
		if (failed)
			break;
		expect("the first one is the message", asked->events[0].udata == sources[1].udata, 1);
		expect("its flags", asked->events[0].flags, SOURCE | EV_ONESHOT);
		/* the worker has the other vanished port's event */
		ch = sources[2];
		ch.flags |= EV_DELETE;
		wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		expect("the delete when a worker has the event", receipt.data, EINPROGRESS);
		expect("knotes that are gone", ended_knotes, 1);
		/* the owners end both, and then the one that is alone: no worker gets anything */
		answer = 0;
		for (int i = 1; i < 3; i++) {
			ch = sources[i];
			ch.flags |= EV_DELETE | EV_ENABLE;
			wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		}
		expect("events afterwards", next_batch(), 0);
		ch = sources[0];
		ch.flags |= EV_ADD | EV_ENABLE | EV_VANISHED;
		wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		if (workloop)
			wl_post_event(QUEUE, &events[0]);
		else
			wq_deliver(events, 1, 0);
		answer = EINPROGRESS;
		ch = sources[0];
		ch.flags |= EV_DELETE;
		wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		expect("the delete of the only one", receipt.data, 0);
		expect("events after that", batch(), 0);
		asked = NULL;
		for (int i = 0; i < 3; i++)
			sources[i] = knote(0);
	}
	expect("free places for batches", wq_batch_free_sem, WQ_BATCH_SLOTS);
	return failed;
}

/*
 * No thread could be created for the event of a vanished port, and it waits again: a delete finds it there. One that came
 * in between was deferred, and so is one that comes while the manager thread has the event. Then it is an event like any
 * other, for a canceled Mach channel can't take EV_VANISHED.
 */
static int again(int workloop)
{
	const struct kevent_qos_s event = knote(EV_ONESHOT | EV_VANISHED);
	struct kevent_qos_s ch, sent;
	struct kevent64_s receipt;

	for (int when = 0; when < 3 && !failed; when++) { /* the delete: after the failed start, during it, before the event is queued */
		ch = knote(EV_ADD | EV_ENABLE | EV_VANISHED);
		answer = ended_knotes = 0;
		wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		sent = event;
		answer = EINPROGRESS;
		ch = knote(EV_DELETE);
		if (when == 2)
			wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		if (workloop)
			wl_post_event(QUEUE, &sent);
		else
			wq_deliver(&sent, 1, 0);
		if (when < 2) {
			expect("events for the first thread", batch(), 1);
			expect("its flags", asked->events[0].flags, SOURCE | EV_ONESHOT | EV_VANISHED);
			if (when == 1)
				wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
			if (asked->not_started != NULL)
				asked->not_started(asked);
			if (when == 0)
				wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		}
		expect("the delete", receipt.data, when == 0 ? 0 : EINPROGRESS);
		expect("the knote is gone", ended_knotes, when == 0);
		expect("events for the next thread", batch(), when == 0 ? 0 : 1);
		if (when > 0 && !failed) {
			expect("the last event's flags", asked->events[0].flags, SOURCE | EV_ONESHOT);
			ch = knote(EV_DELETE | EV_ENABLE);
			wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
			expect("events afterwards", next_batch(), 0);
		}
		if (failed)
			printf("(%d)\n", when);
	}
	expect("free places for batches", wq_batch_free_sem, WQ_BATCH_SLOTS);
	return failed;
}

/* The delete and the worker's start at the same moment: either the source is deleted, or the worker has its event */
static int here, got;
static void both(void) /* (a barrier's futex would let one of them go much later) */
{
	const int turn = __atomic_load_n(&here, __ATOMIC_ACQUIRE) / 2;
	__atomic_add_fetch(&here, 1, __ATOMIC_ACQ_REL);
	for (long spins = 0; __atomic_load_n(&here, __ATOMIC_ACQUIRE) / 2 == turn; spins++)
		if (spins > 20000)
			sched_yield();
}
static void* starts(void* unused)
{
	for (;;) {
		both();
		if (asked == NULL)
			return NULL;
		got = batch();
		both();
	}
}
static int race(int workloop)
{
	struct kevent_qos_s ch, event = knote(EV_ONESHOT | EV_VANISHED);
	struct kevent64_s receipt;
	int deleted = 0, deferred = 0, wrong = 0;
	const time_t begin = time(NULL);
	pthread_t worker;

	pthread_create(&worker, NULL, starts, NULL);
	/* (a busy machine may leave the two threads little time together) */
	for (int i = 0; i < 20000 && time(NULL) < begin + (deleted > 0 && deferred > 0 ? 5 : 15); i++) {
		ch = knote(EV_ADD | EV_ENABLE);
		answer = 0;
		wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		if (workloop)
			wl_post_event(QUEUE, &event);
		else
			wq_deliver(&event, 1, 0);
		answer = EINPROGRESS;
		ch = knote(EV_DELETE);
		both();
		for (volatile int wait = i % 200; wait > 0; wait--);
		wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
		both();
		(receipt.data == 0 ? deleted++ : deferred++);
		wrong += (receipt.data == 0) != (got == 0);
		if (got != 0) { /* the worker's libdispatch ends it */
			ch = knote(EV_DELETE | EV_ENABLE);
			wq_apply_changes(&ch, 1, &receipt, workloop ? QUEUE : 0);
			asked->nevents = 0;
			asked->returned(asked);
		}
	}
	asked = NULL;
	both();
	pthread_join(worker, NULL);
	expect("deleted and delivered, or neither", wrong, 0);
	printf("%d deleted, %d delivered\n", deleted, deferred);
	expect("both came first at times", deleted > 0 && deferred > 0, 1);
	return failed;
}

int main(int argc, char** argv)
{
	const int deletion = atoi(argv[1]);
	struct kevent_qos_s event = knote(0);

	if (argc > 2) {
		static const struct { const char* name; int (*run)(int); } parts[] = { { "outside", outside }, { "vanished", vanished }, { "race", race }, { "again", again }, { "refused", refused }, { "many", many }, { "closed", closed }, { "closing", closing }, { "followed", followed }, { "worker", worker }, { "ended", ended } };
		for (unsigned i = 0; i < sizeof(parts) / sizeof(parts[0]); i++)
			if (!strcmp(argv[2], parts[i].name))
				return parts[i].run(deletion);
		return 2;
	}
	expect("add", change(EV_ADD | EV_ENABLE, 0), 0);
	wl_post_event(QUEUE, &event);
	expect("a worker's events", batch(), 1);
	if (failed)
		return 1;

	/* while it is busy, the next event comes in and waits, and another thread deletes the source, twice */
	wl_post_event(QUEUE, &event);
	expect("delete", change(EV_DELETE, deletion), deletion);
	if (deletion == EINPROGRESS)
		expect("delete again", change(EV_DELETE, deletion), deletion);
	expect("events after the deletion", next_batch(), deletion == EINPROGRESS ? 1 : 0);

	if (deletion == EINPROGRESS && !failed) {
		expect("the last event's flags", asked->events[0].flags, SOURCE | EV_ONESHOT);
		/* the owner has it and ends the source: what comes now is for nobody */
		wl_post_event(QUEUE, &event);
		expect("the owner's delete", change(EV_DELETE | EV_ENABLE, 0), 0);
		wl_post_event(QUEUE, &event);
		expect("events after the end", next_batch(), 0);

		/* a new source in the same place has nothing of it */
		expect("add again", change(EV_ADD | EV_ENABLE, 0), 0);
		wl_post_event(QUEUE, &event);
		expect("a worker's events", batch(), 1);
		expect("the new source's flags", asked->events[0].flags, SOURCE);
	}
	return failed;
}
'''


class DeferredDelete(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        source = Path(cls.tmp.name) / 'test.c'
        cls.binary = source.with_suffix('')
        source.write_text(HARNESS.replace('@SOURCE@', emulation()))
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-g', '-w', '-fsanitize=address,undefined', '-D_GNU_SOURCE',
                        '-o', str(cls.binary), str(source), '-lpthread'], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, answer, *where):
        run = subprocess.run([str(self.binary), str(answer), *where], capture_output=True, text=True, timeout=20)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr[-3000:])

    def test_deferred_delete_keeps_the_event(self):
        self.check(115)  # EINPROGRESS

    def test_no_event_after_any_other_answer(self):
        for answer in (0, 2, 9, 12):  # deleted, ENOENT, EBADF, ENOMEM
            with self.subTest(answer=answer):
                self.check(answer)

    def test_a_vanished_port_in_a_workloop(self):
        self.check(1, 'vanished')

    def test_a_vanished_port_outside_of_a_workloop(self):
        self.check(0, 'vanished')

    def test_a_vanished_port_while_a_worker_starts(self):
        for workloop in (1, 0):
            with self.subTest(workloop=workloop):
                self.check(workloop, 'race')

    def test_a_vanished_port_when_no_thread_can_be_created(self):
        for workloop in (1, 0):
            with self.subTest(workloop=workloop):
                self.check(workloop, 'again')

    def test_event_outside_of_a_workloop(self):
        for answer in (115, 0, 2, 9, 12):
            with self.subTest(answer=answer):
                self.check(answer, 'outside')

    def test_refused_sources_leave_nothing(self):
        for answer in (22, 9):  # EINVAL, EBADF
            with self.subTest(answer=answer):
                self.check(answer, 'refused')

    def test_any_number_of_sources(self):
        self.check(0, 'many')

    def test_closed_files_and_children(self):
        self.check(5, 'closed')

    def test_a_file_closed_before_the_last_event(self):
        for on_workloop in (0, 1):
            with self.subTest(on_workloop=on_workloop):
                self.check(on_workloop, 'closing')

    def test_a_source_after_one_that_ended(self):
        for error in (0, 9):  # EBADF
            with self.subTest(error=error):
                self.check(error, 'followed')

    def test_the_last_event_beside_a_refused_change(self):
        self.check(0, 'worker')

    def test_the_last_event_of_a_worker_that_asks(self):
        self.check(1, 'worker')

    def test_a_source_that_ends_with_an_event(self):
        self.check(0, 'ended')


if __name__ == '__main__':
    unittest.main()
