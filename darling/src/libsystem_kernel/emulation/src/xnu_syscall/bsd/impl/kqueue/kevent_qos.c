#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kevent_qos.h>

#include <stddef.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/mman.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kqueue.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kevent64.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

static int default_kq = -1;

extern void* memmove(void* dst, const void* src, __SIZE_TYPE__ n);
extern void* memcpy(void* dst, const void* src, __SIZE_TYPE__ n);
extern void* memset(void* dst, int c, __SIZE_TYPE__ n);

static void kevent_qos_to_64(const struct kevent_qos_s *ev, struct kevent64_s* ev64);
static void kevent_64_to_qos(const struct kevent64_s* ev64, struct kevent_qos_s *ev);

#ifndef VARIANT_DYLD
#include <libsimple/lock.h>
#include <pthread/tsd_private.h>

extern bool darling_foreign_libsystem(void);
extern void* darling_foreign_hook(const char* name);

static long kevent_qos_workq_async(const struct kevent_qos_s* changelist, int nchanges,
		struct kevent_qos_s* eventlist, int nevents, void* data_out, unsigned long* data_available, unsigned int flags);
#endif

// x86Sim: NOTE_WL_SYNC_IPC knotes (dispatch's sync IPC handoff) only lend the waiter's
// priority to the servicer of a Mach port; there is no priority inheritance here, so they
// are accepted and ignored (failing them makes libdispatch crash)
static int is_sync_ipc(const struct kevent_qos_s* ch)
{
	return ch->filter == EVFILT_WORKLOOP && (ch->fflags & NOTE_WL_SYNC_IPC);
}

static int drop_sync_ipc(const struct kevent_qos_s* changelist, int nchanges, struct kevent_qos_s* out)
{
	int n = 0;
	for (int i = 0; i < nchanges; i++)
		if (!is_sync_ipc(&changelist[i]))
			out[n++] = changelist[i];
	return n;
}

long sys_kevent_qos(int	kq, const struct kevent_qos_s *changelist, int nchanges,
			struct	kevent_qos_s *eventlist, int nevents,
			void* data_out, unsigned long* data_available, unsigned int flags)
{
	int rv;
	struct kevent64_s* changelist64 = NULL;
	struct kevent64_s* eventlist64 = NULL;
	struct wq_kevent_data wq_kevent = {0};
	struct timespec polling_timeout = {};

	if ((kq == -1) != !!(flags & KEVENT_FLAG_WORKQ))
		return -EINVAL;

	if (changelist != NULL && nchanges > 0)
	{
		struct kevent_qos_s* kept = (struct kevent_qos_s*) __builtin_alloca(nchanges * sizeof(*kept));
		nchanges = drop_sync_ipc(changelist, nchanges, kept);
		changelist = kept;
	}

	if (default_kq == -1)
	{
		default_kq = sys_kqueue();
		sys_fcntl(default_kq, F_SETFD, FD_CLOEXEC);
	}

#ifndef VARIANT_DYLD
	if ((flags & KEVENT_FLAG_WORKQ) && darling_foreign_libsystem())
		return kevent_qos_workq_async(changelist, nchanges, eventlist, nevents, data_out, data_available, flags);
#endif

	if (changelist != NULL && nchanges > 0)
	{
		int i;

		changelist64 = (struct kevent64_s*) __builtin_alloca(nchanges * sizeof(struct kevent64_s));
		for (i = 0; i < nchanges; i++)
			kevent_qos_to_64(&changelist[i], &changelist64[i]);
	}
	if (eventlist != NULL && nevents > 0)
		eventlist64 = (struct kevent64_s*) __builtin_alloca(nevents * sizeof(struct kevent64_s));
	if (nevents == 0 && (flags & KEVENT_FLAG_WORKQ))
	{
		eventlist = (struct kevent_qos_s*) __builtin_alloca(nevents * sizeof(struct kevent_qos_s));
		nevents = 1;
		eventlist64 = (struct kevent64_s*) __builtin_alloca(nevents * sizeof(struct kevent64_s));
	}

	rv = sys_kevent64(kq, changelist64, nchanges, eventlist64, nevents, flags, (flags & KEVENT_FLAG_IMMEDIATE) ? &polling_timeout : NULL);

	if (rv > 0)
	{
		int i;

		for (i = 0; i < rv; i++)
			kevent_64_to_qos(&eventlist64[i], &eventlist[i]);
	}

	if (flags & KEVENT_FLAG_WORKQ)
	{
		// Pass to workqueue and wait
		wq_kevent.sem = 0;
		wq_kevent.events = eventlist;
		wq_kevent.nevents = rv;

		sys_workq_kernreturn(WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, &wq_kevent, 1, 0);
		
		// __simple_printf("waiting for workq processing\n");
		sem_down(&wq_kevent.sem, -1);

		rv = wq_kevent.nevents;
		memmove(eventlist, wq_kevent.events, rv * sizeof(struct kevent_qos_s));
		// __simple_printf("workq done processing, returning %d to caller\n", rv);
	}
	
	return rv;
}


void kevent_qos_to_64(const struct kevent_qos_s *ev, struct kevent64_s* ev64)
{
	ev64->ident = ev->ident;
	ev64->filter = ev->filter;
	ev64->flags = ev->flags;
	ev64->fflags = ev->fflags;
	ev64->data = ev->data;
	ev64->udata = ev->udata;
	ev64->ext[0] = ev->ext[0];
	ev64->ext[1] = ev->ext[1];
}

void kevent_64_to_qos(const struct kevent64_s* ev64, struct kevent_qos_s *ev)
{
	ev->ident = ev64->ident;
	ev->filter = ev64->filter;
	ev->flags = ev64->flags;
	ev->qos = 0;
	ev->fflags = ev64->fflags;
	ev->data = ev64->data;
	ev->udata = ev64->udata;
	ev->ext[0] = ev64->ext[0];
	ev->ext[1] = ev64->ext[1];
	ev->ext[2] = ev->ext[3] = 0;
}

#ifndef VARIANT_DYLD
/*
 * XNU-style kevent workqueue for foreign libSystems (the iOS simulator's
 * libdispatch requires WORKQ_FEATURE_KEVENT):
 *
 * - KEVENT_FLAG_WORKQ calls only register/modify knotes on the process's
 *   workq kqueue and return immediately (with KEVENT_FLAG_ERROR_EVENTS, only
 *   the errors are returned).
 * - A manager thread waits on that kqueue and hands each batch of fired
 *   events to a workqueue thread (WQ_FLAG_THREAD_KEVENT). The changes that
 *   thread passes back with WQOPS_THREAD_KEVENT_RETURN (re-arming etc.) are
 *   applied before waiting again.
 *
 * Batches run in parallel, as XNU runs them (x86Sim, Input 3: see wq_deliver).
 */

#define WQ_KEVENT_BATCH 16
#define WQ_KEVENT_RETURN_MAX 64
// pthread priority for QOS_CLASS_DEFAULT (thread QoS 4), unspecified relative priority
#define WQ_KEVENT_PRIORITY 0x8ff
#define PTHREAD_PRIORITY_EVENT_MANAGER_FLAG 0x02000000
#define WQ_QOS_FIRST 256 // places to begin with; twice as many each time they are used up

#define WQDBG(...) // __simple_printf(__VA_ARGS__)

static libsimple_once_t wq_manager_once = LIBSIMPLE_ONCE_INITIALIZER;

static void wl_post_event(uint64_t id, const struct kevent_qos_s* ev);
void wq_dbg_line(const char* what, long a, long b, long c);

// kevent64 has no qos field, so remember each knote's qos (it decides
// whether an event goes to the event manager thread) by (ident, filter, udata)
struct wq_knote_qos
{
	uint64_t ident;
	uint64_t udata;
	int16_t filter; // 0: a free place
	bool last; // x86Sim: its delete was deferred (wq_mark_last)
	uint8_t over; // x86Sim: 1: a worker has the event that says it is gone, and nobody will delete it; 2: for a while
	uint32_t qos;
	// workloop the knote was registered on with kevent_id (0: the workq kqueue)
	uint64_t workloop;
	// x86Sim: its ident in the shared kqueue (wl_kq_ident: a workloop's timers get one of their own)
	uint64_t kq_ident;
	uint32_t next; // the next one in its chain or among the free places: number + 1, 0: none
};

/*
 * x86Sim (2026-11-13): on XNU every workloop is a kqueue of its own, so libdispatch gives the timers of each workloop
 * and the event manager's the same ident (DISPATCH_TIMER_IDENT). Here all of them are knotes of the one workq
 * kqueue, which has one knote per (ident, filter): re-arming the manager's timer took over the knote a workloop had
 * just armed, and that workloop's timers never fired again until something else re-armed them. PineBoard's startup
 * work then waited 25-30 s (the TV's "hot black" stayed up until the 30 s attention timeout) or for good (a boot
 * stuck black). A timer's ident means nothing to the kernel: a workloop's timer gets its own in the shared kqueue,
 * and its events go back to the workloop with the ident it registered (wq_qos_lookup).
 */
static uint64_t wl_kq_ident(uint64_t workloop, const struct kevent_qos_s* ch)
{
	if (workloop == 0 || ch->filter != EVFILT_TIMER)
		return ch->ident;
	return 0x7000000000000000ull | ((workloop << 8) & 0x0fffffffffffff00ull) | (ch->ident & 0xff);
}
/*
 * x86Sim: the table has room for every knote the process has. It had 1024 places, and once they were used up nobody knew
 * any more which knotes were live, on which workloop, or deleted: events went to freed sources and to the wrong threads.
 * Several times for each event it is asked for one knote, so they are in chains by ident and filter.
 */
static struct wq_knote_qos wq_qos_first[WQ_QOS_FIRST];
static uint32_t wq_qos_first_heads[WQ_QOS_FIRST];
static struct wq_knote_qos* wq_qos_table = wq_qos_first;
static uint32_t* wq_qos_heads = wq_qos_first_heads;
static uint32_t wq_qos_size = WQ_QOS_FIRST; // places, and chains: a power of 2
static uint32_t wq_qos_top; // places that were ever used
static uint32_t wq_qos_free;
static uint32_t wq_qos_files; // entries whose ident is the number of an open file
static libsimple_lock_t wq_qos_lock = LIBSIMPLE_LOCK_INITIALIZER;

// The filters whose ident is the number of an open file
static const int16_t wq_file_filters[] = { EVFILT_READ, EVFILT_WRITE, EVFILT_VNODE, EVFILT_SOCK, EVFILT_EXCEPT };
#define WQ_FILE_FILTERS (sizeof(wq_file_filters) / sizeof(wq_file_filters[0]))

static uint32_t wq_is_file(int16_t filter)
{
	for (unsigned i = 0; i < WQ_FILE_FILTERS; i++)
		if (wq_file_filters[i] == filter)
			return 1;
	return 0;
}

static uint32_t* wq_qos_chain(uint64_t ident, int16_t filter)
{
	// timers are all in one: one of a workloop is looked for by either of its two idents (wl_kq_ident), and there are few
	uint64_t h = filter == EVFILT_TIMER ? 0 : ident;

	h = (h ^ ((uint64_t) (uint16_t) filter << 48)) * 0x9e3779b97f4a7c15ull;
	return &wq_qos_heads[(h >> 32) & (wq_qos_size - 1)];
}

static struct wq_knote_qos* wq_qos_find_locked(uint64_t ident, int16_t filter, uint64_t udata)
{
	struct wq_knote_qos* by_ident = NULL;
	uint32_t n;

	for (n = *wq_qos_chain(ident, filter); n != 0; n = wq_qos_table[n - 1].next)
	{
		struct wq_knote_qos* e = &wq_qos_table[n - 1];
		if ((e->ident != ident && e->kq_ident != ident) || e->filter != filter)
			continue;
		if (e->udata == udata)
			return e;
		if (by_ident == NULL)
			by_ident = e; // the newest
	}
	return by_ident;
}

static void wq_qos_link_locked(struct wq_knote_qos* e)
{
	uint32_t* head = wq_qos_chain(e->ident, e->filter);

	e->next = *head;
	*head = (uint32_t) (e - wq_qos_table) + 1;
}

static void wq_qos_grow_locked(void)
{
	const uint32_t size = wq_qos_size * 2;
	struct wq_knote_qos* old = wq_qos_table;
	struct wq_knote_qos* table = sys_mmap(NULL, size * (sizeof(*table) + sizeof(*wq_qos_heads)), PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANON, -1, 0);
	uint32_t i;

	if ((uintptr_t) table >= (uintptr_t) -4095)
		return;
	memcpy(table, old, wq_qos_top * sizeof(*table));
	wq_qos_table = table;
	wq_qos_heads = (uint32_t*) &table[size];
	wq_qos_size = size;
	for (i = 0; i < wq_qos_top; i++)
		if (table[i].filter != 0)
			wq_qos_link_locked(&table[i]);
	if (old != wq_qos_first)
		sys_munmap(old, size / 2 * (sizeof(*table) + sizeof(*wq_qos_heads)));
}

static void wq_qos_free_locked(struct wq_knote_qos* e)
{
	const uint32_t n = (uint32_t) (e - wq_qos_table) + 1;
	uint32_t* at = wq_qos_chain(e->ident, e->filter);

	while (*at != n)
		at = &wq_qos_table[*at - 1].next;
	*at = e->next;
	__atomic_fetch_sub(&wq_qos_files, wq_is_file(e->filter), __ATOMIC_RELAXED);
	e->filter = 0;
	e->over = 0;
	e->next = wq_qos_free;
	wq_qos_free = n;
}

// Frees the sources that ended with an event before the last time this was asked for: a worker that has just been given
// the event may still turn out not to start. How many there were
static uint32_t wq_qos_sweep_locked(void)
{
	uint32_t i, n = 0;

	for (i = 0; i < wq_qos_top; i++)
	{
		if (wq_qos_table[i].over == 2)
		{
			wq_qos_free_locked(&wq_qos_table[i]);
			n++;
		}
		else if (wq_qos_table[i].over == 1)
			wq_qos_table[i].over = 2;
	}
	return n;
}

static struct wq_knote_qos* wq_qos_new_locked(void)
{
	struct wq_knote_qos* e;

	if (wq_qos_free == 0 && wq_qos_top == wq_qos_size && wq_qos_sweep_locked() < wq_qos_size / 4)
		wq_qos_grow_locked(); // without memory the places that are free now have to do
	if (wq_qos_free != 0)
	{
		e = &wq_qos_table[wq_qos_free - 1];
		wq_qos_free = e->next;
		return e;
	}
	return wq_qos_top < wq_qos_size ? &wq_qos_table[wq_qos_top++] : NULL;
}

enum wq_qos_change { WQ_QOS_THERE, WQ_QOS_MADE, WQ_QOS_NO_MEMORY };

// What became of the change's entry: MADE if there was none before
static enum wq_qos_change wq_qos_record(const struct kevent_qos_s* ch, uint64_t workloop)
{
	enum wq_qos_change what = WQ_QOS_THERE;
	struct wq_knote_qos* e;

	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_find_locked(ch->ident, ch->filter, ch->udata);
	if (e != NULL && e->udata != ch->udata)
		e = NULL;
	if (e != NULL && e->over != 0 && (ch->flags & EV_ADD))
	{
		// a new source where one was that has ended: it has nothing of that one
		wq_qos_free_locked(e);
		e = NULL;
	}

	if (e != NULL)
	{
		if ((ch->flags & EV_ADD) || ch->qos != 0)
			e->qos = ch->qos;
		if (ch->flags & EV_ADD)
		{
			if (workloop != 0)
				e->workloop = workloop;
			e->kq_ident = wl_kq_ident(workloop, ch);
			e->last = false;
		}
	}
	else if (ch->flags & EV_ADD)
	{
		what = WQ_QOS_NO_MEMORY;
		if ((e = wq_qos_new_locked()) != NULL)
		{
			*e = (struct wq_knote_qos) {
				.ident = ch->ident,
				.udata = ch->udata,
				.filter = ch->filter,
				.qos = ch->qos,
				.workloop = workloop,
				.kq_ident = wl_kq_ident(workloop, ch),
			};
			wq_qos_link_locked(e);
			__atomic_fetch_add(&wq_qos_files, wq_is_file(e->filter), __ATOMIC_RELAXED);
			what = WQ_QOS_MADE;
		}
	}
	libsimple_lock_unlock(&wq_qos_lock);
	return what;
}

static void wq_qos_forget(const struct kevent_qos_s* ch)
{
	struct wq_knote_qos* e;

	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_find_locked(ch->ident, ch->filter, ch->udata);
	if (e != NULL && e->udata == ch->udata)
		wq_qos_free_locked(e);
	libsimple_lock_unlock(&wq_qos_lock);
}

// x86Sim: a file is about to be closed. Its knotes end with it (kqueue_closed_fd), and nobody has to delete them. But one
// whose delete was deferred still has its last event on the way to a worker, and its owner deletes it after that.
void wq_qos_closed_fd(int fd)
{
	if (__atomic_load_n(&wq_qos_files, __ATOMIC_RELAXED) == 0)
		return;
	libsimple_lock_lock(&wq_qos_lock);
	for (unsigned i = 0; i < WQ_FILE_FILTERS; i++)
	{
		uint32_t next;
		for (uint32_t n = *wq_qos_chain(fd, wq_file_filters[i]); n != 0; n = next)
		{
			struct wq_knote_qos* e = &wq_qos_table[n - 1];
			next = e->next;
			if (e->ident == (uint64_t) fd && e->filter == wq_file_filters[i] && !e->last)
				wq_qos_free_locked(e);
		}
	}
	libsimple_lock_unlock(&wq_qos_lock);
}

// x86Sim: a child has none of its parent's kqueues. Another thread may have had the lock when the process was forked.
void wq_qos_atfork_child(void)
{
	libsimple_lock_init(&wq_qos_lock);
	memset(wq_qos_first_heads, 0, sizeof(wq_qos_first_heads));
	wq_qos_table = wq_qos_first;
	wq_qos_heads = wq_qos_first_heads;
	wq_qos_size = WQ_QOS_FIRST;
	wq_qos_top = wq_qos_free = wq_qos_files = 0;
}

/*
 * x86Sim: is the knote an event was copied out for still registered? The manager thread
 * copies events out of libkqueue (for Mach ports that is when darlingserver hands over the
 * message, or a fake EV_VANISHED once the receive right is destroyed) and only then queues
 * them for a servicer. A knote deleted in between must not get the event: XNU drops a
 * deleted knote's activation with it. Delivered anyway, libdispatch merged it into a freed
 * unote ("API MISUSE: Resurrection of an object", backboardd) or into a mach channel it had
 * disconnected and whose port it had destroyed ("Unexpected EV_VANISHED", Spotlight): libxpc
 * cancels a connection (EV_DELETE succeeds), destroys the port, darlingserver reports it
 * vanished to the still-open kqchan, the manager reads that before the close is seen...
 * Called with wq_qos_lock held.
 */
static bool wq_knote_live_locked(const struct kevent_qos_s* ev)
{
	struct wq_knote_qos* e;

	e = wq_qos_find_locked(ev->ident, ev->filter, ev->udata);
	if (e == NULL)
		return false;
	return !(ev->flags & EV_UDATA_SPECIFIC) || e->udata == ev->udata;
}

static bool wq_knote_live(const struct kevent_qos_s* ev)
{
	bool live;
	libsimple_lock_lock(&wq_qos_lock);
	live = wq_knote_live_locked(ev);
	libsimple_lock_unlock(&wq_qos_lock);
	return live;
}

/*
 * x86Sim: a delete that gets EINPROGRESS is deferred, and the knote ends with the event that is on its way: that event
 * says EV_ONESHOT, as XNU's last one does. Only then does libdispatch ask for the delete again once it has the event of
 * a canceled Mach channel. libkqueue marks an event that it still has. One that waits for a worker by then is marked
 * here. Not EV_DELETE: the knote is still there until its owner's delete. If the event is that its port has vanished, it
 * doesn't say so any more: in XNU the delete wins, too, and libdispatch ends the program when a canceled Mach channel
 * gets EV_VANISHED.
 *
 * The worker's own thread looks, as the last thing before libdispatch has the event (wqueue_enter). In XNU it does so on
 * its way out of the kernel. Only the thread that asks for the worker looked (wq_batch_starting), and until the worker was
 * awake or created, a delete was deferred for good: libdispatch destroys the message of a canceled channel and doesn't look
 * at the channel again without the mark. The cancellation never ended (XPC connections on the main queue: 1 of 1,400).
 */
static void wq_delete_deferred(const struct kevent_qos_s* ch)
{
	struct wq_knote_qos* e;

	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_find_locked(ch->ident, ch->filter, ch->udata);
	if (e != NULL && e->udata == ch->udata)
		e->last = true;
	libsimple_lock_unlock(&wq_qos_lock);
}

void wq_mark_last(struct kevent_qos_s* events, int n)
{
	struct wq_knote_qos* e;
	int i;

	libsimple_lock_lock(&wq_qos_lock);
	for (i = 0; i < n; i++)
	{
		if (events[i].flags & EV_ERROR) // a change that failed, not an event
			continue;
		e = wq_qos_find_locked(events[i].ident, events[i].filter, events[i].udata);
		if (e == NULL || e->udata != events[i].udata)
			continue;
		if (e->last)
			events[i].flags = (events[i].flags & ~EV_VANISHED) | EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT;
		// a deferred delete that ended without an event of its own: libkqueue has no knote any more, and libdispatch doesn't
		// delete the source. It stays live until its place is needed (wq_qos_sweep_locked).
		if (events[i].flags & EV_DELETE)
			e->over = 1;
	}
	libsimple_lock_unlock(&wq_qos_lock);
}

static uint32_t wq_qos_lookup(struct kevent_qos_s* ev, uint64_t* workloop)
{
	struct wq_knote_qos* e;
	uint32_t qos = 0;

	*workloop = 0;
	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_find_locked(ev->ident, ev->filter, ev->udata);
	if (e != NULL)
	{
		qos = e->qos;
		*workloop = e->workloop;
		ev->ident = e->ident; // x86Sim: as registered (wl_kq_ident)
	}
	libsimple_lock_unlock(&wq_qos_lock);
	return qos;
}

/*
 * x86Sim: the event that a port has vanished (EV_VANISHED) can wait for a worker here when its source is deleted. The
 * kqueue has handed it over by then and defers the delete. In XNU nobody has the event yet, and it goes with the knote.
 * Delivered, it ends the program: libdispatch takes it for a port that was destroyed under a Mach channel in use. So it
 * is taken back, and the delete is finished. It carries nothing that could get lost. Once a worker has it, the delete
 * stays deferred, as in XNU.
 *
 * The delete also stays deferred while the manager thread has the event and has not queued it yet. For a source or a
 * channel's receive right that is fine, it gets an event without EV_VANISHED (wq_mark_last). What libdispatch has
 * for a reply or for its notification port can't take any event without a message, and the program still ends.
 */
static bool wq_take_vanished(const struct kevent_qos_s* ch);

static void wq_end_vanished(const struct kevent64_s* deletion, struct kevent64_s* receipt)
{
	struct kevent64_s ch = *deletion, result;
	struct timespec zero = {};

	ch.flags |= EV_ENABLE;
	sys_kevent64(default_kq, &ch, 1, &result, 1, 0, &zero);
	receipt->data = 0;
}

// Takes the event out of those that wait for a worker. How many are left
static int wq_drop_vanished(struct kevent_qos_s* events, int n, const struct kevent_qos_s* ch)
{
	int i;

	for (i = 0; i < n; i++)
	{
		// (a change that failed has the flags it was made with, and EV_ERROR)
		if ((events[i].flags & (EV_VANISHED | EV_ERROR)) != EV_VANISHED || events[i].ident != ch->ident
				|| events[i].filter != ch->filter || events[i].udata != ch->udata)
			continue;
		memmove(&events[i], &events[i + 1], (n - i - 1) * sizeof(struct kevent_qos_s));
		return n - 1;
	}
	return n;
}

// Apply a changelist to the workq kqueue; with `receipts`, errors come back in it
static int wq_apply_changes(const struct kevent_qos_s* changelist, int nchanges, struct kevent64_s* receipts, uint64_t workloop)
{
	struct kevent64_s* ch64 = __builtin_alloca(nchanges * sizeof(struct kevent64_s));
	struct kevent64_s* rc = receipts ? receipts : __builtin_alloca(nchanges * sizeof(struct kevent64_s));
	enum wq_qos_change* entry = __builtin_alloca(nchanges * sizeof(*entry));
	struct timespec zero = {};
	int i, nr;

	for (i = 0; i < nchanges; i++)
	{
		// before the kqueue has the knote: its event can come at once
		entry[i] = (changelist[i].flags & EV_DELETE) ? WQ_QOS_THERE : wq_qos_record(&changelist[i], workloop);
		kevent_qos_to_64(&changelist[i], &ch64[i]);
		ch64[i].ident = wl_kq_ident(workloop, &changelist[i]); // x86Sim
		ch64[i].flags |= EV_RECEIPT;
		if (entry[i] == WQ_QOS_NO_MEMORY)
			ch64[i].filter = 0; // no such filter: the kqueue refuses it, in its place among the others
		if (changelist[i].filter == EVFILT_TIMER)
			wq_dbg_line("timer-change", (long) changelist[i].ident, ((long) (uint16_t) changelist[i].flags << 32) | changelist[i].fflags, (long) changelist[i].data);
	}
	nr = sys_kevent64(default_kq, ch64, nchanges, rc, nchanges, 0, &zero);
	// x86Sim: receipts carry the ident the caller registered (wl_kq_ident)
	for (i = 0; i < nr && i < nchanges; i++)
	{
		if (rc[i].ident == ch64[i].ident && ch64[i].ident != changelist[i].ident)
			rc[i].ident = changelist[i].ident;
		if (entry[i] == WQ_QOS_NO_MEMORY)
		{
			rc[i].filter = changelist[i].filter;
			rc[i].data = ENOMEM; // as XNU has it for an EV_ADD without memory for the knote
		}
	}
	for (i = 0; i < nchanges; i++)
	{
		const long error = nr < 0 ? -nr : i < nr && (rc[i].flags & EV_ERROR) ? (long) rc[i].data : 0;

		// x86Sim: no knote came of a failed EV_ADD, and libdispatch never deletes its source. (trustd filled the table
		// with file watches that the kqueue had refused.)
		if (entry[i] == WQ_QOS_MADE && error != 0)
			wq_qos_forget(&changelist[i]);
		if (!(changelist[i].flags & EV_DELETE) || nr < 0)
			continue;
		// x86Sim: a deferred delete (EINPROGRESS) still has its in-flight event to deliver. After every other answer,
		// an error or not, libdispatch frees the source: nothing may come for it, and nobody asks again.
		if (error == EINPROGRESS)
		{
			// first the mark, then the search: an event that is queued after the search finds the mark
			wq_delete_deferred(&changelist[i]);
			if (!wq_take_vanished(&changelist[i]))
				continue;
			wq_end_vanished(&ch64[i], &rc[i]);
		}
		wq_qos_forget(&changelist[i]);
	}
	// callers without receipts get no results, as before
	return receipts == NULL && nr > 0 ? 0 : nr;
}

// x86Sim (Input 3): batches run asynchronously. The manager handed a batch to a workqueue thread and waited for it
// to return before it looked at the kqueue again, so while one kevent thread's handler blocked, no other event of the
// process was delivered. A handler that blocks on something only another event brings deadlocked the process: an
// iPad SpringBoard's kevent thread waited in a dispatch_sync on a workloop whose servicer was rendering a killed
// app's switcher snapshot, which waited in -[MTLSimCommandBuffer waitUntilCompleted] for metalhostd's "completed"
// message; that message (and every later one: touches, launches, SBS calls) sat queued on its port, its kqchan
// notification sent but never read. XNU requests a thread per batch and never waits for one. Now each batch gets
// a slot and the changes come back on the returning thread (wq_batch_returned), as workloop batches do; knotes
// stay quiet meanwhile as before (EV_DISPATCH / EV_ONESHOT / EV_CLEAR, the event manager runs one at a time:
// wq_mgr_claim). With every slot in use the manager waits for one as it waited for each batch before.
struct wq_batch_slot
{
	struct wq_kevent_data data;
	struct kevent_qos_s events[WQ_KEVENT_RETURN_MAX];
	bool used;
	bool waits; // no worker has the events yet
};
static struct wq_batch_slot wq_batch_slots[WQ_BATCH_SLOTS];
static libsimple_lock_t wq_batch_lock = LIBSIMPLE_LOCK_INITIALIZER;
static int wq_batch_free_sem = WQ_BATCH_SLOTS;

static void wq_batch_returned(struct wq_kevent_data* data)
{
	struct wq_batch_slot* slot = (struct wq_batch_slot*) ((char*) data - offsetof(struct wq_batch_slot, data));
	int n = data->nevents;
	WQDBG("kevent thread returned %d changes\n", n);
	if (n > WQ_KEVENT_RETURN_MAX)
	{
		__simple_printf("kevent workq: %d returned changes, only %d applied\n", n, WQ_KEVENT_RETURN_MAX);
		n = WQ_KEVENT_RETURN_MAX;
	}
	if (n > 0)
		wq_apply_changes(slot->events, n, NULL, 0);
	libsimple_lock_lock(&wq_batch_lock);
	slot->used = false;
	libsimple_lock_unlock(&wq_batch_lock);
	sem_up(&wq_batch_free_sem);
}

// There is a slot for the thread: events of knotes deleted since wq_deliver are dropped
static bool wq_batch_starting(struct wq_kevent_data* data)
{
	struct wq_batch_slot* slot = (struct wq_batch_slot*) ((char*) data - offsetof(struct wq_batch_slot, data));
	int i, m = 0;

	libsimple_lock_lock(&wq_batch_lock);
	for (i = 0; i < data->nevents; i++)
		if (wq_knote_live(&slot->events[i]))
			slot->events[m++] = slot->events[i];
	wq_mark_last(slot->events, m);
	data->nevents = m;
	slot->waits = false;
	slot->used = m > 0;
	libsimple_lock_unlock(&wq_batch_lock);
	if (m == 0)
		sem_up(&wq_batch_free_sem);
	return m > 0;
}

// No thread could be created: the events wait again, and a delete finds them (wq_take_vanished)
static void wq_batch_not_started(struct wq_kevent_data* data)
{
	struct wq_batch_slot* slot = (struct wq_batch_slot*) ((char*) data - offsetof(struct wq_batch_slot, data));

	libsimple_lock_lock(&wq_batch_lock);
	slot->waits = true;
	libsimple_lock_unlock(&wq_batch_lock);
}

// Events that a thread asked for: their messages go to the place it named, as in XNU, for the reason that a worker takes its
// own (see wq_message_size). There is room for them. Without such a place they stay where they are.
static void wq_give_messages(struct kevent_qos_s* events, int n, void* data_out, unsigned long* data_available, unsigned int flags)
{
	unsigned long size;

	if (data_out == NULL || data_available == NULL)
		return;
	wq_messages_fit(events, n, *data_available, &size);
	*data_available -= size;
	// from the end on, or from the start on
	wq_take_messages(events, n, (char*) data_out + ((flags & KEVENT_FLAG_STACK_DATA) ? *data_available : 0));
}

// Hand one batch to a workqueue thread; its changes are applied when it returns
static void wq_deliver_batch(const struct kevent_qos_s* events, int n, int priority)
{
	struct wq_batch_slot* slot = NULL;
	int i, m = 0;

	if (wq_batch_free_sem <= 0)
		wq_dbg_line("deliver-wait-slot", n, priority, wq_batch_free_sem);
	// this is the thread that tries again when no worker could be created, and the batches in the slots may wait for one
	while (!sem_down(&wq_batch_free_sem, 1))
		wq_drain();
	libsimple_lock_lock(&wq_batch_lock);
	for (i = 0; i < WQ_BATCH_SLOTS; i++)
	{
		if (!wq_batch_slots[i].used)
		{
			slot = &wq_batch_slots[i];
			break;
		}
	}
	for (i = 0; i < n; i++)
		if (wq_knote_live(&events[i])) // x86Sim: deleted meanwhile (see wq_knote_live_locked)
			slot->events[m++] = events[i];
	slot->used = slot->waits = m > 0;
	slot->data = (struct wq_kevent_data) {
		.events = slot->events,
		.nevents = m,
		.sem = 0,
		.capacity = WQ_KEVENT_RETURN_MAX,
		.starting = wq_batch_starting,
		.not_started = wq_batch_not_started,
		.returned = wq_batch_returned,
	};
	libsimple_lock_unlock(&wq_batch_lock);
	if (m == 0)
	{
		sem_up(&wq_batch_free_sem);
		return;
	}
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, &slot->data, 1, priority);
}

// As many batches as it takes for each worker to have room for its messages
static void wq_deliver(const struct kevent_qos_s* events, int n, int priority)
{
	unsigned long size;

	while (n > 0)
	{
		const int fit = wq_messages_fit(events, n, WQ_MESSAGES_MAX, &size);
		wq_deliver_batch(events, fit, priority);
		events += fit;
		n -= fit;
	}
}

// x86Sim: no thread could be created for a request (wq_drain). A timer in the workq kqueue brings the manager thread to
// try again. Its ident is this variable's address, which no other timer there has.
static char wq_retry_timer;
static bool wq_manager_runs;

bool wq_retry_later(void)
{
	struct kevent64_s ch = {
		.ident = (uintptr_t) &wq_retry_timer,
		.filter = EVFILT_TIMER,
		.flags = EV_ADD | EV_ONESHOT | EV_RECEIPT,
		.data = 1000, // ms
	}, result;
	struct timespec zero = {};

	return __atomic_load_n(&wq_manager_runs, __ATOMIC_ACQUIRE)
		&& sys_kevent64(default_kq, &ch, 1, &result, 1, 0, &zero) == 1 && result.data == 0;
}

// Is it that timer's event? Then it is for nobody else (and unknown to wq_knote_live)
static bool wq_is_retry(const struct kevent64_s* ev)
{
	return ev->filter == EVFILT_TIMER && ev->ident == (uintptr_t) &wq_retry_timer;
}

static void wq_retry(void)
{
	static int never;
	while (!wq_drain())
		sem_down(&never, 1);
}

extern void sigexc_setup2(void);
extern long sys_open(const char* filename, int flags, unsigned int mode);
extern long sys_getpid(void);
extern void __simple_fprintf(int fd, const char* format, ...);

// x86Sim (debug): if /private/var/tmp/x86sim-wqdbg exists, the manager logs the events it receives to
// /private/tmp/x86sim-wqmgr.<pid>.log: the first 300, then one in 20000 (finds a knote that fires nonstop)
static int wq_dbg_fd = -2;
static unsigned long wq_dbg_n;
static void wq_dbg_event(const struct kevent64_s* ev, bool live, uint32_t qos, uint64_t workloop)
{
	if (wq_dbg_fd == -2)
	{
		int probe = sys_open("/private/var/tmp/x86sim-wqdbg", O_RDONLY, 0);
		wq_dbg_fd = -1;
		if (probe >= 0)
		{
			char path[64];
			close_internal(probe);
			__simple_sprintf(path, "/private/tmp/x86sim-wqmgr.%d.log", (int) sys_getpid());
			wq_dbg_fd = sys_open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
		}
	}
	if (wq_dbg_fd < 0 || ev == NULL)
		return;
	wq_dbg_n++;
	if (wq_dbg_n > 20000)
		return;
	struct { long s; long ns; } ts = {0, 0};
	LINUX_SYSCALL(__NR_clock_gettime, 0 /* CLOCK_REALTIME */, &ts);
	__simple_fprintf(wq_dbg_fd, "%ld.%ld ev #%lu ident=%llx filter=%d flags=0x%x fflags=0x%x data=%lld udata=%llx ext0=%llx ext1=%llx live=%d qos=0x%x wl=%llx\n",
		ts.s, ts.ns / 1000000 + 1000, wq_dbg_n, (unsigned long long) ev->ident, ev->filter, ev->flags, ev->fflags, (long long) ev->data,
		(unsigned long long) ev->udata, (unsigned long long) ev->ext[0], (unsigned long long) ev->ext[1], live, qos,
		(unsigned long long) workloop);
}

// x86Sim (debug, same switch): one timestamped line (ms field is 1000 + ms)
void wq_dbg_line(const char* what, long a, long b, long c)
{
	if (wq_dbg_fd == -2)
		wq_dbg_event(NULL, false, 0, 0);
	if (wq_dbg_fd < 0)
		return;
	struct { long s; long ns; } ts = {0, 0};
	LINUX_SYSCALL(__NR_clock_gettime, 0 /* CLOCK_REALTIME */, &ts);
	__simple_fprintf(wq_dbg_fd, "%ld.%ld %s %lx %lx %lx\n", ts.s, ts.ns / 1000000 + 1000, what, a, b, c);
}

static void* wq_kevent_manager(void* unused)
{
	struct kevent64_s ev64[WQ_KEVENT_BATCH];
	struct kevent_qos_s mgr[WQ_KEVENT_BATCH], work[WQ_KEVENT_BATCH];

	// This thread is created from inside a syscall and inherits its signal mask.
	// darlingserver interrupts a thread with SIGNAL_S2C when it needs the process to
	// act for it (e.g. map out-of-line data of a Mach message this thread receives
	// through a kqueue); blocked, that deadlocks the server and the process.
	sigexc_setup2();

	for (;;)
	{
		int i, nmgr = 0, nwork = 0;
		bool retry = false;
		int n = sys_kevent64(default_kq, NULL, 0, ev64, WQ_KEVENT_BATCH, 0, NULL);
		if (n <= 0)
		{
			if (n < 0 && n != -EINTR)
				__simple_printf("wq_kevent_manager: kevent64 failed: %d\n", n);
			continue;
		}

		for (i = 0; i < n; i++)
		{
			struct kevent_qos_s ev;
			uint64_t workloop;
			if (wq_is_retry(&ev64[i]))
			{
				retry = true;
				continue;
			}
			kevent_64_to_qos(&ev64[i], &ev);
			// x86Sim: drop events of knotes deleted since the copyout (see wq_knote_live_locked)
			if (!wq_knote_live(&ev))
			{
				wq_dbg_event(&ev64[i], false, 0, 0);
				continue;
			}
			ev.qos = wq_qos_lookup(&ev, &workloop);
			wq_dbg_event(&ev64[i], true, ev.qos, workloop);
			if (workloop != 0)
			{
				wl_post_event(workloop, &ev);
				continue;
			}
			WQDBG("manager: event ident=%llu filter=%d flags=0x%x qos=0x%x\n", (unsigned long long) ev.ident, ev.filter, ev.flags, ev.qos);
			if (ev.qos & PTHREAD_PRIORITY_EVENT_MANAGER_FLAG)
				mgr[nmgr++] = ev;
			else
				work[nwork++] = ev;
		}

		if (nmgr > 0)
			wq_deliver(mgr, nmgr, PTHREAD_PRIORITY_EVENT_MANAGER_FLAG);
		if (nwork > 0)
			wq_deliver(work, nwork, WQ_KEVENT_PRIORITY);
		if (retry)
			wq_retry();
	}
	return NULL;
}

static void wq_start_manager(void* context)
{
	int (*create)(void** thread, const void* attr, void* (*start)(void*), void* arg)
		= darling_foreign_hook("pthread_create");
	void* thread;

	if (create == NULL || create(&thread, NULL, wq_kevent_manager, NULL) != 0)
		__simple_printf("kevent workq: failed to start the manager thread\n");
	else
		__atomic_store_n(&wq_manager_runs, true, __ATOMIC_RELEASE);
}

static long kevent_qos_workq_async(const struct kevent_qos_s* changelist, int nchanges,
		struct kevent_qos_s* eventlist, int nevents, void* data_out, unsigned long* data_available, unsigned int flags)
{
	struct timespec zero = {};
	int i, nout = 0;

	libsimple_once(&wq_manager_once, wq_start_manager, NULL);
	WQDBG("workq kevent: nchanges=%d nevents=%d flags=0x%x\n", nchanges, nevents, flags);

	if (changelist != NULL && nchanges > 0)
	{
		// EV_RECEIPT makes every change produce a result, so no ready event is consumed here
		struct kevent64_s* rc64 = __builtin_alloca(nchanges * sizeof(struct kevent64_s));
		int nr = wq_apply_changes(changelist, nchanges, rc64, 0);

		if (nr < 0)
			return nr;

		for (i = 0; i < nr; i++)
		{
			if (!(rc64[i].flags & EV_ERROR) || rc64[i].data == 0)
				continue;
			if (eventlist == NULL || nout >= nevents)
				return -rc64[i].data;
			kevent_64_to_qos(&rc64[i], &eventlist[nout++]);
		}
	}

	// Only errors were requested, or the thread is about to park: events go to the manager
	if (flags & (KEVENT_FLAG_ERROR_EVENTS | KEVENT_FLAG_PARKING))
		return nout;

	nevents -= nout;
	// a message can't go back to its port: no more events than there is room for with the longest ones. The rest is for the
	// manager thread
	if (data_out != NULL && data_available != NULL && nevents > *data_available / WQ_MESSAGE_MAX)
		nevents = *data_available / WQ_MESSAGE_MAX;
	if (eventlist != NULL && nevents > 0)
	{
		struct kevent64_s* ev64 = __builtin_alloca(nevents * sizeof(struct kevent64_s));
		int n = sys_kevent64(default_kq, NULL, 0, ev64, nevents, 0, &zero);
		const int first = nout;
		bool retry = false;

		for (i = 0; i < n; i++)
		{
			if (wq_is_retry(&ev64[i]))
				retry = true;
			else
				kevent_64_to_qos(&ev64[i], &eventlist[nout++]);
		}
		wq_give_messages(&eventlist[first], nout - first, data_out, data_available, flags);
		if (retry)
			wq_retry();
	}
	return nout;
}
#endif

extern long sys_open(const char* filename, int flags, unsigned int mode);
extern void __simple_fprintf(int fd, const char* format, ...);

#ifndef VARIANT_DYLD
/*
 * x86Sim: workloop kqueues (kevent_id, KEVENT_FLAG_WORKLOOP) for foreign
 * libSystems. libdispatch drives every serial queue hierarchy through one.
 *
 * Emulated subset, following XNU's kern_event.c:
 * - NOTE_WL_THREAD_REQUEST knotes (with debounce): while one exists, or events
 *   are queued, and no thread is servicing the workloop, a workqueue thread is
 *   started with WQ_FLAG_THREAD_WORKLOOP. Its batch is the thread request event
 *   followed by the queued events; the workloop id sits just before the batch.
 * - Other filters are registered on the workq kqueue and tagged with their
 *   workloop; the manager thread queues their events on it.
 * - Sync knotes (dispatch_sync): NOTE_WL_SYNC_WAIT blocks until the knote is
 *   woken by NOTE_WL_SYNC_WAKE (which with EV_ADD may create it already woken)
 *   or deleted; the knote lives until EV_DELETE. No priority inheritance or
 *   ownership tracking.
 * A servicer that calls kevent_id with an event list receives queued events.
 */
// WL_MAX (workq_kernreturn.h): serial queues that are busy at the same time (see wl_get_locked), more than a process has
// worker threads. With 256, the block on the 257th busy queue ended the app.
#define WL_EVENTS 64
// x86Sim: every thread of the process that waits in a dispatch_sync has an entry, whatever the queue. There were 64:
// the 65th thread got ENOMEM and libdispatch ended the app ("Unexpected error from kevent"). Unused ones cost nothing.
#define WL_WAITERS 4096
// x86Sim: the last of them are for wakes that come before their wait. Without a place such a wake would wait for one, and
// it can come from a thread that gives its own back only afterwards, as every other one there may.
#define WL_WAKES 64

struct wl_batch
{
	uint64_t id; // libpthread reads keventlist[-1]
	struct kevent_qos_s events[WL_EVENTS + 1];
};

struct workloop
{
	uint64_t id;
	bool used;
	bool servicing;
	bool has_request;
	// x86Sim: as in XNU the thread request knote is EV_CLEAR: delivering it to a
	// servicer consumes it until it is touched again (EV_ADD/EV_ENABLE). It was
	// redelivered on every bind, waking servicers for a workloop nobody enqueued.
	bool request_active;
	// x86Sim: kqwl_owner: port name (low 2 bits masked) of the thread that owns the
	// workloop (uncontended dispatch_sync), learnt from NOTE_WL_DISCOVER_OWNER and
	// cleared by NOTE_WL_END_OWNERSHIP from that thread. No servicer runs while set.
	uint32_t owner;
	struct kevent_qos_s request;
	int npending;
	struct kevent_qos_s pending[WL_EVENTS];
	struct wq_kevent_data data;
	struct wl_batch batch;
};

struct wl_waiter
{
	uint64_t workloop, ident;
	bool used, woken;
	bool blocked, deleted; // a thread waits on it; EV_DELETE came meanwhile
	int sem;
};

static struct workloop wl_table[WL_MAX];
_Static_assert(sizeof(wl_table) / sizeof(wl_table[0]) + sizeof(wq_batch_slots) / sizeof(wq_batch_slots[0]) <= WQ_MAX_INFLIGHT,
	"every batch needs a place while it is with a thread");
static int wl_table_end; // the entries from here on are idle or were never used: searches stop here
static struct wl_waiter wl_waiters[WL_WAITERS];
static int wl_waiters_end; // the entries from here on are unused: searches stop here
static libsimple_lock_t wl_lock = LIBSIMPLE_LOCK_INITIALIZER;
static int wl_log_fd = -1;

extern long sys_getpid(void);

// One log per process: /private/tmp/x86sim-workloop.<pid>.log
#define WLLOG(...) do { \
		if (wl_log_fd < 0) { \
			char wl_log_path[64]; \
			__simple_sprintf(wl_log_path, "/private/tmp/x86sim-workloop.%d.log", (int) sys_getpid()); \
			wl_log_fd = sys_open(wl_log_path, O_WRONLY | O_CREAT | O_APPEND, 0644); \
		} \
		__simple_fprintf(wl_log_fd, __VA_ARGS__); \
	} while (0)

static void wl_returned(struct wq_kevent_data* data);

// mach_port_name_t of a thread as libdispatch stores it in dq_state, low 2 bits masked
static uint32_t wl_port_mask(uint64_t name)
{
	return (uint32_t) name & ~0x3u;
}

static uint32_t wl_self(void)
{
	return wl_port_mask((uintptr_t) _pthread_getspecific_direct(_PTHREAD_TSD_SLOT_MACH_THREAD_SELF));
}

// x86Sim (debug): with /private/var/tmp/x86sim-wqdbg, the workloop trace goes to the same timestamped log
static char wl_trace_buf[256];
#define WLTRACE(...) do { \
		__simple_snprintf(wl_trace_buf, sizeof(wl_trace_buf), __VA_ARGS__); \
		wq_dbg_line(wl_trace_buf, 0, 0, 0); \
	} while (0)

static struct workloop* wl_get_locked(uint64_t id)
{
	struct workloop* free_slot = NULL;
	int i, end = 0;

	// x86Sim: workloops were never freed, so a process that made more than WL_MAX of
	// them over its life (backboardd: an XPC connection, and so a workloop, per Metal
	// reconnect) got ENOMEM from kevent_id, and libdispatch crashed in
	// _dispatch_event_loop_poke ("Unexpected error from kernel"). An idle entry (not
	// serviced, no thread request, no queued events) is the same as no entry, so its
	// slot can be taken by another id; the next use of its own id starts it afresh.
	for (i = 0; i < wl_table_end; i++)
	{
		struct workloop* wl = &wl_table[i];
		if (wl->used && wl->id == id)
			return wl;
		if (wl->used && (wl->servicing || wl->has_request || wl->npending != 0 || wl->owner))
			end = i + 1;
		else if (free_slot == NULL)
			free_slot = wl;
	}
	// The entries after the last busy one need not be searched again (they are 9 KB apart). One of them can still have
	// an id, but it is overwritten before it is searched: the end only moves on by one, to the entry that is taken now
	wl_table_end = end;
	if (free_slot == NULL && end < WL_MAX)
		free_slot = &wl_table[end];
	if (free_slot == &wl_table[end])
		wl_table_end = end + 1;
	if (free_slot == NULL)
	{
		WLLOG("workloop table full (id 0x%llx)\n", (unsigned long long) id);
		return NULL;
	}
	free_slot->id = id;
	free_slot->used = true;
	free_slot->servicing = false;
	free_slot->has_request = false;
	free_slot->request_active = false;
	free_slot->owner = 0;
	free_slot->npending = 0;
	return free_slot;
}

// Pending events that a thread gets now: up to n, from the first on, as long as there is room for their messages
static int wl_take_pending_locked(struct workloop* wl, struct kevent_qos_s* events, int n, unsigned long room)
{
	unsigned long size;

	n = wq_messages_fit(wl->pending, n < wl->npending ? n : wl->npending, room, &size);
	memmove(events, wl->pending, n * sizeof(struct kevent_qos_s));
	wq_mark_last(events, n);
	wl->npending -= n;
	memmove(wl->pending, &wl->pending[n], wl->npending * sizeof(struct kevent_qos_s));
	return n;
}

// There is a slot for the servicer: what is there now becomes its batch. Until now a delete finds its event among the
// pending ones. False: nothing is left, or the workloop has an owner, and wl_bind_locked asks again when that ends.
static bool wl_starting(struct wq_kevent_data* data)
{
	struct workloop* wl = (struct workloop*) ((char*) data - offsetof(struct workloop, data));
	int n = 0;

	libsimple_lock_lock(&wl_lock);
	if (wl->owner == 0)
	{
		if (wl->has_request && wl->request_active)
		{
			wl->request_active = false;
			struct kevent_qos_s* ev = &wl->batch.events[n++];
			*ev = wl->request;
			ev->flags &= ~(EV_ADD | EV_DELETE | EV_ERROR | EV_RECEIPT);
			ev->data = 0;
		}
		// what the worker has no room for waits until it asks for more, or for the next worker
		n += wl_take_pending_locked(wl, &wl->batch.events[n], wl->npending, WQ_MESSAGES_MAX);
	}
	wl->batch.id = wl->id;
	data->nevents = n;
	wl->servicing = n > 0;
	WLTRACE("bind 0x%llx: %d events\n", (unsigned long long) wl->id, n);
	libsimple_lock_unlock(&wl_lock);
	return n > 0;
}

// Events that go back before the pending ones, as many as there is room for
static void wl_put_back_locked(struct workloop* wl, const struct kevent_qos_s* events, int n)
{
	if (n > WL_EVENTS - wl->npending)
		n = WL_EVENTS - wl->npending;
	memmove(&wl->pending[n], wl->pending, wl->npending * sizeof(struct kevent_qos_s));
	memmove(wl->pending, events, n * sizeof(struct kevent_qos_s));
	wl->npending += n;
}

// No thread could be created for the batch that wl_starting made
static void wl_not_started(struct wq_kevent_data* data)
{
	struct workloop* wl = (struct workloop*) ((char*) data - offsetof(struct workloop, data));
	// the request comes first; a returned change that failed has EV_ERROR
	const bool request = data->events[0].filter == EVFILT_WORKLOOP && !(data->events[0].flags & EV_ERROR);
	int i, n = 0;

	libsimple_lock_lock(&wl_lock);
	if (request)
		wl->request_active = true;
	// a delete since wl_starting did not find its event among the pending ones
	for (i = request; i < data->nevents; i++)
		if ((data->events[i].flags & EV_ERROR) || wq_knote_live(&data->events[i]))
			data->events[n++] = data->events[i];
	wl_put_back_locked(wl, data->events, n);
	libsimple_lock_unlock(&wl_lock);
}

// Called with wl_lock held. Returns true if the caller must request the thread
// (after unlocking) with wl_request_thread.
static bool wl_bind_locked(struct workloop* wl)
{
	// x86Sim: no servicer while a thread owns the workloop (XNU kqworkloop_wakeup)
	if (wl->servicing || wl->owner != 0 || (!(wl->has_request && wl->request_active) && wl->npending == 0))
		return false;

	wl->data = (struct wq_kevent_data) {
		.events = wl->batch.events,
		.workloop = 1,
		.capacity = WL_EVENTS + 1,
		.starting = wl_starting,
		.not_started = wl_not_started,
		.returned = wl_returned,
	};
	wl->servicing = true;
	return true;
}

static void wl_request_thread(struct workloop* wl)
{
	uint32_t prio = wl->has_request && wl->request.qos != 0 ? wl->request.qos : WQ_KEVENT_PRIORITY;
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, &wl->data, 1, prio & ~PTHREAD_PRIORITY_EVENT_MANAGER_FLAG);
}

// Drop queued events for a knote that was deleted or disabled. x86Sim: an EV_UDATA_SPECIFIC knote is
// (ident, filter, udata), as in libkqueue: two dispatch sources on one target (two DISPATCH_SOURCE_TYPE_PROC
// sources on a child) are two knotes, and the first one's EV_ONESHOT delete or EV_DISPATCH disable dropped the
// other's queued event with it.
static void wl_purge_locked(struct workloop* wl, const struct kevent_qos_s* ch)
{
	int i, n = 0;
	for (i = 0; i < wl->npending; i++)
	{
		if (wl->pending[i].ident == ch->ident && wl->pending[i].filter == ch->filter
				&& (!(ch->flags & EV_UDATA_SPECIFIC) || wl->pending[i].udata == ch->udata))
			continue;
		wl->pending[n++] = wl->pending[i];
	}
	wl->npending = n;
}

// Whether the event that the port has vanished still waited for a worker. Then it is gone now (see wq_end_vanished)
static bool wq_take_vanished(const struct kevent_qos_s* ch)
{
	struct kevent_qos_s ev = *ch;
	uint64_t id;
	bool taken = false;
	int i, n;

	if (ch->filter != EVFILT_MACHPORT)
		return false;
	wq_qos_lookup(&ev, &id);
	if (id != 0)
	{
		libsimple_lock_lock(&wl_lock);
		for (i = 0; i < wl_table_end && !taken; i++)
		{
			if (!wl_table[i].used || wl_table[i].id != id)
				continue;
			n = wq_drop_vanished(wl_table[i].pending, wl_table[i].npending, &ev);
			taken = n != wl_table[i].npending;
			wl_table[i].npending = n;
		}
		libsimple_lock_unlock(&wl_lock);
		return taken;
	}
	libsimple_lock_lock(&wq_batch_lock);
	for (i = 0; i < WQ_BATCH_SLOTS && !taken; i++)
	{
		struct wq_batch_slot* slot = &wq_batch_slots[i];
		if (!slot->used || !slot->waits)
			continue;
		n = wq_drop_vanished(slot->events, slot->data.nevents, &ev);
		taken = n != slot->data.nevents;
		slot->data.nevents = n;
	}
	libsimple_lock_unlock(&wq_batch_lock);
	return taken;
}

// A table is full: time for an entry to become free. libdispatch does the same when the kernel has no memory (it sleeps
// for a second and asks again), but it ends the app when a change is refused.
static void wl_wait_for_room(void)
{
	static int never;
	sem_down(&never, 1);
	wq_drain(); // it may be full of queues that no worker could be created for (see wq_deliver)
}

static void wl_post_event(uint64_t id, const struct kevent_qos_s* ev)
{
	struct workloop* wl;
	bool request = false;

	WLTRACE("event 0x%llx: ident=0x%llx filter=%d flags=0x%x fflags=0x%x data=0x%llx ext=%llx,%llx\n",
		(unsigned long long) id, (unsigned long long) ev->ident, ev->filter, ev->flags, ev->fflags,
		(unsigned long long) ev->data, (unsigned long long) ev->ext[0], (unsigned long long) ev->ext[1]);
	for (;;)
	{
		libsimple_lock_lock(&wl_lock);
		// x86Sim: a delete recorded before this is skipped here; one recorded after purges it
		if (!wq_knote_live(ev))
		{
			libsimple_lock_unlock(&wl_lock);
			return;
		}
		if ((wl = wl_get_locked(id)) != NULL)
			break;
		libsimple_lock_unlock(&wl_lock);
		wl_wait_for_room();
	}
	if (wl->npending < WL_EVENTS)
		wl->pending[wl->npending++] = *ev;
	else
		WLLOG("workloop 0x%llx: event queue full\n", (unsigned long long) id);
	request = wl_bind_locked(wl);
	libsimple_lock_unlock(&wl_lock);

	if (request)
		wl_request_thread(wl);
}

// The servicing thread returned (WQOPS_THREAD_WORKLOOP_RETURN)
static void wl_returned(struct wq_kevent_data* data)
{
	struct workloop* wl = (struct workloop*) ((char*) data - offsetof(struct workloop, data));
	int n = data->nevents, nerr = 0;
	struct kevent_qos_s errors[WL_EVENTS];
	bool request;

	WLTRACE("return 0x%llx: %d changes\n", (unsigned long long) wl->id, n);
	// x86Sim: XNU applies the changes a servicer returns (KEVENT_FLAG_PARKING) and hands
	// their errors back to it, e.g. an ESTALE "leave" that libdispatch then redrives. They
	// were dropped, and the first error also stopped the remaining changes.
	if (n > 0)
		nerr = sys_kevent_id(wl->id, data->events, n < WL_EVENTS ? n : WL_EVENTS, errors, WL_EVENTS, NULL, NULL,
			KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_ERROR_EVENTS);
	if (nerr < 0)
		nerr = 0;

	libsimple_lock_lock(&wl_lock);
	// the servicer is never the owner (XNU kqueue_threadreq_bind)
	if (wl->owner == wl_self())
		wl->owner = 0;
	wl_put_back_locked(wl, errors, nerr);
	wl->servicing = false;
	request = wl_bind_locked(wl);
	libsimple_lock_unlock(&wl_lock);

	if (request)
		wl_request_thread(wl);
}

// Debounce: the change only applies if (*addr & mask) == (value & mask)
// x86Sim: like filt_wlupdate, the loaded value goes back in ext[VALUE] (libdispatch redrives
// an ESTALE error from it), and ownership is discovered/ended here
static bool wl_stale(struct workloop* wl, struct kevent_qos_s* ch)
{
	const uint64_t* addr = (const uint64_t*) ch->ext[EV_EXTIDX_WL_ADDR];
	uint32_t new_owner = wl->owner;
	bool stale = false;

	if (addr != NULL)
	{
		uint64_t value = __atomic_load_n(addr, __ATOMIC_ACQUIRE);
		stale = ((value ^ ch->ext[EV_EXTIDX_WL_VALUE]) & ch->ext[EV_EXTIDX_WL_MASK]) != 0;
		ch->ext[EV_EXTIDX_WL_VALUE] = value;
		if (!stale && (ch->fflags & NOTE_WL_DISCOVER_OWNER) && wl_port_mask(value) != 0)
			new_owner = wl_port_mask(value);
	}
	if ((ch->fflags & NOTE_WL_END_OWNERSHIP) && new_owner == wl_self())
		new_owner = 0;
	if (new_owner != wl->owner)
		WLTRACE("  owner 0x%llx: 0x%x -> 0x%x\n", (unsigned long long) wl->id, wl->owner, new_owner);
	wl->owner = new_owner;
	return stale;
}

// Called with wl_lock held
static void wl_waiter_free_locked(struct wl_waiter* w)
{
	w->used = false;
	while (wl_waiters_end > 0 && !wl_waiters[wl_waiters_end - 1].used)
		wl_waiters_end--;
}

// Apply one EVFILT_WORKLOOP change; returns 0 or a (positive) errno. ENOMEM: a table is full, and the change can be made again.
static int wl_change(uint64_t id, struct kevent_qos_s* ch)
{
	uint32_t cmd = ch->fflags & NOTE_WL_COMMANDS_MASK;
	struct workloop* wl;
	struct wl_waiter* waiter = NULL;
	bool request = false;
	int err = 0, i;

	libsimple_lock_lock(&wl_lock);
	wl = wl_get_locked(id);
	if (wl == NULL)
		err = ENOMEM;
	else if (wl_stale(wl, ch))
	{
		err = (ch->fflags & NOTE_WL_IGNORE_ESTALE) ? 0 : ESTALE;
		// ending ownership may let a pending thread request run
		request = wl_bind_locked(wl);
	}
	else if (cmd == NOTE_WL_THREAD_REQUEST)
	{
		if (ch->flags & (EV_DELETE | EV_DISABLE))
		{
			wl->has_request = false;
			wl->request_active = false;
			request = wl_bind_locked(wl);
		}
		else if ((ch->flags & EV_ADD) || wl->has_request)
		{
			uint32_t qos = wl->request.qos;
			wl->request = *ch;
			if (wl->has_request && !(ch->fflags & NOTE_WL_UPDATE_QOS) && !(ch->flags & EV_ADD))
				wl->request.qos = qos;
			wl->has_request = true;
			wl->request_active = true;
			request = wl_bind_locked(wl);
		}
		else
			err = ENOENT;
	}
	else if (cmd == NOTE_WL_SYNC_WAIT || cmd == NOTE_WL_SYNC_WAKE)
	{
		struct wl_waiter* w = NULL;
		for (i = 0; i < wl_waiters_end; i++)
		{
			if (wl_waiters[i].used && !wl_waiters[i].deleted && wl_waiters[i].workloop == id && wl_waiters[i].ident == ch->ident)
			{
				w = &wl_waiters[i];
				break;
			}
		}
		if (w == NULL && (ch->flags & EV_ADD) && !(ch->flags & EV_DELETE))
		{
			for (i = 0; i < wl_waiters_end && wl_waiters[i].used; i++);
			if (i < (cmd == NOTE_WL_SYNC_WAKE ? WL_WAITERS : WL_WAITERS - WL_WAKES))
			{
				w = &wl_waiters[i];
				*w = (struct wl_waiter) { .workloop = id, .ident = ch->ident, .used = true };
				if (i == wl_waiters_end)
					wl_waiters_end++;
			}
			else
				WLLOG("workloop: too many sync waiters\n");
		}

		if (w == NULL)
			err = (ch->flags & EV_ADD) ? ENOMEM : ENOENT;
		else if (ch->flags & EV_DELETE)
		{
			// a blocked waiter is released and frees the entry itself
			if (!w->woken)
			{
				__atomic_store_n(&w->woken, true, __ATOMIC_RELEASE);
				sem_up(&w->sem);
			}
			if (w->blocked)
				w->deleted = true;
			else
				wl_waiter_free_locked(w);
		}
		else if (cmd == NOTE_WL_SYNC_WAKE)
		{
			if (!w->woken)
			{
				__atomic_store_n(&w->woken, true, __ATOMIC_RELEASE);
				sem_up(&w->sem);
			}
		}
		else if (!w->woken)
		{
			waiter = w;
			w->blocked = true;
		}
		if (err == 0)
			request = wl_bind_locked(wl);
	}
	else if (cmd != 0)
	{
		WLLOG("workloop 0x%llx: unhandled fflags 0x%x flags 0x%x\n", (unsigned long long) id, ch->fflags, ch->flags);
		err = ENOTSUP;
	}
	libsimple_lock_unlock(&wl_lock);

	if (request)
		wl_request_thread(wl);
	if (waiter != NULL)
	{
		WLTRACE("  sync wait 0x%llx\n", (unsigned long long) ch->ident);
		// x86Sim: blocked, a workqueue thread doesn't count as running (workq_kernreturn.c)
		wq_sync_wait(&waiter->sem, &waiter->woken);
		libsimple_lock_lock(&wl_lock);
		waiter->blocked = false;
		if (waiter->deleted)
			wl_waiter_free_locked(waiter);
		libsimple_lock_unlock(&wl_lock);
	}
	return err;
}

long sys_kevent_id(unsigned long long id, const struct kevent_qos_s *changelist, int nchanges,
			struct kevent_qos_s *eventlist, int nevents,
			void* data_out, unsigned long* data_available, unsigned int flags)
{
	int i, nout = 0;

	if (!darling_foreign_libsystem())
		return -ENOSYS;
	libsimple_once(&wq_manager_once, wq_start_manager, NULL);
	WLTRACE("kevent_id 0x%llx: nchanges=%d nevents=%d flags=0x%x\n", id, nchanges, nevents, flags);

	for (i = 0; i < nchanges; i++)
	{
		struct kevent_qos_s chcopy = changelist[i];
		struct kevent_qos_s* ch = &chcopy;
		int err;

		WLTRACE("  ident=0x%llx filter=%d flags=0x%x fflags=0x%x qos=0x%x ext=%llx,%llx,%llx,%llx\n",
			(unsigned long long) ch->ident, ch->filter, ch->flags, ch->fflags, ch->qos,
			(unsigned long long) ch->ext[0], (unsigned long long) ch->ext[1],
			(unsigned long long) ch->ext[2], (unsigned long long) ch->ext[3]);

		if (is_sync_ipc(ch))
			err = 0;
		else if (ch->filter == EVFILT_WORKLOOP)
		{
			while ((err = wl_change(id, ch)) == ENOMEM)
			{
				wl_wait_for_room();
				*ch = changelist[i];
			}
		}
		else
		{
			struct kevent64_s rc;
			int nr = wq_apply_changes(ch, 1, &rc, id);
			err = nr < 0 ? -nr : ((nr > 0 && (rc.flags & EV_ERROR)) ? rc.data : 0);
			// x86Sim: a deferred delete (EINPROGRESS) leaves the queued event: libdispatch keeps the source until that
			// event has come, and nothing else would end it
			if ((ch->flags & EV_DISABLE) || ((ch->flags & EV_DELETE) && err != EINPROGRESS))
			{
				libsimple_lock_lock(&wl_lock);
				struct workloop* wl = wl_get_locked(id);
				if (wl != NULL)
					wl_purge_locked(wl, ch);
				libsimple_lock_unlock(&wl_lock);
			}
		}

		if (err == 0)
			continue;
		WLTRACE("  -> error %d\n", err);
		if (eventlist == NULL || nout >= nevents)
			return -err;
		eventlist[nout] = *ch;
		eventlist[nout].flags = ch->flags | EV_ERROR; // x86Sim: XNU keeps the flags
		eventlist[nout].data = err;
		nout++;
	}

	if (flags & KEVENT_FLAG_ERROR_EVENTS)
		return nout;

	// The servicer (or a thread about to park) picks up events queued meanwhile
	if (eventlist != NULL && nevents > nout)
	{
		const bool room = data_out != NULL && data_available != NULL;
		int n = 0;

		libsimple_lock_lock(&wl_lock);
		struct workloop* wl = wl_get_locked(id);
		if (wl != NULL)
			n = wl_take_pending_locked(wl, &eventlist[nout], nevents - nout, room ? *data_available : ~0ul);
		libsimple_lock_unlock(&wl_lock);
		wq_give_messages(&eventlist[nout], n, data_out, data_available, flags);
		nout += n;
	}
	return nout;
}
#else
long sys_kevent_id(unsigned long long id, const struct kevent_qos_s *changelist, int nchanges,
			struct kevent_qos_s *eventlist, int nevents,
			void* data_out, unsigned long* data_available, unsigned int flags)
{
	return -ENOSYS;
}

void wq_qos_closed_fd(int fd)
{
}

void wq_qos_atfork_child(void)
{
}

void wq_mark_last(struct kevent_qos_s* events, int n)
{
}
#endif
