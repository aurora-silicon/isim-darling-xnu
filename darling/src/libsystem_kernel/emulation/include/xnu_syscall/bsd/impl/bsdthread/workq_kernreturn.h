#ifndef WORKQ_KERNRETURN_H
#define WORKQ_KERNRETURN_H

#define PRIVATE 1
#include <sys/event.h>
#include <stdbool.h>

// Darling specific
#define WQOPS_QUEUE_REQTHREAD_FOR_KEVENT  0x100020

// x86Sim: batches of events that can be with a workqueue thread at the same time: one of each busy workloop and one in
// each slot of the manager (both in kevent_qos.c)
#define WL_MAX	1024
#define WQ_BATCH_SLOTS	48
#define WQ_MAX_INFLIGHT	(WL_MAX + WQ_BATCH_SLOTS)

struct wq_kevent_data
{
	struct kevent_qos_s* events;
	int nevents;
	int sem;
	// x86Sim: deliver to __libdispatch_workloopfunction (WQ_FLAG_THREAD_WORKLOOP);
	// the workloop id must be stored just before `events`
	int workloop;
	// x86Sim: number of kevent_qos_s slots at `events` (the thread may return any pointer inside)
	int capacity;
	// x86Sim: if set, called when there is a slot for its thread, not before: it puts the events into the batch. False:
	// there are none any more, so no thread is needed, and the batch may already be in use again
	bool (*starting)(struct wq_kevent_data* data);
	// x86Sim: if set, called when no thread could be created after all: it takes the events back, and starting comes again
	void (*not_started)(struct wq_kevent_data* data);
	// x86Sim: if set, called on the returning thread instead of sem_up(&sem)
	void (*returned)(struct wq_kevent_data* data);
	// x86Sim: while it waits for a thread (workq_kernreturn.c)
	struct wq_kevent_data* next;
	int flags;
};

/*
 * x86Sim: libkqueue receives a Mach message into a buffer of the port's knote, and the event only points there. A worker's
 * libdispatch first notes that the source is not armed any more and then copies the message. In between another thread may
 * delete the source, and the buffer goes with the knote (when no thread is in kevent any more), or arm it, and the next
 * message is written over this one. In XNU a worker finds the messages in memory of its own. So they are moved there first,
 * while the source is still armed: until libdispatch has the event, a delete is deferred (EINPROGRESS), and nobody arms it.
 * Only the bytes move. The rights and the memory that a message brings are the task's since it was received, and nothing
 * looks at the buffer again.
 */
#define WQ_MESSAGE_MAX	(16 * 1024) // the size of libkqueue's buffer. A longer message is in memory that the caller named
#define WQ_MESSAGES_MAX	(32 * 1024) // what a worker gets at a time, as in XNU (WQ_KEVENT_DATA_SIZE)

// The room that an event's message takes, trailer included. 0: it has none, or it is still in the port's queue as it is too
// large for the buffer (fflags says so)
static inline unsigned long wq_message_size(const struct kevent_qos_s* ev)
{
	if (ev->filter != EVFILT_MACHPORT || (ev->flags & EV_ERROR) || ev->fflags != 0 || ev->ext[0] == 0 || ev->ext[1] > WQ_MESSAGE_MAX)
		return 0;
	return (ev->ext[1] + 15) & ~15ul;
}

// How many of the events have room for their messages, from the first on, and how much they take
static inline int wq_messages_fit(const struct kevent_qos_s* events, int n, unsigned long room, unsigned long* size)
{
	unsigned long next;
	int i;

	*size = 0;
	for (i = 0; i < n && (next = wq_message_size(&events[i])) <= room - *size; i++)
		*size += next;
	return i;
}

static inline void wq_take_messages(struct kevent_qos_s* events, int n, char* data)
{
	int i;

	for (i = 0; i < n; i++)
	{
		const unsigned long size = wq_message_size(&events[i]);
		if (size == 0)
			continue;
		__builtin_memmove(data, (const void*) (__UINTPTR_TYPE__) events[i].ext[0], events[i].ext[1]);
		events[i].ext[0] = (__UINTPTR_TYPE__) data;
		data += size;
	}
}

// x86Sim (kevent_qos.c): the events whose source is to be deleted say that they are the last ones. For a worker's own thread,
// before libdispatch has them
void wq_mark_last(struct kevent_qos_s* events, int n);

struct timespec;

long sys_workq_kernreturn(int options, void* item, int affinity, int prio);

int sem_down(int* sem, int timeout);
void sem_up(int* sem);

// x86Sim: starts kept requests while there are slots; to be called after a request is kept and after a slot is given
// back. False: no thread could be created for one, and nobody but the caller will try again.
bool wq_drain(void);
// x86Sim: has the event manager's thread call wq_drain in a second (kevent_qos.c). False: it can't
bool wq_retry_later(void);

// x86Sim: a workloop sync wait (kevent_qos.c): returns when *woken is true, which is set before the semaphore is posted. A
// workqueue thread doesn't count as running while it is blocked.
void wq_sync_wait(int* sem, const bool* woken);

#endif // WORKQ_KERNRETURN_H
