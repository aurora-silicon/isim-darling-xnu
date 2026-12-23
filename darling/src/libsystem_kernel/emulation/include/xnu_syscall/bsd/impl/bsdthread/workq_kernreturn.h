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
	// x86Sim: if set, called on the returning thread instead of sem_up(&sem)
	void (*returned)(struct wq_kevent_data* data);
	// x86Sim: while it waits for a thread (workq_kernreturn.c)
	struct wq_kevent_data* next;
	int flags;
};

struct timespec;

long sys_workq_kernreturn(int options, void* item, int affinity, int prio);

int sem_down(int* sem, int timeout);
void sem_up(int* sem);

// x86Sim: around a workloop sync wait (kevent_qos.c): a workqueue thread doesn't count as running while it is blocked.
// begin returns whether it is one, for end once it is woken.
int wq_sync_wait_begin(void);
void wq_sync_wait_end(int worker);

#endif // WORKQ_KERNRETURN_H
