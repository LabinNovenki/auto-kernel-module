// SPDX-License-Identifier: GPL-2.0
/* Custom build services may ignore Kbuild ccflags-y. Keep every function in
 * this translation unit safe for task/perf context without borrowing NEON. */
#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute push (__attribute__((target("no-neon,no-fp-armv8"))), apply_to = function)
#endif
#include <linux/poll.h>
#include <linux/uaccess.h>
#include "akdbg_internal.h"

static struct akdbg_event queue[AKDBG_EVENT_CAPACITY];
static u32 head, tail, queued;
static u64 dropped_events;
static u64 last_sequence;
static DEFINE_SPINLOCK(queue_lock);
static DECLARE_WAIT_QUEUE_HEAD(queue_wait);

void akdbg_events_init(void)
{
	head = tail = queued = 0;
	dropped_events = 0;
	last_sequence = 0;
}

void akdbg_events_discard(void)
{
	unsigned long flags;
	spin_lock_irqsave(&queue_lock, flags);
	head = tail = queued = 0;
	spin_unlock_irqrestore(&queue_lock, flags);
}

void akdbg_event_push(const struct akdbg_event *event)
{
	unsigned long flags;
	spin_lock_irqsave(&queue_lock, flags);
	queue[head] = *event;
	/* Capture can be deferred in task-work on different CPUs. Number events at
	 * enqueue, under the same lock, so delivery order is globally monotonic. */
	queue[head].sequence = ++last_sequence;
	head = (head + 1) % AKDBG_EVENT_CAPACITY;
	if (queued == AKDBG_EVENT_CAPACITY) {
		tail = (tail + 1) % AKDBG_EVENT_CAPACITY;
		dropped_events++;
	} else {
		queued++;
	}
	spin_unlock_irqrestore(&queue_lock, flags);
	wake_up_interruptible(&queue_wait);
}

void akdbg_event_stats(u64 *dropped, u64 *sequence)
{
	unsigned long flags;
	spin_lock_irqsave(&queue_lock, flags);
	if (dropped)
		*dropped = dropped_events;
	if (sequence)
		*sequence = last_sequence;
	spin_unlock_irqrestore(&queue_lock, flags);
}

ssize_t akdbg_event_read(char __user *buf, size_t count, bool nonblock)
{
	struct akdbg_event event;
	unsigned long flags;

	if (count < sizeof(event))
		return -EINVAL;
	if (nonblock && !READ_ONCE(queued))
		return -EAGAIN;
	if (wait_event_interruptible(queue_wait, READ_ONCE(queued)))
		return -ERESTARTSYS;
	spin_lock_irqsave(&queue_lock, flags);
	if (!queued) {
		spin_unlock_irqrestore(&queue_lock, flags);
		return -EAGAIN;
	}
	event = queue[tail];
	tail = (tail + 1) % AKDBG_EVENT_CAPACITY;
	queued--;
	spin_unlock_irqrestore(&queue_lock, flags);
	if (copy_to_user(buf, &event, sizeof(event))) {
		spin_lock_irqsave(&queue_lock, flags);
		dropped_events++;
		spin_unlock_irqrestore(&queue_lock, flags);
		return -EFAULT;
	}
	return sizeof(event);
}

__poll_t akdbg_event_poll(struct file *file, poll_table *wait)
{
	akdbg_poll_wait(file, &queue_wait, wait);
	return READ_ONCE(queued) ? EPOLLIN | EPOLLRDNORM : 0;
}

#if defined(__clang__) && defined(__aarch64__)
#pragma clang attribute pop
#endif
