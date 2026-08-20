// SPDX-License-Identifier: GPL-2.0
#include <linux/poll.h>
#include <linux/uaccess.h>
#include "akdbg_internal.h"

static struct akdbg_event queue[AKDBG_EVENT_CAPACITY];
static u32 head, tail;
static u64 dropped_events;
static u64 last_sequence;
static DEFINE_SPINLOCK(queue_lock);
static DECLARE_WAIT_QUEUE_HEAD(queue_wait);

void akdbg_events_init(void)
{
	head = tail = 0;
	dropped_events = 0;
	last_sequence = 0;
}

void akdbg_event_push(const struct akdbg_event *event)
{
	unsigned long flags;
	spin_lock_irqsave(&queue_lock, flags);
	queue[head] = *event;
	head = (head + 1) % AKDBG_EVENT_CAPACITY;
	if (head == tail) {
		tail = (tail + 1) % AKDBG_EVENT_CAPACITY;
		dropped_events++;
	}
	if (event->sequence > last_sequence)
		last_sequence = event->sequence;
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
	if (nonblock && READ_ONCE(head) == READ_ONCE(tail))
		return -EAGAIN;
	if (wait_event_interruptible(queue_wait, READ_ONCE(head) != READ_ONCE(tail)))
		return -ERESTARTSYS;
	spin_lock_irqsave(&queue_lock, flags);
	if (head == tail) {
		spin_unlock_irqrestore(&queue_lock, flags);
		return -EAGAIN;
	}
	event = queue[tail];
	tail = (tail + 1) % AKDBG_EVENT_CAPACITY;
	spin_unlock_irqrestore(&queue_lock, flags);
	return copy_to_user(buf, &event, sizeof(event)) ? -EFAULT : sizeof(event);
}

__poll_t akdbg_event_poll(struct file *file, poll_table *wait)
{
	poll_wait(file, &queue_wait, wait);
	return READ_ONCE(head) != READ_ONCE(tail) ? EPOLLIN | EPOLLRDNORM : 0;
}
