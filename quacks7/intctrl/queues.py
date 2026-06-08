# -*- coding: utf-8 -*-
#
# QuackS7 — Interrupt priority queues
#
# Copyright 2026 QuackS7 contributors
# Licensed under GPLv2+
#
# One bounded FIFO per priority class. Overflow discards the new event and
# increments a counter; the caller is responsible for logging the lost event
# to the diagnostic buffer and triggering OB 80 with error code B#16#07 per
# docs/architecture/04_INTERRUPT_DISPATCHER.md §"Queue overflow".
#

from __future__ import division, absolute_import, print_function, unicode_literals

from awlsim.common.compat import *

from collections import deque


__all__ = [
    "PriorityQueue",
    "PriorityQueueSet",
    "PendingEvent",
]


class PendingEvent(object):
    """A pending interrupt event waiting for dispatch."""

    __slots__ = ("ob_number", "priority", "start_info", "trigger_time")

    def __init__(self, ob_number, priority, start_info=None, trigger_time=0.0):
        self.ob_number = ob_number
        self.priority = priority
        self.start_info = start_info
        self.trigger_time = trigger_time


class PriorityQueue(object):
    """Bounded FIFO of PendingEvent for a single priority class.

    When the queue is full, push() returns False and increments overflow_count.
    The Siemens semantics are "discard the new event" — real CPUs drop the
    arriving interrupt, not the queued ones.
    """

    __slots__ = ("priority", "maxlen", "_deque", "overflow_count")

    def __init__(self, priority, maxlen):
        if maxlen < 1:
            raise ValueError("PriorityQueue maxlen must be >= 1")
        self.priority = priority
        self.maxlen = maxlen
        self._deque = deque()
        self.overflow_count = 0

    def push(self, event):
        if len(self._deque) >= self.maxlen:
            self.overflow_count += 1
            return False
        self._deque.append(event)
        return True

    def pop(self):
        if not self._deque:
            return None
        return self._deque.popleft()

    def peek(self):
        if not self._deque:
            return None
        return self._deque[0]

    def __len__(self):
        return len(self._deque)

    def is_empty(self):
        return not self._deque

    def is_full(self):
        return len(self._deque) >= self.maxlen

    def clear(self):
        self._deque.clear()


class PriorityQueueSet(object):
    """Collection of PriorityQueue keyed by priority class number.

    Dispatching picks the highest-priority non-empty queue.
    """

    def __init__(self):
        self._queues = {}

    def register(self, priority, maxlen):
        """Create a queue for the given priority class. Idempotent."""
        if priority not in self._queues:
            self._queues[priority] = PriorityQueue(priority, maxlen)
        return self._queues[priority]

    def push(self, event):
        """Push an event to its priority class queue. Creates the queue with
        a default maxlen of 8 if it does not exist yet (matches typical
        Siemens CPU queue depths — configurable per 07_CONFIG_SCHEMA.md).
        """
        q = self._queues.get(event.priority)
        if q is None:
            q = self.register(event.priority, maxlen=8)
        return q.push(event)

    def pop_highest(self, min_priority=2):
        """Pop the single highest-priority event among all non-empty queues.
        Priority class numbers go up with actual priority (1 = lowest,
        29 = background). Queues with priority < min_priority are skipped.
        Returns None if no eligible event is pending.
        """
        q = self._find_highest(min_priority)
        return None if q is None else q.pop()

    def peek_highest(self, min_priority=2):
        """Return the highest-priority pending event without popping it,
        or None if nothing is eligible.
        """
        q = self._find_highest(min_priority)
        return None if q is None else q.peek()

    def _find_highest(self, min_priority):
        highest_prio = -1
        chosen = None
        for prio, q in self._queues.items():
            if prio < min_priority:
                continue
            if q.is_empty():
                continue
            if prio > highest_prio:
                highest_prio = prio
                chosen = q
        return chosen

    def has_pending(self, min_priority=2):
        for prio, q in self._queues.items():
            if prio >= min_priority and not q.is_empty():
                return True
        return False

    def get(self, priority):
        return self._queues.get(priority)

    def total_overflow(self):
        return sum(q.overflow_count for q in self._queues.values())
