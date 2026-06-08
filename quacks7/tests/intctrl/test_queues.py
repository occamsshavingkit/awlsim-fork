# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for the interrupt priority queues
#

import unittest

from quacks7.intctrl.queues import (
    PendingEvent,
    PriorityQueue,
    PriorityQueueSet,
)


class PriorityQueueTest(unittest.TestCase):

    def test_push_pop_fifo_order(self):
        q = PriorityQueue(priority=12, maxlen=4)
        ev1 = PendingEvent(ob_number=35, priority=12, trigger_time=1.0)
        ev2 = PendingEvent(ob_number=35, priority=12, trigger_time=2.0)
        ev3 = PendingEvent(ob_number=35, priority=12, trigger_time=3.0)
        self.assertTrue(q.push(ev1))
        self.assertTrue(q.push(ev2))
        self.assertTrue(q.push(ev3))
        self.assertEqual(q.pop().trigger_time, 1.0)
        self.assertEqual(q.pop().trigger_time, 2.0)
        self.assertEqual(q.pop().trigger_time, 3.0)
        self.assertIsNone(q.pop())

    def test_overflow_discards_new_event(self):
        q = PriorityQueue(priority=12, maxlen=2)
        q.push(PendingEvent(ob_number=35, priority=12, trigger_time=1.0))
        q.push(PendingEvent(ob_number=35, priority=12, trigger_time=2.0))
        self.assertTrue(q.is_full())
        accepted = q.push(PendingEvent(ob_number=35, priority=12, trigger_time=3.0))
        self.assertFalse(accepted)
        self.assertEqual(q.overflow_count, 1)
        # Siemens semantics: the newer event was dropped, not one of the queued.
        self.assertEqual(q.pop().trigger_time, 1.0)
        self.assertEqual(q.pop().trigger_time, 2.0)

    def test_peek_does_not_remove(self):
        q = PriorityQueue(priority=12, maxlen=2)
        ev = PendingEvent(ob_number=35, priority=12, trigger_time=7.0)
        q.push(ev)
        self.assertIs(q.peek(), ev)
        self.assertEqual(len(q), 1)

    def test_peek_empty_returns_none(self):
        q = PriorityQueue(priority=12, maxlen=2)
        self.assertIsNone(q.peek())

    def test_rejects_zero_maxlen(self):
        with self.assertRaises(ValueError):
            PriorityQueue(priority=12, maxlen=0)

    def test_clear(self):
        q = PriorityQueue(priority=12, maxlen=4)
        q.push(PendingEvent(ob_number=35, priority=12))
        q.push(PendingEvent(ob_number=35, priority=12))
        q.clear()
        self.assertEqual(len(q), 0)
        self.assertTrue(q.is_empty())


class PriorityQueueSetTest(unittest.TestCase):

    def test_highest_priority_pops_first(self):
        qs = PriorityQueueSet()
        qs.push(PendingEvent(ob_number=32, priority=9))
        qs.push(PendingEvent(ob_number=35, priority=12))
        qs.push(PendingEvent(ob_number=30, priority=7))
        # Highest priority class wins — OB 35 at priority 12.
        ev = qs.pop_highest()
        self.assertEqual(ev.ob_number, 35)
        # Then OB 32 at priority 9.
        ev = qs.pop_highest()
        self.assertEqual(ev.ob_number, 32)
        # Then OB 30 at priority 7.
        ev = qs.pop_highest()
        self.assertEqual(ev.ob_number, 30)
        self.assertIsNone(qs.pop_highest())

    def test_has_pending_excludes_lower_priority(self):
        qs = PriorityQueueSet()
        # Only OB 1 cyclic (priority 1) queued — below default min_priority=2.
        qs.register(priority=1, maxlen=1)
        qs.push(PendingEvent(ob_number=1, priority=1))
        self.assertFalse(qs.has_pending(min_priority=2))

    def test_same_priority_fifo(self):
        qs = PriorityQueueSet()
        qs.push(PendingEvent(ob_number=35, priority=12, trigger_time=1.0))
        qs.push(PendingEvent(ob_number=35, priority=12, trigger_time=2.0))
        self.assertEqual(qs.pop_highest().trigger_time, 1.0)
        self.assertEqual(qs.pop_highest().trigger_time, 2.0)

    def test_overflow_count_aggregates(self):
        qs = PriorityQueueSet()
        q12 = qs.register(priority=12, maxlen=1)
        q9 = qs.register(priority=9, maxlen=1)
        qs.push(PendingEvent(ob_number=35, priority=12))
        qs.push(PendingEvent(ob_number=35, priority=12))  # overflow
        qs.push(PendingEvent(ob_number=32, priority=9))
        qs.push(PendingEvent(ob_number=32, priority=9))  # overflow
        self.assertEqual(qs.total_overflow(), 2)
        self.assertEqual(q12.overflow_count, 1)
        self.assertEqual(q9.overflow_count, 1)


if __name__ == "__main__":
    unittest.main()
