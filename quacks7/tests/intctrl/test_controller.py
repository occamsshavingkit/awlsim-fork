# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for the InterruptController
#

import unittest

from quacks7.intctrl.controller import InterruptController, DEFAULT_PRIORITIES
from quacks7.intctrl.event_sources import (
    CyclicEventSource,
    TimeDelayEventSource,
)
from quacks7.intctrl.queues import PendingEvent


class FakeCpu(object):
    """Minimal stand-in for cpu.S7CPU used by unit tests."""
    pass


class InterruptControllerTest(unittest.TestCase):

    def test_default_priorities_match_siemens_table(self):
        # Spot-check the load-bearing rows from
        # 04_INTERRUPT_DISPATCHER.md §"Required semantics" table.
        self.assertEqual(DEFAULT_PRIORITIES[1], 1)
        # OB 10–17 all share priority 2.
        for ob in range(10, 18):
            self.assertEqual(DEFAULT_PRIORITIES[ob], 2, "OB %d" % ob)
        self.assertEqual(DEFAULT_PRIORITIES[35], 12)
        self.assertEqual(DEFAULT_PRIORITIES[32], 9)
        # OB 40–47 run 16–23.
        self.assertEqual(DEFAULT_PRIORITIES[40], 16)
        self.assertEqual(DEFAULT_PRIORITIES[47], 23)
        # OB 90 background is 29 — lower than OB 1's cyclic.
        self.assertEqual(DEFAULT_PRIORITIES[90], 29)
        # OB 80 in RUN is 26.
        self.assertEqual(DEFAULT_PRIORITIES[80], 26)

    def test_trigger_pushes_with_default_priority(self):
        ctrl = InterruptController(cpu=FakeCpu())
        self.assertTrue(ctrl.trigger(35))
        self.assertTrue(ctrl.has_pending())
        event = ctrl.dequeue_highest()
        self.assertEqual(event.ob_number, 35)
        self.assertEqual(event.priority, 12)

    def test_override_priority(self):
        ctrl = InterruptController(cpu=FakeCpu())
        ctrl.set_priority(35, 20)
        ctrl.trigger(35)
        event = ctrl.dequeue_highest()
        self.assertEqual(event.priority, 20)

    def test_global_disable_drops_events(self):
        ctrl = InterruptController(cpu=FakeCpu())
        ctrl.global_irt_disabled = True
        self.assertFalse(ctrl.trigger(35))
        self.assertFalse(ctrl.has_pending())

    def test_class_disable_drops_only_that_class(self):
        ctrl = InterruptController(cpu=FakeCpu())
        ctrl.class_disabled.add(12)  # OB 35 class
        self.assertFalse(ctrl.trigger(35))  # OB 35
        self.assertTrue(ctrl.trigger(32))   # OB 32 unaffected
        self.assertEqual(ctrl.dequeue_highest().ob_number, 32)

    def test_preempt_check_returns_true_on_higher_pending(self):
        ctrl = InterruptController(cpu=FakeCpu())
        ctrl.current_priority = 9  # pretend OB 32 is running
        ctrl.trigger(35)  # priority 12 — should preempt
        self.assertTrue(ctrl.preempt_check())

    def test_preempt_check_returns_false_on_same_priority(self):
        ctrl = InterruptController(cpu=FakeCpu())
        ctrl.current_priority = 12  # OB 35 running
        ctrl.trigger(35)  # same priority — NOT preempt
        self.assertFalse(ctrl.preempt_check())

    def test_preempt_check_returns_false_on_lower_priority(self):
        ctrl = InterruptController(cpu=FakeCpu())
        ctrl.current_priority = 12
        ctrl.trigger(30)  # priority 7 — should not preempt
        self.assertFalse(ctrl.preempt_check())

    def test_highest_priority_dequeued_first(self):
        ctrl = InterruptController(cpu=FakeCpu())
        ctrl.trigger(30)  # priority 7
        ctrl.trigger(35)  # priority 12 — highest
        ctrl.trigger(32)  # priority 9
        self.assertEqual(ctrl.dequeue_highest().ob_number, 35)
        self.assertEqual(ctrl.dequeue_highest().ob_number, 32)
        self.assertEqual(ctrl.dequeue_highest().ob_number, 30)

    def test_register_event_source_and_poll(self):
        ctrl = InterruptController(cpu=FakeCpu())
        src = CyclicEventSource(ob_number=35, period_s=0.1, priority=12)
        ctrl.register_event_source(src)
        ctrl.poll_event_sources(now=0.0)
        self.assertTrue(ctrl.has_pending())
        event = ctrl.dequeue_highest()
        self.assertEqual(event.ob_number, 35)

    def test_configured_queue_overflow(self):
        ctrl = InterruptController(cpu=FakeCpu())
        ctrl.configure_queue(priority=12, depth=2)
        # Three triggers, queue depth 2 — third should overflow.
        ctrl.trigger(35)
        ctrl.trigger(35)
        ctrl.trigger(35)
        self.assertEqual(ctrl.pending.get(12).overflow_count, 1)

    def test_context_stack_push_pop(self):
        ctrl = InterruptController(cpu=FakeCpu())
        ctrl.push_context("ctx-a")
        ctrl.push_context("ctx-b")
        self.assertEqual(len(ctrl.saved_contexts), 2)
        self.assertEqual(ctrl.pop_context(), "ctx-b")
        self.assertEqual(ctrl.pop_context(), "ctx-a")
        self.assertIsNone(ctrl.pop_context())

    def test_time_delay_source_integration(self):
        ctrl = InterruptController(cpu=FakeCpu())
        src = TimeDelayEventSource(ob_number=20, priority=3)
        ctrl.register_event_source(src)
        src.arm(delay_s=0.5, now=0.0)
        ctrl.poll_event_sources(now=0.25)
        self.assertFalse(ctrl.has_pending())
        ctrl.poll_event_sources(now=0.5)
        self.assertTrue(ctrl.has_pending())
        ev = ctrl.dequeue_highest()
        self.assertEqual(ev.ob_number, 20)
        self.assertEqual(ev.priority, 3)

    def test_current_ob_info_defaults(self):
        ctrl = InterruptController(cpu=FakeCpu())
        info = ctrl.current_ob_info()
        self.assertEqual(info["ob_number"], 1)
        self.assertEqual(info["priority"], 1)
        self.assertEqual(info["num_active_contexts"], 0)


if __name__ == "__main__":
    unittest.main()
