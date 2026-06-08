# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for interrupt event sources
#

import unittest

from quacks7.intctrl.event_sources import (
    CyclicEventSource,
    TimeDelayEventSource,
    HardwareInterruptSource,
    TodEventSource,
)


class FakeController(object):
    def __init__(self):
        self.events = []

    def trigger_event(self, event):
        self.events.append(event)
        return True


class CyclicEventSourceTest(unittest.TestCase):

    def test_does_not_fire_before_first_period(self):
        ctrl = FakeController()
        src = CyclicEventSource(ob_number=35, period_s=0.1, priority=12)
        src.poll(ctrl, now=0.0)
        # First poll arms the next_fire_at at now + phase_offset (0). It
        # is allowed to fire immediately on time 0 because 0.0 >= 0.0.
        self.assertEqual(len(ctrl.events), 1)

    def test_fires_at_period_boundaries(self):
        ctrl = FakeController()
        src = CyclicEventSource(ob_number=35, period_s=0.1, priority=12)
        src.poll(ctrl, now=0.0)
        self.assertEqual(len(ctrl.events), 1)
        src.poll(ctrl, now=0.05)    # not yet due
        self.assertEqual(len(ctrl.events), 1)
        src.poll(ctrl, now=0.1)     # due
        self.assertEqual(len(ctrl.events), 2)
        src.poll(ctrl, now=0.25)    # due (one behind; catch-up skipped per Siemens)
        self.assertEqual(len(ctrl.events), 3)

    def test_phase_offset_delays_first_fire(self):
        ctrl = FakeController()
        src = CyclicEventSource(ob_number=35, period_s=0.1,
                                priority=12, phase_offset_s=0.05)
        src.poll(ctrl, now=0.0)
        self.assertEqual(len(ctrl.events), 0)
        src.poll(ctrl, now=0.04)
        self.assertEqual(len(ctrl.events), 0)
        src.poll(ctrl, now=0.05)
        self.assertEqual(len(ctrl.events), 1)

    def test_rejects_nonpositive_period(self):
        with self.assertRaises(ValueError):
            CyclicEventSource(ob_number=35, period_s=0.0, priority=12)
        with self.assertRaises(ValueError):
            CyclicEventSource(ob_number=35, period_s=-0.1, priority=12)


class TimeDelayEventSourceTest(unittest.TestCase):

    def test_arm_then_fire(self):
        ctrl = FakeController()
        src = TimeDelayEventSource(ob_number=20, priority=3)
        src.arm(delay_s=0.5, now=0.0)
        src.poll(ctrl, now=0.25)
        self.assertEqual(len(ctrl.events), 0)
        src.poll(ctrl, now=0.5)
        self.assertEqual(len(ctrl.events), 1)
        # Fires once then disarms.
        src.poll(ctrl, now=1.0)
        self.assertEqual(len(ctrl.events), 1)
        self.assertFalse(src.is_armed())

    def test_cancel_before_fire(self):
        ctrl = FakeController()
        src = TimeDelayEventSource(ob_number=20, priority=3)
        src.arm(delay_s=0.5, now=0.0)
        src.cancel()
        self.assertFalse(src.is_armed())
        src.poll(ctrl, now=1.0)
        self.assertEqual(len(ctrl.events), 0)

    def test_rearm_replaces_target(self):
        ctrl = FakeController()
        src = TimeDelayEventSource(ob_number=20, priority=3)
        src.arm(delay_s=0.5, now=0.0)
        src.arm(delay_s=0.1, now=0.0)   # replace
        src.poll(ctrl, now=0.1)
        self.assertEqual(len(ctrl.events), 1)


class TodEventSourceTest(unittest.TestCase):

    def test_schedule_callable_controls_firing(self):
        ctrl = FakeController()
        fires = [False, True, False]
        it = iter(fires)
        src = TodEventSource(ob_number=10, priority=2,
                             schedule=lambda now: next(it))
        src.poll(ctrl, now=0.0)
        self.assertEqual(len(ctrl.events), 0)
        src.poll(ctrl, now=1.0)
        self.assertEqual(len(ctrl.events), 1)
        src.poll(ctrl, now=2.0)
        self.assertEqual(len(ctrl.events), 1)

    def test_no_schedule_never_fires(self):
        ctrl = FakeController()
        src = TodEventSource(ob_number=10, priority=2, schedule=None)
        src.poll(ctrl, now=999.0)
        self.assertEqual(len(ctrl.events), 0)


class HardwareInterruptSourceTest(unittest.TestCase):

    def test_poll_is_noop(self):
        ctrl = FakeController()
        src = HardwareInterruptSource(ob_number=40, priority=16,
                                      source_id="di0")
        src.poll(ctrl, now=1.0)
        self.assertEqual(len(ctrl.events), 0)


if __name__ == "__main__":
    unittest.main()
