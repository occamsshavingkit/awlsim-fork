# -*- coding: utf-8 -*-
#
# QuackS7 — Event sources for the interrupt controller
#
# Copyright 2026 QuackS7 contributors
# Licensed under GPLv2+
#
# Event sources poll for expired timers (cyclic, TOD, time-delay) and push
# PendingEvent instances to the InterruptController. Hardware interrupt sources
# do not poll — backends call controller.trigger() directly.
#
# Implementation reference: docs/architecture/04_INTERRUPT_DISPATCHER.md
# §"Event sources".
#

from __future__ import division, absolute_import, print_function, unicode_literals

from awlsim.common.compat import *

from .queues import PendingEvent


__all__ = [
    "EventSource",
    "CyclicEventSource",
    "TodEventSource",
    "TimeDelayEventSource",
    "HardwareInterruptSource",
]


class EventSource(object):
    """Base class for event sources. Subclasses implement poll()."""

    def poll(self, controller, now):
        """Examine wall/monotonic time and push any due events onto the
        controller's pending queue. Called once per runCycle from cpu.py.
        """
        raise NotImplementedError


class CyclicEventSource(EventSource):
    """Fires OB 30–38 at a configured period.

    period_s is seconds between fires. phase_offset_s optionally offsets the
    first fire relative to the start of time. priority is the class used for
    the pending event; the controller looks this up against its ob_priority
    map if not supplied.
    """

    def __init__(self, ob_number, period_s, priority, phase_offset_s=0.0):
        if period_s <= 0.0:
            raise ValueError("CyclicEventSource period must be > 0")
        self.ob_number = ob_number
        self.period_s = period_s
        self.phase_offset_s = phase_offset_s
        self.priority = priority
        self.next_fire_at = None
        self.fire_count = 0

    def poll(self, controller, now):
        if self.next_fire_at is None:
            self.next_fire_at = now + self.phase_offset_s
        # Fire once per poll if due. If the caller is behind schedule
        # (now has advanced past multiple periods), drop the excess events
        # and let the queue overflow machinery record it — this matches
        # Siemens "excess events discarded" semantics.
        if now >= self.next_fire_at:
            event = PendingEvent(
                ob_number=self.ob_number,
                priority=self.priority,
                start_info=None,
                trigger_time=now,
            )
            controller.trigger_event(event)
            self.fire_count += 1
            # Advance by whole periods to stay aligned; skip any missed
            # intervals rather than chasing catch-up fires.
            while self.next_fire_at <= now:
                self.next_fire_at += self.period_s


class TodEventSource(EventSource):
    """Fires OB 10–17 at configured wall-clock times.

    schedule is a callable (now_wall_datetime) -> bool that returns True when
    the OB should fire. The caller configures this via quacks7.yaml in Phase 2
    scope; the schedule helper construction lives here.
    """

    def __init__(self, ob_number, priority, schedule):
        self.ob_number = ob_number
        self.priority = priority
        self.schedule = schedule
        self.fire_count = 0

    def poll(self, controller, now):
        if self.schedule is None:
            return
        if self.schedule(now):
            event = PendingEvent(
                ob_number=self.ob_number,
                priority=self.priority,
                start_info=None,
                trigger_time=now,
            )
            controller.trigger_event(event)
            self.fire_count += 1


class TimeDelayEventSource(EventSource):
    """Fires OB 20–23 after SFC 32 SRT_DINT arms the delay.

    arm(delay_s, now) sets the fire target. poll() fires once when now passes
    the target and then disarms. Multiple arms before the fire overwrite the
    target — that matches Siemens behavior where arming a time-delay OB that
    is already armed replaces the pending delay.
    """

    def __init__(self, ob_number, priority):
        self.ob_number = ob_number
        self.priority = priority
        self.fire_at = None
        self.sign = 0  # SIGN parameter from SFC 32
        self.fire_count = 0

    def arm(self, delay_s, now, sign=0):
        self.fire_at = now + delay_s
        self.sign = sign

    def cancel(self):
        self.fire_at = None

    def is_armed(self):
        return self.fire_at is not None

    def poll(self, controller, now):
        if self.fire_at is None:
            return
        if now >= self.fire_at:
            event = PendingEvent(
                ob_number=self.ob_number,
                priority=self.priority,
                start_info=None,
                trigger_time=now,
            )
            controller.trigger_event(event)
            self.fire_count += 1
            self.fire_at = None


class HardwareInterruptSource(EventSource):
    """Record of a hardware interrupt source. Does not poll; hardware
    backends call controller.trigger(ob_number, start_info) directly
    when the source fires. This class exists for configuration-side
    registration so the controller knows the source exists.
    """

    def __init__(self, ob_number, priority, source_id):
        self.ob_number = ob_number
        self.priority = priority
        self.source_id = source_id

    def poll(self, controller, now):
        pass
