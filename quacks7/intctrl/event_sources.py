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
    "DpStationFailureSource",
    "DpDiagAlarmSource",
    "build_ob86_start_info",
    "build_ob85_start_info",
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


# --- DP start-info layout helpers -------------------------------------------
#
# Siemens OB 85 and OB 86 start info is a fixed 20-byte record. The layout
# below reproduces the subset QuackS7 needs for Tier 4 DP events. The full
# layout is documented in SFC_e__1_.pdf chapter 1.1 (OB_85_STRT_INFO /
# OB_86_STRT_INFO). Byte numbering here is 0-based from the start of the
# 20-byte record.
#
# OB 86 "station failure" event (Z1 == 0xC4, station failure incoming /
# 0xC5, station failure outgoing):
#   0    EV_CLASS        = 0x39 (incoming) or 0x38 (outgoing)
#   1    FLT_ID          = 0xC4 (DP station) — the "Z1" subclass
#   2    PRIORITY        = the running priority class (26 default)
#   3    OB_NUMBR        = 86
#   4    RESERVED1 (0)
#   5    IO_FLAG         = 0x54 (DP slave) on S7-400
#   6-7  MDL_ADDR        = DP base address (== LADDR of the failed window)
#   8-11 Z23 / "rack info"
#            8    subnet DP ID
#            9    rack / station flag
#           10-11 station number
#  12-19 DATE_TIME       = SFC 64 system time (filled by dispatcher)
#
# OB 85 "program cycle error" event (Z1 == 0xB1/B2/B3 for load-image I/O
# access problems). QuackS7 fires OB 85 when a DP slave returns a
# diagnostic alarm but has not yet failed — the load-image update is still
# running, but a module is reporting an error.
#   0    EV_CLASS        = 0x35 (incoming event)
#   1    FLT_ID          = 0xB1 (load image for process inputs — default)
#   2    PRIORITY        = 26
#   3    OB_NUMBR        = 85
#   4    RESERVED1 (0)
#   5    IO_FLAG         = 0x54
#   6-7  MDL_ADDR        = LADDR
#   8-11 ADDITIONAL
#  12-19 DATE_TIME
#

def build_ob86_start_info(station_number, rack=0, subnet=0, laddr=0,
                          incoming=True, priority=26):
    """Pack a 20-byte OB 86 start info record.

    ``incoming`` controls EV_CLASS: 0x39 when a DP station goes missing,
    0x38 when the outage is cleared. ``rack`` encodes the module-rack byte
    Siemens puts in the Z2 field of OB 86. ``subnet`` is the DP subnet id
    (for multi-DP-line masters). ``laddr`` is the I base byte address of
    the slave's input window (matches the LADDR AWL passed to SFC 14).

    The last 8 bytes (DATE_TIME) are left zero; the dispatcher fills them
    from the wall clock when the OB is actually invoked.
    """
    si = bytearray(20)
    si[0] = 0x39 if incoming else 0x38      # EV_CLASS
    si[1] = 0xC4                            # FLT_ID: DP station
    si[2] = priority & 0xFF                 # PRIORITY
    si[3] = 86                              # OB_NUMBR
    si[4] = 0x00                            # RESERVED1
    si[5] = 0x54                            # IO_FLAG: DP slave
    si[6] = (laddr >> 8) & 0xFF             # MDL_ADDR hi
    si[7] = laddr & 0xFF                    # MDL_ADDR lo
    si[8] = subnet & 0xFF                   # subnet
    si[9] = rack & 0xFF                     # rack
    si[10] = (int(station_number) >> 8) & 0xFF
    si[11] = int(station_number) & 0xFF
    # Bytes 12..19 reserved for DATE_TIME; dispatcher fills.
    return si


def build_ob85_start_info(laddr=0, flt_id=0xB1, priority=26):
    """Pack a 20-byte OB 85 start info record for a DP diagnostic alarm.

    ``flt_id`` default 0xB1 = "load image for process inputs", which is
    what the S7-400 fires for a DP slave with an extended-diag bit while
    still in Data_Exchange. Pass 0xB3 to signal "load image for process
    outputs" (rare — queued output couldn't be delivered).
    """
    si = bytearray(20)
    si[0] = 0x35                            # EV_CLASS: incoming event
    si[1] = flt_id & 0xFF
    si[2] = priority & 0xFF
    si[3] = 85
    si[4] = 0x00
    si[5] = 0x54
    si[6] = (laddr >> 8) & 0xFF
    si[7] = laddr & 0xFF
    # Bytes 8..11 reserved; 12..19 DATE_TIME filled by dispatcher.
    return si


class DpStationFailureSource(EventSource):
    """Fires OB 86 when a DP station transitions between responding and
    not-responding.

    This source does not poll a timer — it's an event funnel. The
    pyprofibus hardware module calls ``report_station(...)`` whenever its
    slave-failure debouncer flips state. The source records the pending
    transitions and drains them into PendingEvents on the next poll(),
    which is also how the hardware sources in the dispatcher skeleton
    work (see §"Event sources" in 04_INTERRUPT_DISPATCHER.md).

    Separating report + drain keeps the controller's trigger_event path on
    the scan thread, avoids re-entrant calls from the hardware poll into
    the pending queue, and makes the transition history inspectable from
    tests.
    """

    def __init__(self, priority=26):
        self.ob_number = 86
        self.priority = priority
        self._pending = []   # list of (station_number, rack, subnet, laddr, incoming)
        self.fire_count = 0

    def report_station(self, station_number, rack=0, subnet=0, laddr=0,
                       incoming=True):
        """Called by the hardware backend when a station's responding
        status flips. ``incoming`` is True on failure (station missing),
        False when the station returns.
        """
        self._pending.append((
            int(station_number) & 0xFFFF,
            int(rack) & 0xFF,
            int(subnet) & 0xFF,
            int(laddr) & 0xFFFF,
            bool(incoming),
        ))

    def poll(self, controller, now):
        if not self._pending:
            return
        drained = self._pending
        self._pending = []
        for station, rack, subnet, laddr, incoming in drained:
            si = build_ob86_start_info(
                station_number=station,
                rack=rack,
                subnet=subnet,
                laddr=laddr,
                incoming=incoming,
                priority=self.priority)
            event = PendingEvent(
                ob_number=self.ob_number,
                priority=self.priority,
                start_info=si,
                trigger_time=now,
            )
            controller.trigger_event(event)
            self.fire_count += 1


class DpDiagAlarmSource(EventSource):
    """Fires OB 85 when a DP slave reports a diagnostic alarm.

    Same transport shape as DpStationFailureSource. The pyprofibus layer
    calls ``report_diag(laddr, ...)`` when a slave's extended-diag bit is
    set during Data_Exchange. Real S7-400 CPUs route diag alarms to OB 82;
    QuackS7 follows the spec and routes load-image failures here (OB 85
    covers the case where the module could not be read into the PII).
    OB 82 wiring lives in a separate event source owned by Track A.
    """

    def __init__(self, priority=26):
        self.ob_number = 85
        self.priority = priority
        self._pending = []   # list of (laddr, flt_id)
        self.fire_count = 0

    def report_diag(self, laddr, flt_id=0xB1):
        self._pending.append((
            int(laddr) & 0xFFFF,
            int(flt_id) & 0xFF,
        ))

    def poll(self, controller, now):
        if not self._pending:
            return
        drained = self._pending
        self._pending = []
        for laddr, flt_id in drained:
            si = build_ob85_start_info(laddr=laddr, flt_id=flt_id,
                                        priority=self.priority)
            event = PendingEvent(
                ob_number=self.ob_number,
                priority=self.priority,
                start_info=si,
                trigger_time=now,
            )
            controller.trigger_event(event)
            self.fire_count += 1
