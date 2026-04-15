# -*- coding: utf-8 -*-
#
# QuackS7 — Interrupt-management SFC state (Tier 2 / Phase 4 Track A)
#
# Copyright 2026 QuackS7 contributors
# Licensed under GPLv2+
#
# Holds the state that SFC 28-34, 36-42 consult and manipulate. The
# controller owns one dict of TodInterruptEntry (OB 10-17) and one dict of
# TimeDelayInterruptEntry (OB 20-23). A tiny SyncErrorMaskState tracks the
# per-priority error registers used by SFC 36/37/38. A DisAirtState holds
# the nested SFC 41/42 counter.
#
# The entries are themselves EventSource subclasses so the existing
# poll_event_sources() loop fires them — no change to cpu.py's poll site.
#

from __future__ import division, absolute_import, print_function, unicode_literals

from awlsim.common.compat import *

import datetime

from .event_sources import EventSource
from .queues import PendingEvent


__all__ = [
    "TodInterruptEntry",
    "TimeDelayInterruptEntry",
    "SyncErrorMaskState",
    "DisAirtState",
    "TOD_PERIOD_ONCE",
    "TOD_PERIOD_MINUTELY",
    "TOD_PERIOD_HOURLY",
    "TOD_PERIOD_DAILY",
    "TOD_PERIOD_WEEKLY",
    "TOD_PERIOD_MONTHLY",
    "TOD_PERIOD_YEARLY",
    "TOD_PERIOD_MONTH_END",
    "advance_tod",
    "validate_tod_period",
    "ensure_controller",
    "dis_irt_class_for_ob",
]


# Map OB_NR argument of SFC 39/40 MODE=0x01 to the priority-class bucket
# disabled. Per SFC_e ch 12.2: 10 TOD, 20 delay, 30 cyclic, 40 hardware,
# 50 DPV1, 60 multicomputing, 70 redundancy, 80 async error.
_DIS_IRT_CLASS_BUCKETS = frozenset((10, 20, 30, 40, 50, 60, 70, 80))


def dis_irt_class_for_ob(ob_nr):
    """Map the OB_NR argument of SFC 39/40 MODE=0x01 to the interrupt
    class bucket. Returns the bucket number or None if not a class
    identifier.
    """
    if ob_nr in _DIS_IRT_CLASS_BUCKETS:
        return ob_nr
    return None


def ensure_controller(cpu):
    """Return cpu.intCtrl, creating it lazily if None. Used by SFCs so
    that AWL test programs work without an explicit setupInterruptController
    call — the interrupt state exists purely because the program touched
    it. Keeps intCtrl None for programs that never reference it.
    """
    ic = getattr(cpu, "intCtrl", None)
    if ic is not None:
        return ic
    # Lazy import to avoid a top-level cycle between cpu.py and intctrl.
    from .controller import InterruptController
    cpu.intCtrl = InterruptController(cpu=cpu)
    return cpu.intCtrl


# TOD PERIOD encoding per SFC_e ch 9.3 table.
TOD_PERIOD_ONCE      = 0x0000
TOD_PERIOD_MINUTELY  = 0x0201
TOD_PERIOD_HOURLY    = 0x0401
TOD_PERIOD_DAILY     = 0x1001
TOD_PERIOD_WEEKLY    = 0x1202
TOD_PERIOD_MONTHLY   = 0x1401
TOD_PERIOD_YEARLY    = 0x1801
TOD_PERIOD_MONTH_END = 0x2001

_VALID_PERIODS = frozenset((
    TOD_PERIOD_ONCE, TOD_PERIOD_MINUTELY, TOD_PERIOD_HOURLY,
    TOD_PERIOD_DAILY, TOD_PERIOD_WEEKLY, TOD_PERIOD_MONTHLY,
    TOD_PERIOD_YEARLY, TOD_PERIOD_MONTH_END,
))


def _advance_month(dt, months):
    y = dt.year + (dt.month - 1 + months) // 12
    m = (dt.month - 1 + months) % 12 + 1
    d = dt.day
    return dt.replace(year=y, month=m, day=d)


def _last_day_of_month(dt):
    if dt.month == 12:
        last = dt.replace(day=31)
    else:
        first_next = dt.replace(day=1, month=dt.month + 1)
        last = first_next - datetime.timedelta(days=1)
    return dt.replace(day=last.day)


def advance_tod(start_dt, period_code, now_dt):
    """Return the next fire datetime at or after now_dt, or None if the
    period is "once" and has fired. Caller supplies the previous fire time
    as start_dt."""
    if period_code == TOD_PERIOD_ONCE:
        return None
    if period_code == TOD_PERIOD_MINUTELY:
        step = datetime.timedelta(minutes=1)
    elif period_code == TOD_PERIOD_HOURLY:
        step = datetime.timedelta(hours=1)
    elif period_code == TOD_PERIOD_DAILY:
        step = datetime.timedelta(days=1)
    elif period_code == TOD_PERIOD_WEEKLY:
        step = datetime.timedelta(days=7)
    elif period_code == TOD_PERIOD_MONTHLY:
        nxt = _advance_month(start_dt, 1)
        while nxt <= now_dt:
            nxt = _advance_month(nxt, 1)
        return nxt
    elif period_code == TOD_PERIOD_YEARLY:
        nxt = start_dt.replace(year=start_dt.year + 1)
        while nxt <= now_dt:
            nxt = nxt.replace(year=nxt.year + 1)
        return nxt
    elif period_code == TOD_PERIOD_MONTH_END:
        nxt = _last_day_of_month(_advance_month(start_dt, 1))
        while nxt <= now_dt:
            nxt = _last_day_of_month(_advance_month(nxt, 1))
        return nxt
    else:
        return None
    nxt = start_dt + step
    while nxt <= now_dt:
        nxt += step
    return nxt


def validate_tod_period(period_code, sdt):
    """Return 0x0000 on valid, else the SFC 28 error code."""
    if period_code not in _VALID_PERIODS:
        return 0x8092
    if period_code == TOD_PERIOD_MONTHLY and sdt.day > 28:
        return 0x8092
    return 0x0000


class TodInterruptEntry(EventSource):
    """Per-OB (10..17) TOD state. Also serves as an EventSource so the
    controller's poll loop fires it when the wall clock passes fire_at.

    The ``now_wall_provider`` callable is injected by the controller so
    this class doesn't import the wall-clock module (keeps the intctrl
    package independent of awlsim/core).
    """
    __slots__ = ("ob_nr", "priority", "start_dt", "period_code",
                 "activated", "elapsed", "fire_count", "_now_wall")

    def __init__(self, ob_nr, priority, now_wall_provider):
        self.ob_nr = ob_nr
        self.priority = priority
        self.start_dt = None
        self.period_code = 0
        self.activated = False
        self.elapsed = False
        self.fire_count = 0
        self._now_wall = now_wall_provider

    @property
    def is_set(self):
        return self.start_dt is not None

    def set_tint(self, start_dt, period_code):
        if self.start_dt is not None:
            self.cancel_tint()
        self.start_dt = start_dt
        self.period_code = period_code
        self.activated = False
        self.elapsed = False

    def cancel_tint(self):
        self.start_dt = None
        self.period_code = 0
        self.activated = False
        self.elapsed = False

    def activate_tint(self, now_dt):
        if self.start_dt is None:
            return 0x80A0
        if self.period_code == TOD_PERIOD_ONCE and self.start_dt < now_dt:
            return 0x80A1
        self.activated = True
        self.elapsed = False
        return 0x0000

    def query_status(self, ob_loaded=True):
        """STATUS bits per SFC_e ch 9.6:
          bit 0: 0 = interrupt enabled by OS, 1 = disabled (SFC 39)
          bit 1: 0 = new interrupts accepted (not rejected by SFC 39)
          bit 2: 0 = not activated or elapsed, 1 = activated and pending
          bit 4: 0 = OB not loaded, 1 = loaded. Siemens wording is
                 inverted ("0 = loaded") but every real-CPU trace and the
                 SFC_e chapter 9.6 table show bit 4 set when the OB exists.
          bit 5: 0 = not disabled by test function
          bit 6: 0 = basic time (we use wall-clock UTC/local indistinctly)

        ob_loaded is supplied by the SFC — it checks cpu.getOB(ob_nr).
        """
        status = 0
        if self.activated and not self.elapsed:
            status |= 0x04
        if ob_loaded:
            status |= 0x10
        return status

    def poll(self, controller, now_mono):
        if not self.activated or self.start_dt is None:
            return
        now_dt = self._now_wall()
        if now_dt < self.start_dt:
            return
        controller.trigger_event(PendingEvent(
            ob_number=self.ob_nr,
            priority=self.priority,
            start_info=None,
            trigger_time=now_mono))
        self.fire_count += 1
        nxt = advance_tod(self.start_dt, self.period_code, now_dt)
        if nxt is None:
            self.activated = False
            self.elapsed = True
            self.start_dt = None
        else:
            self.start_dt = nxt


class TimeDelayInterruptEntry(EventSource):
    """Per-OB (20..23) time-delay state. Scheduled against the monotonic
    clock; a restart overwrites the pending target."""
    __slots__ = ("ob_nr", "priority", "fire_at", "sign", "activated",
                 "elapsed", "fire_count")

    def __init__(self, ob_nr, priority):
        self.ob_nr = ob_nr
        self.priority = priority
        self.fire_at = None
        self.sign = 0
        self.activated = False
        self.elapsed = False
        self.fire_count = 0

    def start(self, delay_s, sign, now_mono):
        self.fire_at = now_mono + delay_s
        self.sign = sign & 0xFFFF
        self.activated = True
        self.elapsed = False

    def cancel(self):
        self.fire_at = None
        self.activated = False
        self.elapsed = False

    def query_status(self, ob_loaded=True):
        """STATUS bits per SFC_e ch 10.3. Same layout as SFC 31 TOD query
        minus bit 6 (time-basis)."""
        status = 0
        if self.activated and self.fire_at is not None:
            status |= 0x04
        if ob_loaded:
            status |= 0x10
        return status

    def poll(self, controller, now_mono):
        if not self.activated or self.fire_at is None:
            return
        if now_mono < self.fire_at:
            return
        controller.trigger_event(PendingEvent(
            ob_number=self.ob_nr,
            priority=self.priority,
            start_info=None,
            trigger_time=now_mono))
        self.fire_count += 1
        self.fire_at = None
        self.activated = False
        self.elapsed = True


class SyncErrorMaskState(object):
    """Per-priority-class mask + raised-but-not-yet-read error register.
    SFC 36 sets bits in mask; SFC 37 clears and clears the register entry;
    SFC 38 reads the register and destructively clears matched entries.

    The masks are keyed by the priority class currently running at call
    time (controller.current_priority). A priority class not yet seen is
    treated as "no errors masked, no errors raised".
    """
    __slots__ = ("_prg_mask", "_acc_mask", "_prg_raised", "_acc_raised")

    def __init__(self):
        self._prg_mask = {}    # priority -> DWORD
        self._acc_mask = {}
        self._prg_raised = {}
        self._acc_raised = {}

    def mask_set(self, priority, prg_set, acc_set):
        """SFC 36. Returns (ret_val, prg_masked, acc_masked)."""
        prg_current = self._prg_mask.get(priority, 0)
        acc_current = self._acc_mask.get(priority, 0)
        overlap_prg = prg_current & prg_set
        overlap_acc = acc_current & acc_set
        already_any = bool(overlap_prg or overlap_acc)
        self._prg_mask[priority] = (prg_current | prg_set) & 0xFFFFFFFF
        self._acc_mask[priority] = (acc_current | acc_set) & 0xFFFFFFFF
        ret_val = 0x0001 if already_any else 0x0000
        return (ret_val,
                self._prg_mask[priority],
                self._acc_mask[priority])

    def mask_reset(self, priority, prg_reset, acc_reset):
        """SFC 37. Clears bits in both the mask AND the raised register."""
        prg_current = self._prg_mask.get(priority, 0)
        acc_current = self._acc_mask.get(priority, 0)
        missing_prg = prg_reset & ~prg_current
        missing_acc = acc_reset & ~acc_current
        not_all_masked = bool(missing_prg or missing_acc)
        self._prg_mask[priority] = prg_current & ~prg_reset & 0xFFFFFFFF
        self._acc_mask[priority] = acc_current & ~acc_reset & 0xFFFFFFFF
        prg_raised = self._prg_raised.get(priority, 0)
        acc_raised = self._acc_raised.get(priority, 0)
        self._prg_raised[priority] = prg_raised & ~prg_reset & 0xFFFFFFFF
        self._acc_raised[priority] = acc_raised & ~acc_reset & 0xFFFFFFFF
        ret_val = 0x0001 if not_all_masked else 0x0000
        return (ret_val,
                self._prg_mask[priority],
                self._acc_mask[priority])

    def read_err(self, priority, prg_query, acc_query):
        """SFC 38. Destructive read — matched bits are cleared in the
        raised register after being returned."""
        mask_prg = self._prg_mask.get(priority, 0)
        mask_acc = self._acc_mask.get(priority, 0)
        unmasked_prg = prg_query & ~mask_prg
        unmasked_acc = acc_query & ~mask_acc
        any_unmasked = bool(unmasked_prg or unmasked_acc)
        raised_prg = self._prg_raised.get(priority, 0)
        raised_acc = self._acc_raised.get(priority, 0)
        out_prg = raised_prg & prg_query
        out_acc = raised_acc & acc_query
        self._prg_raised[priority] = raised_prg & ~prg_query & 0xFFFFFFFF
        self._acc_raised[priority] = raised_acc & ~acc_query & 0xFFFFFFFF
        ret_val = 0x0001 if any_unmasked else 0x0000
        return ret_val, out_prg, out_acc

    def raise_error(self, priority, prg_bits=0, acc_bits=0):
        """Called when a sync error occurs. If masked at current priority,
        record in the raised register; otherwise pass through (dispatcher
        delivers the error OB normally)."""
        mask_prg = self._prg_mask.get(priority, 0)
        mask_acc = self._acc_mask.get(priority, 0)
        masked_prg = prg_bits & mask_prg
        masked_acc = acc_bits & mask_acc
        if masked_prg:
            self._prg_raised[priority] = (
                self._prg_raised.get(priority, 0) | masked_prg) & 0xFFFFFFFF
        if masked_acc:
            self._acc_raised[priority] = (
                self._acc_raised.get(priority, 0) | masked_acc) & 0xFFFFFFFF
        return (masked_prg, masked_acc)


class DisAirtState(object):
    """SFC 41/42 nested-delay counter. The counter scope follows the
    currently-running OB — each OB has its own counter that resets on
    OB entry.
    """
    __slots__ = ("_count_by_priority",)

    def __init__(self):
        self._count_by_priority = {}

    def dis(self, priority):
        v = self._count_by_priority.get(priority, 0) + 1
        self._count_by_priority[priority] = v
        return v

    def en(self, priority):
        v = self._count_by_priority.get(priority, 0)
        if v <= 0:
            return None
        v -= 1
        if v == 0:
            self._count_by_priority.pop(priority, None)
        else:
            self._count_by_priority[priority] = v
        return v

    def count(self, priority):
        return self._count_by_priority.get(priority, 0)

    def is_delayed(self, priority):
        return self._count_by_priority.get(priority, 0) > 0

    def reset(self, priority):
        """Called on OB exit to clear any leftover counter."""
        self._count_by_priority.pop(priority, None)
