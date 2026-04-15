# -*- coding: utf-8 -*-
#
# QuackS7 — InterruptController
#
# Copyright 2026 QuackS7 contributors
# Licensed under GPLv2+
#
# Central scheduler for interrupt OBs. Owned by `cpu.intCtrl`. Holds the
# pending-event priority queues, the saved-context stack, the event sources,
# and the enable/disable flags (for SFC 39/40/41/42 wiring later).
#
# The controller is intentionally stateless about the CPU itself — it gets the
# CPU reference only to call trigger-time helpers (like diag-buffer logging
# on queue overflow). The actual snapshot/restore is driven by cpu.py per
# docs/architecture/04_INTERRUPT_DISPATCHER.md §"Modifications to cpu.py".
#

from __future__ import division, absolute_import, print_function, unicode_literals

from awlsim.common.compat import *

from .queues import PendingEvent, PriorityQueueSet
from .context import SavedCpuContext
from .sfc_state import (
    TodInterruptEntry,
    TimeDelayInterruptEntry,
    SyncErrorMaskState,
    DisAirtState,
)
from .event_sources import (
    DpStationFailureSource,
    DpDiagAlarmSource,
)


__all__ = [
    "InterruptController",
    "DEFAULT_PRIORITIES",
]


def _class_bucket_for_ob(ob_nr):
    """Map OB number to its SFC 39/40 class bucket.

    10-17 → 10, 20-23 → 20, 30-38 → 30, 40-47 → 40, 55-57 → 50,
    60-64 → 60, 70-73 → 70, 80-87 → 80. Returns None for OB 1 and
    other OBs not subject to class-scope disabling.
    """
    if 10 <= ob_nr <= 17:
        return 10
    if 20 <= ob_nr <= 23:
        return 20
    if 30 <= ob_nr <= 38:
        return 30
    if 40 <= ob_nr <= 47:
        return 40
    if 55 <= ob_nr <= 57:
        return 50
    if 60 <= ob_nr <= 64:
        return 60
    if 70 <= ob_nr <= 73:
        return 70
    if 80 <= ob_nr <= 87:
        return 80
    return None


# Lazy-imported wall clock accessor — keeps intctrl independent of
# awlsim.core at module load time per the upstream-fork-lazy-import pattern.
_WALL_CLOCK = [None]


def _get_wall_clock():
    if _WALL_CLOCK[0] is None:
        from awlsim.core.systemblocks.system_clock_state import (
            getCurrentDateTime,
        )
        _WALL_CLOCK[0] = getCurrentDateTime
    return _WALL_CLOCK[0]


def _now_wall():
    return _get_wall_clock()()


# Default OB-number → priority-class mapping, verified against
# references/siemens/S7prv54_e.pdf chapter 4. See the table in
# docs/architecture/04_INTERRUPT_DISPATCHER.md §"Required semantics".
DEFAULT_PRIORITIES = {
    1: 1,
    # TOD OB 10–17 all share priority 2.
    10: 2, 11: 2, 12: 2, 13: 2, 14: 2, 15: 2, 16: 2, 17: 2,
    # Time-delay OB 20–23.
    20: 3, 21: 4, 22: 5, 23: 6,
    # Cyclic OB 30–38.
    30: 7, 31: 8, 32: 9, 33: 10, 34: 11, 35: 12, 36: 13, 37: 14, 38: 15,
    # Hardware interrupt OB 40–47.
    40: 16, 41: 17, 42: 18, 43: 19, 44: 20, 45: 21, 46: 22, 47: 23,
    # DPV1.
    55: 2, 56: 2, 57: 2,
    # Multicomputing / synchronous cycle.
    60: 25, 61: 25, 62: 25, 63: 25, 64: 25,
    # H-CPU redundancy — loadable stubs only in QuackS7.
    70: 25, 72: 28, 73: 25,
    # Async error OBs. In RUN the default is 26 for OB 80 and 25 for OB 81–87
    # on S7-400; in startup all jump to 28. See the §"Required semantics"
    # table. The value below is the RUN-time default for OB 80; the rest are
    # overridden in config when needed.
    80: 26, 81: 25, 82: 25, 83: 25, 84: 25, 85: 25, 86: 25, 87: 25,
    88: 28,
    # Background.
    90: 29,
    # Startup OBs run under the startup priority model — 27 here is a
    # placeholder; the controller does not dispatch OB 100/101/102 from the
    # pending queue. cpu.startup() runs them directly.
    100: 27, 101: 27, 102: 27,
    # Sync errors run at the priority of the OB causing the error.
    # The entry here is symbolic; the dispatcher treats them as inline.
    121: 0, 122: 0,
}


class InterruptController(object):
    """Central scheduler for interrupt OBs.

    Usage (from cpu.py, in Phase 2 wiring):

        self.intCtrl = InterruptController(self, config=None)
        self.intCtrl.register_event_source(CyclicEventSource(35, 0.1, 12))
        ...
        # In runCycle():
        self.intCtrl.poll_event_sources(now)
        while self.intCtrl.has_pending():
            event = self.intCtrl.dequeue_highest()
            priority = event.priority
            self._runOBAtPriority(event.ob_number, priority)
    """

    def __init__(self, cpu, config=None):
        self.cpu = cpu
        self.config = config

        self.pending = PriorityQueueSet()
        self.saved_contexts = []   # Stack of SavedCpuContext.
        self.current_priority = 1  # OB 1 cyclic priority at boot.
        self.current_ob_number = 1

        # Global disable (SFC 39/40). Disabling causes events to queue up
        # until the queue is full, then be discarded per §"Queue overflow".
        self.global_irt_disabled = False
        # Async error disable (SFC 41/42).
        self.async_irt_disabled = False
        # Per-class disable bitmap — populated via SFC 36/37 in Phase 3+.
        self.class_disabled = set()
        # SFC 39/40 class-bucket disables (keyed by 10/20/30/40/50/60/70/80).
        self.irt_class_disabled = set()
        # SFC 39/40 MODE=0x02 single-OB disables.
        self.irt_ob_disabled = set()

        # ob_number -> priority. Starts with the verified defaults; caller
        # overrides from config.
        self.ob_priority = dict(DEFAULT_PRIORITIES)

        self.event_sources = []

        # Queue sizes per priority class. Default 8. Overridable from config.
        self._default_queue_depth = 8

        # SFC 28-34/36-38/41-42 state — one TodInterruptEntry per OB 10-17,
        # one TimeDelayInterruptEntry per OB 20-23, one shared
        # SyncErrorMaskState and DisAirtState. Each TOD/delay entry is
        # also registered as an EventSource so poll_event_sources fires it.
        self.tod_entries = {}
        for ob_nr in range(10, 18):
            entry = TodInterruptEntry(
                ob_nr=ob_nr,
                priority=self.ob_priority.get(ob_nr, 2),
                now_wall_provider=_now_wall)
            self.tod_entries[ob_nr] = entry
            self.event_sources.append(entry)

        self.delay_entries = {}
        for ob_nr in range(20, 24):
            entry = TimeDelayInterruptEntry(
                ob_nr=ob_nr,
                priority=self.ob_priority.get(ob_nr, 3))
            self.delay_entries[ob_nr] = entry
            self.event_sources.append(entry)

        self.sync_mask = SyncErrorMaskState()
        self.dis_airt = DisAirtState()

        # DP event sources — OB 85 (diag alarm) and OB 86 (station failure).
        # Hardware backends reach these via cpu.intCtrl.dp_station_failure /
        # .dp_diag_alarm. Priority defaults match S7-400 RUN-time 25/26 as
        # documented in the priority table in 04_INTERRUPT_DISPATCHER.md.
        self.dp_station_failure = DpStationFailureSource(
            priority=self.ob_priority.get(86, 26))
        self.dp_diag_alarm = DpDiagAlarmSource(
            priority=self.ob_priority.get(85, 26))
        self.event_sources.append(self.dp_station_failure)
        self.event_sources.append(self.dp_diag_alarm)

    # --- Configuration hooks --------------------------------------------

    def register_event_source(self, source):
        """Add an event source. Called at startup from the config loader."""
        self.event_sources.append(source)

    def set_priority(self, ob_number, priority):
        """Override the priority class for a single OB. Configurable on
        S7-400 per the priority table in 04_INTERRUPT_DISPATCHER.md.
        """
        self.ob_priority[ob_number] = priority

    def configure_queue(self, priority, depth):
        """Set the queue depth for a specific priority class."""
        self.pending.register(priority, maxlen=depth)

    # --- Runtime event ingress ------------------------------------------

    def trigger(self, ob_number, start_info=None, trigger_time=0.0):
        """Trigger an interrupt by OB number. Used by hardware backends and
        by SFC 32 SRT_DINT (time-delay arming).
        """
        priority = self.ob_priority.get(ob_number, 1)
        event = PendingEvent(
            ob_number=ob_number,
            priority=priority,
            start_info=start_info,
            trigger_time=trigger_time,
        )
        return self.trigger_event(event)

    def trigger_event(self, event):
        """Push a PendingEvent onto the right priority queue. Returns True
        if accepted, False if rejected (global/class/OB disabled or queue
        overflowed).

        SFC 39 semantics: events arriving while disabled are *lost*, not
        queued — matches the manual's "events are not entered in the queue,
        they are lost" note. This is distinct from SFC 41's delay behavior.
        """
        if self.global_irt_disabled:
            return False
        if event.priority in self.class_disabled:
            return False
        if event.ob_number in self.irt_ob_disabled:
            return False
        # Class-bucket disable (SFC 39 MODE=0x01).
        ob_bucket = _class_bucket_for_ob(event.ob_number)
        if ob_bucket is not None and ob_bucket in self.irt_class_disabled:
            return False
        accepted = self.pending.push(event)
        if not accepted:
            self._on_queue_overflow(event)
        return accepted

    # Set by cpu.setupInterruptController so queue overflow can trigger
    # OB 80 with error 0x07 and write a diag-buffer entry. Left as a
    # no-op in pure unit-test contexts.
    overflow_handler = None

    def _on_queue_overflow(self, event):
        """Called when a PendingEvent was discarded because the queue for
        its priority class was full. Real CPUs trigger OB 80 with error
        code B#16#07 per §"Queue overflow" of 04_INTERRUPT_DISPATCHER.md.
        """
        if self.overflow_handler is not None:
            self.overflow_handler(event)

    # --- Runtime event egress -------------------------------------------

    def poll_event_sources(self, now):
        """Called once per runCycle from cpu.py. Lets every source push
        any fires it has become aware of.
        """
        for source in self.event_sources:
            source.poll(self, now)

    def has_pending(self, min_priority=2):
        """True iff at least one event is queued at or above min_priority.
        Default min_priority=2 excludes the cyclic OB 1 slot.
        """
        return self.pending.has_pending(min_priority=min_priority)

    def dequeue_highest(self, min_priority=2):
        """Pop the highest-priority pending event, or None if nothing is
        eligible. The dispatcher calls this in a loop until it returns None.
        """
        return self.pending.pop_highest(min_priority=min_priority)

    def peek_highest(self, min_priority=2):
        """Return the highest-priority pending event without popping it.
        The dispatcher uses this to check whether to preempt, without
        committing to a dequeue if the priority is too low.
        """
        return self.pending.peek_highest(min_priority=min_priority)

    def preempt_check(self):
        """Fast "is anything at a higher priority than what we're running
        now?" query. Used at safe points in long-running SFCs (BLKMOV loop,
        FILL loop, WAIT loop) to give higher-priority OBs a chance to fire.
        Returns True iff the dispatcher should hand control back up.
        """
        return self.has_pending(min_priority=self.current_priority + 1)

    # --- Context stack (invoked by cpu.py wiring) -----------------------

    def push_context(self, ctx):
        """Called by cpu._runOBAtPriority when preempting. ctx is a
        SavedCpuContext built via quacks7.intctrl.context.snapshot_cpu.
        """
        self.saved_contexts.append(ctx)

    def pop_context(self):
        """Return and remove the most recently pushed context, or None
        if the stack is empty.
        """
        if not self.saved_contexts:
            return None
        return self.saved_contexts.pop()

    # --- Introspection (used by SFC 6 RD_SINFO) -------------------------

    def current_ob_info(self):
        """Return a dict usable by SFC 6 RD_SINFO to populate TOP_SI/
        START_UP_SI. Values match the start-info layout Siemens documents
        in SFC_e__1_.pdf chapter 13.2 — the caller marshalls this into
        20-byte OB start info.
        """
        return {
            "ob_number": self.current_ob_number,
            "priority": self.current_priority,
            "num_active_contexts": len(self.saved_contexts),
        }

    def suspended_ob_info(self):
        """Return info about the most recently suspended OB, or None if
        nothing is suspended. For SFC 6 START_UP_SI.
        """
        if not self.saved_contexts:
            return None
        ctx = self.saved_contexts[-1]
        return {
            "ob_number": ctx.suspended_ob_number,
            "priority": ctx.suspended_priority,
        }
