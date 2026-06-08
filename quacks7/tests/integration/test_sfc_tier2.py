# -*- coding: utf-8 -*-
#
# QuackS7 - Phase 4 Track A Tier 2 SFC integration tests
#
# Covers acceptance criteria 4, 6, 7 from 00_PHASES.md:
#   4. SFC 32 SRT_DINT fires OB 20 after the configured delay (Python
#      test with synthetic monotonic time).
#   6. SFC 41 DIS_AIRT x 3 + SFC 42 EN_AIRT x 3 nesting per-priority.
#   7. SFC 39 DIS_IRT MODE=0x00 loses events; SFC 40 EN_IRT re-enables.
#
# All tests drive `monotonic_time` with a FakeClock so they run in zero
# wall time. Each test rebuilds a tiny AWL program exercising just the
# SFC under test.
#

import pytest
from contextlib import ExitStack

from awlsim_loader.common import *       # noqa: F401,F403
from awlsim_loader.core import *         # noqa: F401,F403
from awlsim_loader.awlcompiler import *  # noqa: F401,F403

import awlsim.common.monotonic as _monotonic


class FakeClock(object):
    """Synthetic monotonic-time source the test drives manually."""

    def __init__(self, start=0.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


@pytest.fixture
def patched_clock(monkeypatch):
    clock = FakeClock(start=1000.0)
    monkeypatch.setattr(_monotonic, "monotonic_time", clock)
    with ExitStack() as stack:
        try:
            import awlsim_cython.common.monotonic as _cy_monotonic
        except ImportError:
            pass
        else:
            if hasattr(_cy_monotonic, "_monotonicTimeHandler"):
                orig_handler = _cy_monotonic._monotonicTimeHandler
                monkeypatch.setattr(_cy_monotonic, "_monotonicTimeHandler", clock)
                stack.callback(
                    setattr, _cy_monotonic, "_monotonicTimeHandler", orig_handler)
        import awlsim.core.cpu as cpu_mod
        monkeypatch.setattr(cpu_mod, "monotonic_time", clock)
        from awlsim.core.cpu import S7CPU
        orig_defaults = S7CPU.updateTimestamp.__defaults__
        S7CPU.updateTimestamp.__defaults__ = (clock,)
        try:
            yield clock
        finally:
            S7CPU.updateTimestamp.__defaults__ = orig_defaults


def _build_sim(program_bytes):
    parser = AwlParser()
    src = AwlSource.fromBytes("t.awl", program_bytes)
    parser.parseSource(src)
    parseTree = parser.getParseTree()

    sim = AwlSim()
    sim.reset()
    cpu = sim.getCPU()
    cpu.enableExtendedInsns(True)
    cpu.enableObTempPresets(True)

    sim.load(parseTree)
    sim.build()
    cpu.setupInterruptController()
    sim.startup()
    return sim


def _read_mw(cpu, offset):
    """Read a signed 16-bit INT from M memory."""
    raw = cpu.flags.getDataBytes()
    hi = raw[offset]
    lo = raw[offset + 1]
    v = (hi << 8) | lo
    if v & 0x8000:
        v -= 0x10000
    return v


# ----------------------------------------------------------------------
# Criterion 4: SFC 32 SRT_DINT fires OB 20 after the configured delay.
# ----------------------------------------------------------------------

PROGRAM_C4 = b"""
ORGANIZATION_BLOCK OB 20
        VAR_TEMP
                dummy : INT;
        END_VAR
BEGIN
        L       MW 100
        L       1
        +I
        T       MW 100
END_ORGANIZATION_BLOCK

ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                RET : INT;
        END_VAR
BEGIN
        L       MW 0
        L       0
        ==I
        SPBN    _skp

        // Arm OB 20 with 50 ms delay on the very first cycle.
        CALL    SFC 32 (
                OB_NR   := 20,
                DTIME   := T#50MS,
                SIGN    := W#16#1234,
                RET_VAL := #RET,
        )
_skp:   NOP     0
        L       MW 0
        L       1
        +I
        T       MW 0
END_ORGANIZATION_BLOCK
"""


def test_sfc32_fires_ob20_after_delay(patched_clock):
    sim = _build_sim(PROGRAM_C4)
    cpu = sim.getCPU()

    # Cycle 0: OB 1 runs and arms SFC 32 with 50 ms.
    patched_clock.advance(0.001)
    sim.runCycle()
    assert _read_mw(cpu, 100) == 0, "OB 20 must not have fired yet"

    # Jump 25 ms - still not due.
    patched_clock.advance(0.025)
    sim.runCycle()
    assert _read_mw(cpu, 100) == 0

    # Jump past 50 ms total - should fire.
    patched_clock.advance(0.030)
    sim.runCycle()
    assert _read_mw(cpu, 100) == 1, \
        "OB 20 must have fired once, MW 100 = %d" % _read_mw(cpu, 100)

    # Subsequent cycles: must not re-fire (SFC 32 is one-shot).
    patched_clock.advance(0.100)
    sim.runCycle()
    assert _read_mw(cpu, 100) == 1


# ----------------------------------------------------------------------
# Criterion 6: SFC 41 DIS_AIRT x 3, SFC 42 EN_AIRT x 3 nesting.
# ----------------------------------------------------------------------

PROGRAM_C6 = b"""
ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                RET : INT;
        END_VAR
BEGIN
        // DIS_AIRT 3 times; track counts in MW 2/4/6.
        CALL    SFC 41 ( RET_VAL := #RET, )
        L       #RET
        T       MW 2
        CALL    SFC 41 ( RET_VAL := #RET, )
        L       #RET
        T       MW 4
        CALL    SFC 41 ( RET_VAL := #RET, )
        L       #RET
        T       MW 6

        // EN_AIRT 3 times; track counts in MW 10/12/14.
        CALL    SFC 42 ( RET_VAL := #RET, )
        L       #RET
        T       MW 10
        CALL    SFC 42 ( RET_VAL := #RET, )
        L       #RET
        T       MW 12
        CALL    SFC 42 ( RET_VAL := #RET, )
        L       #RET
        T       MW 14

        // One extra EN_AIRT when counter is 0 - expect 0x8080.
        CALL    SFC 42 ( RET_VAL := #RET, )
        L       #RET
        T       MW 20

        CALL SFC 46 // STOP CPU
END_ORGANIZATION_BLOCK
"""


def test_sfc41_sfc42_nesting(patched_clock):
    sim = _build_sim(PROGRAM_C6)
    cpu = sim.getCPU()

    # STOP will raise MaintenanceRequest - catch it.
    from awlsim.common.exceptions import MaintenanceRequest
    maintenance_requests = (MaintenanceRequest,)
    try:
        from awlsim_cython.common.exceptions import (
            MaintenanceRequest as CythonMaintenanceRequest,
        )
    except ImportError:
        pass
    else:
        maintenance_requests = (MaintenanceRequest, CythonMaintenanceRequest)
    try:
        sim.runCycle()
    except maintenance_requests:
        pass

    # DIS_AIRT returns new count after increment.
    assert _read_mw(cpu, 2) == 1
    assert _read_mw(cpu, 4) == 2
    assert _read_mw(cpu, 6) == 3
    # EN_AIRT returns remaining count after decrement.
    assert _read_mw(cpu, 10) == 2
    assert _read_mw(cpu, 12) == 1
    assert _read_mw(cpu, 14) == 0
    # Extra EN_AIRT past zero returns 0x8080 -> -32640 as signed INT.
    assert (_read_mw(cpu, 20) & 0xFFFF) == 0x8080


# ----------------------------------------------------------------------
# Criterion 7: SFC 39 DIS_IRT MODE=0x00 disables all; events are lost.
#              SFC 40 EN_IRT re-enables.
# ----------------------------------------------------------------------

PROGRAM_C7 = b"""
ORGANIZATION_BLOCK OB 20
        VAR_TEMP
                dummy : INT;
        END_VAR
BEGIN
        L       MW 100
        L       1
        +I
        T       MW 100
END_ORGANIZATION_BLOCK

ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                RET : INT;
        END_VAR
BEGIN
        // Step 0: disable all interrupts, arm OB 20 delay.
        L       MW 0
        L       0
        ==I
        SPBN    _s1
        CALL    SFC 39 (
                MODE    := B#16#00,
                OB_NR   := 0,
                RET_VAL := #RET,
        )
        CALL    SFC 32 (
                OB_NR   := 20,
                DTIME   := T#10MS,
                SIGN    := W#16#0001,
                RET_VAL := #RET,
        )
        L       1
        T       MW 0
        BEA
_s1:    NOP     0

        // Step 2: after several cycles with events lost, re-enable and
        // arm a fresh OB 20. Note OB 20 is one-shot; the first arm's
        // event may have been emitted by the source and dropped by the
        // controller because global_irt_disabled was true.
        L       MW 0
        L       5
        ==I
        SPBN    _s2
        CALL    SFC 40 (
                MODE    := B#16#00,
                OB_NR   := 0,
                RET_VAL := #RET,
        )
        CALL    SFC 32 (
                OB_NR   := 20,
                DTIME   := T#10MS,
                SIGN    := W#16#0002,
                RET_VAL := #RET,
        )
_s2:    NOP     0

        L       MW 0
        L       1
        +I
        T       MW 0
END_ORGANIZATION_BLOCK
"""


def test_sfc39_loses_events_sfc40_reenables(patched_clock):
    sim = _build_sim(PROGRAM_C7)
    cpu = sim.getCPU()

    # Cycle 0: disable-all + arm 10ms OB 20.
    patched_clock.advance(0.001)
    sim.runCycle()
    assert cpu.intCtrl.global_irt_disabled is True
    assert _read_mw(cpu, 100) == 0

    # Cycles 1..4: advance past the 10 ms mark. OB 20 event arrives at
    # the source but is REJECTED by trigger_event() because
    # global_irt_disabled is True. Event is lost - not queued.
    for _ in range(4):
        patched_clock.advance(0.020)
        sim.runCycle()
    assert _read_mw(cpu, 100) == 0, \
        "OB 20 must not have fired while disabled; MW 100 = %d" % _read_mw(cpu, 100)
    # The event source armed on cycle 0 has already fired-and-dropped;
    # the delay entry is back to idle.
    assert cpu.intCtrl.delay_entries[20].fire_at is None

    # Cycle 5: re-enable + arm again.
    patched_clock.advance(0.001)
    sim.runCycle()
    assert cpu.intCtrl.global_irt_disabled is False
    assert _read_mw(cpu, 100) == 0  # second arm still pending

    # Now advance 20 ms - OB 20 should fire.
    patched_clock.advance(0.020)
    sim.runCycle()
    assert _read_mw(cpu, 100) == 1, \
        "OB 20 must fire after re-enable; MW 100 = %d" % _read_mw(cpu, 100)
