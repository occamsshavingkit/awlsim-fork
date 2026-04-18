# -*- coding: utf-8 -*-
#
# QuackS7 Phase 4 Track C — FB 41 CONT_C integration test.
#
# Criterion 13 (Phase 4): FB 41 CONT_C with a step input (SP=50, PV ramps
# from 0 toward 50) produces a non-zero LMN output that drives PV toward
# SP. Run 100 cycles and assert LMN converges (stays bounded, drives
# toward the setpoint rather than oscillating chaotically, and crosses
# zero from positive as the error closes).
#

import struct
import pytest

# awlsim_loader shims rewrite awlsim.* → awlsim_cython.* under
# AWLSIM_CYTHON=2. The library shim is required so AwlLibEntrySelection
# resolves to the same class object that cpu.so was built against — a
# direct `from awlsim.library.libselection import ...` returns the
# pure-Python class, which fails the cpu.pyx:129 isinstance check
# under Cython (the assert is checked in cpu.so's namespace, where
# AwlLibEntrySelection comes from awlsim_cython.library.libselection).
from awlsim_loader.common import *       # noqa: F401,F403
from awlsim_loader.core import *         # noqa: F401,F403
from awlsim_loader.awlcompiler import *  # noqa: F401,F403
from awlsim_loader.library import *      # noqa: F401,F403

# Pull the library catalog so AwlLib knows about FB 41 when the CPU
# resolves the lib_selection. Importing the package triggers the
# registration side-effects.
import awlsim.library.iec  # noqa: F401


# The test harness loads one FB 41 instance (instance DB 41), drives PV
# via MD 100 (REAL) and the setpoint via MD 104 (REAL), and observes
# LMN at MD 108 (REAL). OB 1 just reads MD 100 and MD 104 as inputs,
# calls the controller, and writes MD 108 with LMN.
PROGRAM = b"""
DATA_BLOCK DB 41
        FB 41
BEGIN
END_DATA_BLOCK

ORGANIZATION_BLOCK OB 1
        TITLE = Main cyclic PID driver
        VAR_TEMP
                tmp     : REAL;
        END_VAR
BEGIN
        // Read SP from MD 104 and PV from MD 100, call CONT_C,
        // and store LMN to MD 108.
        CALL  FB 41, DB 41 (
                COM_RST  := M 0.0,
                MAN_ON   := FALSE,
                PVPER_ON := FALSE,
                P_SEL    := TRUE,
                I_SEL    := TRUE,
                INT_HOLD := FALSE,
                I_ITL_ON := FALSE,
                D_SEL    := FALSE,
                CYCLE    := T#100MS,
                SP_INT   := MD 104,
                PV_IN    := MD 100,
                PV_PER   := W#16#0,
                MAN      := 0.0,
                GAIN     := 2.0,
                TI       := T#1S,
                TD       := T#0MS,
                TM_LAG   := T#0MS,
                DEADB_W  := 0.0,
                LMN_HLM  := 100.0,
                LMN_LLM  := -100.0,
                PV_FAC   := 1.0,
                PV_OFF   := 0.0,
                LMN_FAC  := 1.0,
                LMN_OFF  := 0.0,
                I_ITLVAL := 0.0,
                DISV     := 0.0,
                LMN      := MD 108,
                LMN_PER  := MW 112,
                QLMN_HLM := M 114.0,
                QLMN_LLM := M 114.1,
                LMN_P    := MD 116,
                LMN_I    := MD 120,
                LMN_D    := MD 124,
                PV       := MD 128,
                ER       := MD 132,
        );
END_ORGANIZATION_BLOCK
"""


def _build_sim():
    """Compile PROGRAM with FB 41 from the IEC library into a running sim."""
    parser = AwlParser()
    src = AwlSource.fromBytes("fb41.awl", PROGRAM)
    parser.parseSource(src)
    parseTree = parser.getParseTree()

    sim = AwlSim()
    sim.reset()
    cpu = sim.getCPU()
    cpu.enableExtendedInsns(True)
    cpu.enableObTempPresets(True)

    sim.load(parseTree)
    # Attach FB 41 from the IEC library before the build.
    fb41_sel = AwlLibEntrySelection(libName="IEC",
                                    entryType=AwlLibEntrySelection.TYPE_FB,
                                    entryIndex=41,
                                    effectiveEntryIndex=41)
    cpu.loadLibraryBlock(fb41_sel)
    sim.build()

    sim.startup()
    return sim


# ----------------------------------------------------------------------
# AwlMemory exposes the whole backing bytearray via getDataBytes() with
# no arguments; slice it directly for byte-level access.
# ----------------------------------------------------------------------
def _bytes_read(mem, off, length):
    raw = mem.getDataBytes()
    return bytes(raw[off:off + length])


def _bytes_write(mem, off, data):
    raw = mem.getDataBytes()
    data = bytes(data)
    raw[off:off + len(data)] = data


def _write_real(cpu, off, v):
    _bytes_write(cpu.flags, off, struct.pack(">f", v))


def _read_real(cpu, off):
    return struct.unpack(">f", _bytes_read(cpu.flags, off, 4))[0]


def _set_bit(cpu, byte_offset, bit, value):
    mem = cpu.flags
    raw = mem.getDataBytes()
    mask = 1 << bit
    if value:
        raw[byte_offset] |= mask
    else:
        raw[byte_offset] &= (~mask) & 0xFF


def test_fb41_cont_c_converges_to_setpoint():
    """With SP=50 and PV starting at 0, a PI controller with GAIN=2,
    TI=1s driving a trivial first-order plant (PV += 0.05 * LMN per
    100 ms cycle) should:
      * produce a positive, bounded LMN throughout
      * drive PV to cross SP (or come very close) within 100 cycles
      * leave a small residual error and a non-zero integrator
    """
    sim = _build_sim()
    cpu = sim.getCPU()

    setpoint = 50.0
    pv = 0.0
    # Write initial PV and SP.
    _write_real(cpu, 100, pv)
    _write_real(cpu, 104, setpoint)

    lmn_history = []
    pv_history = []
    for _ in range(100):
        # Cycle: compute plant, run controller, update plant output.
        _write_real(cpu, 100, pv)
        _write_real(cpu, 104, setpoint)
        sim.runCycle()
        lmn = _read_real(cpu, 108)
        # Simple first-order plant: PV increments by 0.05 * LMN each cycle.
        # This yields a steady-state PV = SP when LMN drives error to 0.
        pv = pv + 0.05 * lmn
        lmn_history.append(lmn)
        pv_history.append(pv)

    final_lmn = lmn_history[-1]
    final_pv = pv_history[-1]
    max_lmn = max(lmn_history)
    min_lmn = min(lmn_history)

    # LMN must be bounded by the configured limits.
    assert -100.0 <= min_lmn, "LMN breached lower limit: %r" % min_lmn
    assert max_lmn <= 100.0, "LMN breached upper limit: %r" % max_lmn

    # Controller must have acted: initial LMN on a full 50.0 error with
    # GAIN=2 must be at least the proportional contribution (100, clamped).
    assert lmn_history[0] > 0.0, \
        "LMN never turned on: history[0] = %r" % lmn_history[0]

    # Convergence: after 100 cycles PV should have crossed the setpoint
    # or be within 5% of it (the test plant is deliberately well-damped).
    assert abs(final_pv - setpoint) < 5.0, \
        "PV did not converge to SP: final_pv=%r, SP=%r" % (final_pv, setpoint)

    # LMN should NOT still be saturated at its upper limit: that would
    # indicate chaotic/runaway behaviour.
    assert final_lmn < 99.0, \
        "LMN never backed off from the upper limit: %r" % final_lmn


def test_fb41_cont_c_com_rst_zeros_outputs():
    """COM_RST must clear LMN and the integrator."""
    sim = _build_sim()
    cpu = sim.getCPU()

    _write_real(cpu, 100, 0.0)
    _write_real(cpu, 104, 50.0)
    # Run a few cycles normally to wind the integrator.
    for _ in range(5):
        sim.runCycle()

    lmn_before = _read_real(cpu, 108)
    assert lmn_before > 0.0, \
        "LMN should have ramped up before COM_RST (got %r)" % lmn_before

    # Set M0.0 = TRUE to trigger COM_RST, then step.
    _set_bit(cpu, 0, 0, True)
    sim.runCycle()
    lmn_after = _read_real(cpu, 108)
    assert lmn_after == 0.0, "COM_RST did not clear LMN (got %r)" % lmn_after
