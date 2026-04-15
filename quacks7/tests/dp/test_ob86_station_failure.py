# -*- coding: utf-8 -*-
#
# QuackS7 - Phase 4 Track B criterion 12: OB 86 station-failure event
#
# Verifies that DpStationFailureSource.report_station() drains into a
# PendingEvent on the next runCycle and the controller dispatches OB 86.
# Also verifies the start_info the source builds matches the 20-byte
# OB 86 layout Siemens documents (byte-level inspection of the queued
# event before dispatch).
#

from __future__ import division, absolute_import, print_function, unicode_literals

import unittest

from awlsim_loader.common import *       # noqa: F401,F403
from awlsim_loader.core import *         # noqa: F401,F403
from awlsim_loader.awlcompiler import *  # noqa: F401,F403


PROGRAM = b"""
ORGANIZATION_BLOCK OB 86
        VAR_TEMP
                EV_CLASS        : BYTE;
                FLT_ID          : BYTE;
                PRIORITY        : BYTE;
                OB_NR           : BYTE;
                RESERVED1       : BYTE;
                IO_FLAG         : BYTE;
                MDL_ADDR        : WORD;
                SUBNET          : BYTE;
                RACK            : BYTE;
                STATION         : WORD;
                OB86_DATE_TIME  : DATE_AND_TIME;
        END_VAR
BEGIN
        L       MW 0
        L       1
        +I
        T       MW 0
END_ORGANIZATION_BLOCK

ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                dummy : INT;
        END_VAR
BEGIN
        NOP     0
END_ORGANIZATION_BLOCK
"""


def _build_sim():
    parser = AwlParser()
    src = AwlSource.fromBytes("ob86.awl", PROGRAM)
    parser.parseSource(src)
    sim = AwlSim()
    sim.reset()
    cpu = sim.getCPU()
    cpu.enableExtendedInsns(True)
    cpu.enableObTempPresets(True)
    sim.load(parser.getParseTree())
    sim.build()
    cpu.setupInterruptController()
    sim.startup()
    return sim


def _read_mw(cpu, offset):
    raw = cpu.flags.getDataBytes()
    hi = raw[offset]
    lo = raw[offset + 1]
    v = (hi << 8) | lo
    if v & 0x8000:
        v -= 0x10000
    return v


class Ob86StationFailureTest(unittest.TestCase):
    """Criterion 12: simulated station failure -> OB 86 fires once per
    transition, and the DpStationFailureSource builds a correctly-shaped
    start_info record.
    """

    def test_failure_transition_fires_ob86(self):
        sim = _build_sim()
        cpu = sim.getCPU()

        sim.runCycle()
        self.assertEqual(_read_mw(cpu, 0), 0,
                         "No events reported yet; OB 86 must not fire")

        cpu.intCtrl.dp_station_failure.report_station(
            station_number=3, rack=0, subnet=0,
            laddr=0x0100, incoming=True)

        sim.runCycle()
        self.assertEqual(_read_mw(cpu, 0), 1,
                         "OB 86 must fire once on station failure")
        self.assertEqual(cpu.intCtrl.dp_station_failure.fire_count, 1)

        # No new reports - must not re-fire.
        sim.runCycle()
        self.assertEqual(_read_mw(cpu, 0), 1)

    def test_recovery_after_failure_fires_twice(self):
        sim = _build_sim()
        cpu = sim.getCPU()

        cpu.intCtrl.dp_station_failure.report_station(
            station_number=3, laddr=0x0100, incoming=True)
        sim.runCycle()
        self.assertEqual(_read_mw(cpu, 0), 1)

        cpu.intCtrl.dp_station_failure.report_station(
            station_number=3, laddr=0x0100, incoming=False)
        sim.runCycle()
        self.assertEqual(_read_mw(cpu, 0), 2,
                         "OB 86 must fire again on recovery")

    def test_start_info_shape(self):
        """The source should build a 20-byte start_info whose layout
        follows the OB 86 spec: EV_CLASS=0x39 incoming / 0x38 outgoing,
        FLT_ID=0xC4, OB_NUMBR=86, MDL_ADDR=laddr, station at bytes 10-11.
        """
        sim = _build_sim()
        cpu = sim.getCPU()

        # Suppress dispatch so the event stays on the queue where we can
        # inspect it.
        cpu.intCtrl.global_irt_disabled = False
        cpu.intCtrl.dp_station_failure.report_station(
            station_number=7, rack=0, subnet=0,
            laddr=0x0200, incoming=True)
        # Poll manually without running the OB.
        cpu.intCtrl.poll_event_sources(now=0.0)

        ev = cpu.intCtrl.peek_highest()
        self.assertIsNotNone(ev)
        self.assertEqual(ev.ob_number, 86)
        si = ev.start_info
        self.assertEqual(len(si), 20)
        self.assertEqual(si[0], 0x39, "EV_CLASS incoming")
        self.assertEqual(si[1], 0xC4, "FLT_ID DP station")
        self.assertEqual(si[3], 86, "OB_NUMBR")
        self.assertEqual(si[5], 0x54, "IO_FLAG DP slave")
        self.assertEqual((si[6] << 8) | si[7], 0x0200, "MDL_ADDR")
        self.assertEqual((si[10] << 8) | si[11], 7, "station number")

    def test_report_drops_when_global_irt_disabled(self):
        """SFC 39 semantics: an event that arrives while IRT is disabled
        is lost rather than queued.
        """
        sim = _build_sim()
        cpu = sim.getCPU()

        cpu.intCtrl.global_irt_disabled = True
        cpu.intCtrl.dp_station_failure.report_station(
            station_number=3, laddr=0x0100, incoming=True)
        sim.runCycle()
        self.assertEqual(_read_mw(cpu, 0), 0,
                         "Event must be dropped while IRT is disabled")

        # Re-enabling alone doesn't resurrect the lost event.
        cpu.intCtrl.global_irt_disabled = False
        sim.runCycle()
        self.assertEqual(_read_mw(cpu, 0), 0)

        # A fresh report after re-enable delivers.
        cpu.intCtrl.dp_station_failure.report_station(
            station_number=3, laddr=0x0100, incoming=True)
        sim.runCycle()
        self.assertEqual(_read_mw(cpu, 0), 1)


if __name__ == "__main__":
    unittest.main()
