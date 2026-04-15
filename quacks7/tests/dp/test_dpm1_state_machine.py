# -*- coding: utf-8 -*-
#
# QuackS7 - Phase 4 Track B criterion 10: DPM1 state machine round-trip
#
# Drives a real pyprofibus DPM1 master against its dummy PHY using the
# hand-trimmed ET200S IM151 GSD fixture. Asserts that the state machine
# reaches DATA_EX and that a DataExchange cycle round-trips bytes via
# the echo-DX dummy PHY.
#
# A second pair of tests uses the FakeDpBackend to prove that SFC 14 /
# SFC 15 invoked from AWL end-to-end round-trip bytes through the
# DpBackendRegistry. Splitting the two layers keeps the pyprofibus leg
# isolated from the SFC compilation leg so a failure tells us which
# boundary broke.
#

from __future__ import division, absolute_import, print_function, unicode_literals

import os
import unittest

# Loader shim + register pyprofibus on sys.path via _dp_testutil.
from awlsim_loader.common import *       # noqa: F401,F403
from awlsim_loader.core import *         # noqa: F401,F403
from awlsim_loader.awlcompiler import *  # noqa: F401,F403

from quacks7.tests.dp._dp_testutil import (
    FakeDpBackend, fresh_registry, gsd_path,
)
from quacks7.dp.registry import DpSlaveHandle


class DpM1StateMachineTest(unittest.TestCase):
    """Pure pyprofibus drive: real GSD fixture + dummy PHY reaches
    DATA_EX and round-trips bytes via the echo-DX mock.
    """

    def test_gsd_fixture_parses(self):
        """GsdInterp should accept the hand-trimmed ET200S GSD."""
        import pyprofibus.gsd.interp as gsd_interp
        gsd = gsd_interp.GsdInterp.fromFile(gsd_path("siemens_et200s_im151.gsd"))
        self.assertEqual(gsd.getIdentNumber(), 0x806A,
                         "ET200S IM151 ident")

    def test_dpm1_reaches_data_exchange(self):
        """Drive DPM1 state machine against the dummy PHY until DATA_EX."""
        import pyprofibus
        import pyprofibus.dp_master as dpm_mod
        import pyprofibus.phy_dummy as phy_mod
        from pyprofibus import conf as pbconf_mod
        from pyprofibus import dp as dp_mod

        phy = phy_mod.CpPhyDummySlave(debug=False, echoDX=True)
        phy.setConfig(baudrate=19200)

        master = pyprofibus.DPM1(phy=phy, masterAddr=2, debug=False)

        conf = pbconf_mod.PbConf._SlaveConf()
        conf.addr = 3
        conf.inputSize = 1
        conf.outputSize = 1
        conf.diagPeriod = 0
        slaveDesc = dpm_mod.DpSlaveDesc(conf)
        slaveDesc.setCfgDataElements([
            dp_mod.DpCfgDataElement(dp_mod.DpCfgDataElement.ID_TYPE_OUT),
            dp_mod.DpCfgDataElement(dp_mod.DpCfgDataElement.ID_TYPE_IN),
        ])
        slaveDesc.setUserPrmData(bytearray([0x00, 0x00, 0x00]))
        slaveDesc.setSyncMode(True)
        slaveDesc.setFreezeMode(True)
        slaveDesc.setGroupMask(1)
        slaveDesc.setWatchdog(300)

        master.addSlave(slaveDesc)
        master.initialize()

        self.assertFalse(slaveDesc.isConnected())
        for _ in range(25):
            slaveDesc.setMasterOutData(bytearray([0xAA]))
            master.run()

        self.assertTrue(slaveDesc.isConnected(),
                        "DPM1 must reach Data_Exchange after init + prm + cfg")

        # Round-trip one byte. Dummy PHY echoes with ^0xFF; a full
        # request/response can take a few master.run() ticks, and stale
        # responses may arrive first.
        sent = 0x3C
        expected = bytearray([sent ^ 0xFF])
        got = None
        for _ in range(30):
            slaveDesc.setMasterOutData(bytearray([sent]))
            master.run()
            resp = slaveDesc.getMasterInData()
            if resp is not None and bytearray(resp) == expected:
                got = resp
                break
        self.assertIsNotNone(got, "Dummy PHY never echoed the expected byte")

        master.destroy()


# ------------------------------------------------------------------
# SFC 14 / SFC 15 round-trip via the registry + FakeDpBackend.
# ------------------------------------------------------------------


PROGRAM_RW = b"""
DATA_BLOCK DB 20
        STRUCT
                INBUF  : ARRAY [0 .. 3] OF BYTE;
                OUTBUF : ARRAY [0 .. 3] OF BYTE;
        END_STRUCT;
BEGIN
END_DATA_BLOCK

ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                RV14 : INT;
                RV15 : INT;
        END_VAR
BEGIN
        // Read 4 consistent input bytes from LADDR 256.
        CALL    SFC 14 (
                LADDR   := W#16#0100,
                RET_VAL := #RV14,
                RECORD  := P#DB20.DBX 0.0 BYTE 4,
        )
        L       #RV14
        T       MW 0

        // Populate the output buffer (DB20.DBB4..7) with a fixed pattern.
        L       B#16#AA
        T       DB20.DBB 4
        L       B#16#BB
        T       DB20.DBB 5
        L       B#16#CC
        T       DB20.DBB 6
        L       B#16#DD
        T       DB20.DBB 7

        // Write 4 consistent output bytes to LADDR 256.
        CALL    SFC 15 (
                LADDR   := W#16#0100,
                RECORD  := P#DB20.DBX 4.0 BYTE 4,
                RET_VAL := #RV15,
        )
        L       #RV15
        T       MW 2
END_ORGANIZATION_BLOCK
"""


def _build_sim(program):
    parser = AwlParser()
    src = AwlSource.fromBytes("dpm1.awl", program)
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


class SfcRoundTripTest(unittest.TestCase):
    """SFC 14 + SFC 15 round-trip via the DpBackendRegistry layer."""

    def test_read_write_round_trip(self):
        registry = fresh_registry()
        backend = FakeDpBackend()
        slave = DpSlaveHandle(
            backend=backend, slave_addr=3,
            input_laddr=0x0100, input_size=4,
            output_laddr=0x0100, output_size=4,
            ident_number=0x806A)
        registry.register(backend, slave)

        # Seed 4 bytes that SFC 14 should read.
        backend.inputs[3] = bytearray([0x11, 0x22, 0x33, 0x44])

        sim = _build_sim(PROGRAM_RW)
        cpu = sim.getCPU()
        sim.runCycle()

        # SFC 14 success -> RET_VAL=0.
        self.assertEqual(_read_mw(cpu, 0), 0)

        db = cpu.getDB(20)
        inbuf = bytes(db.structInstance.memory.getDataBytes()[:4])
        self.assertEqual(inbuf, bytes([0x11, 0x22, 0x33, 0x44]))

        # SFC 15 success -> RET_VAL=0.
        self.assertEqual(_read_mw(cpu, 2), 0)

        # Backend saw the write.
        self.assertEqual(backend.outputs[3],
                         bytearray([0xAA, 0xBB, 0xCC, 0xDD]))
        self.assertEqual(backend.write_count, 1)

    def test_wrong_length_returns_80B1(self):
        """RECORD byte length != configured output_size -> 0x80B1."""
        registry = fresh_registry()
        backend = FakeDpBackend()
        slave = DpSlaveHandle(
            backend=backend, slave_addr=3,
            input_laddr=0x0100, input_size=4,
            output_laddr=0x0100, output_size=8,  # mismatched
            ident_number=0x806A)
        registry.register(backend, slave)
        backend.inputs[3] = bytearray([0x11, 0x22, 0x33, 0x44])

        sim = _build_sim(PROGRAM_RW)
        cpu = sim.getCPU()
        sim.runCycle()

        # SFC 15 RV in MW 2 should be 0x80B1.
        self.assertEqual(_read_mw(cpu, 2) & 0xFFFF, 0x80B1)
        self.assertEqual(backend.write_count, 0)


if __name__ == "__main__":
    unittest.main()
