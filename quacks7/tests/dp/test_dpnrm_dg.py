# -*- coding: utf-8 -*-
#
# QuackS7 - Phase 4 Track B criterion 11: SFC 13 DPNRM_DG
#
# Reads the slave-diagnostic payload that the FakeDpBackend returns and
# verifies the first six bytes (the mandatory slave-diag header) land in
# the test DB exactly as the backend seeded them.
#

from __future__ import division, absolute_import, print_function, unicode_literals

import unittest

# Loader shim - keeps the star-import order consistent with the rest of
# the integration suite.
from awlsim_loader.common import *       # noqa: F401,F403
from awlsim_loader.core import *         # noqa: F401,F403
from awlsim_loader.awlcompiler import *  # noqa: F401,F403

from quacks7.dp.registry import DpSlaveHandle
from quacks7.tests.dp._dp_testutil import FakeDpBackend, fresh_registry


PROGRAM = b"""
DATA_BLOCK DB 10
        STRUCT
                DIAG : ARRAY [0 .. 15] OF BYTE;
        END_STRUCT;
BEGIN
END_DATA_BLOCK

ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                RET : INT;
                BUSY : BOOL;
        END_VAR
BEGIN
        CALL    SFC 13 (
                REQ     := TRUE,
                LADDR   := W#16#0100,
                RET_VAL := #RET,
                BUSY    := #BUSY,
                RECORD  := P#DB10.DBX 0.0 BYTE 16,
        )
        L       #RET
        T       MW 0
END_ORGANIZATION_BLOCK
"""


def _build_sim(program_bytes):
    parser = AwlParser()
    src = AwlSource.fromBytes("dpnrm.awl", program_bytes)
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


class DpNrmDgTest(unittest.TestCase):
    """SFC 13 DPNRM_DG end-to-end via fake backend."""

    def _make(self, input_size=1, output_size=1, laddr=0x0100):
        registry = fresh_registry()
        backend = FakeDpBackend()
        slave = DpSlaveHandle(
            backend=backend,
            slave_addr=3,
            input_laddr=laddr,
            input_size=input_size,
            output_laddr=laddr,
            output_size=output_size,
            ident_number=0x806A)
        registry.register(backend, slave)
        return registry, backend, slave

    def test_reads_header_bytes(self):
        _registry, backend, slave = self._make()
        backend.diags[slave.slave_addr] = bytearray([
            0x0C, 0x05, 0x00, 0x02, 0x80, 0x6A,
        ])
        sim = _build_sim(PROGRAM)
        cpu = sim.getCPU()
        sim.runCycle()

        # RET_VAL == 6 on success (bytes written).
        self.assertEqual(_read_mw(cpu, 0), 6)
        db = cpu.getDB(10)
        self.assertIsNotNone(db)
        raw = db.structInstance.memory.getDataBytes()[:6]
        self.assertEqual(bytes(raw),
                         bytes([0x0C, 0x05, 0x00, 0x02, 0x80, 0x6A]))

    def test_no_diag_returns_zero_header(self):
        """When the backend has nothing yet, SFC 13 writes a zeroed header
        and reports six bytes (matches Siemens 'present, silent' behaviour).
        """
        _registry, _backend, _slave = self._make()
        sim = _build_sim(PROGRAM)
        cpu = sim.getCPU()
        sim.runCycle()
        self.assertEqual(_read_mw(cpu, 0), 6)
        db = cpu.getDB(10)
        raw = db.structInstance.memory.getDataBytes()[:6]
        self.assertEqual(bytes(raw), bytes(6))

    def test_unknown_laddr_returns_8090(self):
        """LADDR that's not configured returns the classic 0x8090."""
        fresh_registry()  # Empty registry.
        sim = _build_sim(PROGRAM)
        cpu = sim.getCPU()
        sim.runCycle()
        # 0x8090 as signed INT is -32624.
        self.assertEqual(_read_mw(cpu, 0) & 0xFFFF, 0x8090)


if __name__ == "__main__":
    unittest.main()
