# -*- coding: utf-8 -*-
#
# QuackS7 - AWL/STL source-loaded compatibility regression guard.
#
# FR-028 / SC-006 / EV-006 require existing AWL/STL source-loaded
# execution behavior to remain intact while MC7-loaded execution support
# is added. This fixture is synthetic and public-safe.
#

import unittest

from awlsim_loader.common import *       # noqa: F401,F403
from awlsim_loader.core import *         # noqa: F401,F403
from awlsim_loader.awlcompiler import *  # noqa: F401,F403


SOURCE_LOADED_AWL = b"""
DATA_BLOCK DB 1
        STRUCT
                cycle_count : INT;
                call_count  : INT;
        END_STRUCT;
BEGIN
END_DATA_BLOCK

FUNCTION FC 1 : VOID
        VAR_TEMP
                tmp : INT;
        END_VAR
BEGIN
        L       DB1.DBW 2
        L       1
        +I
        T       DB1.DBW 2
END_FUNCTION

ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                tmp : INT;
        END_VAR
BEGIN
        SET
        S       M 0.0
        U       M 0.0
        =       M 0.1
        R       M 0.0
        U       M 0.0
        =       M 0.2

        L       DB1.DBW 0
        L       1
        +I
        T       DB1.DBW 0

        L       DB1.DBW 0
        L       2
        >=I
        SPBN    skp
        CALL    FC 1
skp:    NOP 0
END_ORGANIZATION_BLOCK
"""


def _build_source_loaded_sim():
    parser = AwlParser()
    src = AwlSource.fromBytes("awl_stl_regression_guard.awl",
                              SOURCE_LOADED_AWL)
    parser.parseSource(src)

    sim = AwlSim()
    sim.reset()
    cpu = sim.getCPU()
    cpu.enableExtendedInsns(True)
    cpu.enableObTempPresets(True)

    sim.load(parser.getParseTree())
    sim.build()
    sim.startup()
    return sim


def _read_db1_int(cpu, byte_offset):
    db = cpu.getDB(1)
    assert db is not None, "DB 1 not loaded"
    raw = db.structInstance.memory.getDataBytes()
    value = (raw[byte_offset] << 8) | raw[byte_offset + 1]
    if value & 0x8000:
        value -= 0x10000
    return value


class AwlStlSourceLoadedRegressionGuardTest(unittest.TestCase):
    def test_source_loaded_awl_stl_execution_stays_compatible(self):
        sim = _build_source_loaded_sim()
        cpu = sim.getCPU()

        for _ in range(3):
            sim.runCycle()

        self.assertEqual(_read_db1_int(cpu, 0), 3)
        self.assertEqual(_read_db1_int(cpu, 2), 2)
        self.assertEqual(cpu.flags.getDataBytes()[0] & 0x07, 0x02)


if __name__ == "__main__":
    unittest.main()
