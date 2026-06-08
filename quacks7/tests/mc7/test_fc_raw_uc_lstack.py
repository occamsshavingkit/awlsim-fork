# -*- coding: utf-8 -*-
"""Source-loaded awlsim tests for raw UC FC L-stack behavior."""

import unittest

from awlsim_loader.common import *       # noqa: F401,F403
from awlsim_loader.core import *         # noqa: F401,F403
from awlsim_loader.awlcompiler import *  # noqa: F401,F403


RAW_UC_FC_AWL = b"""
FUNCTION FC 7 : VOID
BEGIN
        L       LB 0
        T       MB 10
        L       LW 2
        T       MW 12
END_FUNCTION

ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                OB_TEMP : ARRAY[0..19] OF BYTE;
        END_VAR
BEGIN
        L       B#16#5A
        T       LB 0
        L       W#16#1234
        T       LW 2
        UC      FC 7
END_ORGANIZATION_BLOCK
"""


CALL_FC_AWL = b"""
FUNCTION FC 8 : VOID
        VAR_INPUT
                IN_BYTE : BYTE;
                IN_WORD : WORD;
        END_VAR
        VAR_OUTPUT
                OUT_BYTE : BYTE;
                OUT_WORD : WORD;
        END_VAR
BEGIN
        L       #IN_BYTE
        T       #OUT_BYTE
        L       #IN_WORD
        T       #OUT_WORD
END_FUNCTION

ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                OB_TEMP : ARRAY[0..19] OF BYTE;
        END_VAR
BEGIN
        L       B#16#A5
        T       MB 20
        L       W#16#2468
        T       MW 22
        CALL    FC 8 (
                IN_BYTE := MB 20,
                IN_WORD := MW 22,
                OUT_BYTE := MB 24,
                OUT_WORD := MW 26,
        )
END_ORGANIZATION_BLOCK
"""


RAW_UC_FB_AWL = b"""
FUNCTION_BLOCK FB 9
        VAR
                marker : BYTE;
        END_VAR
BEGIN
        L       #marker
        T       MB 30
END_FUNCTION_BLOCK

DATA_BLOCK DB 9
        FB 9
BEGIN
        marker := B#16#3C;
END_DATA_BLOCK

ORGANIZATION_BLOCK OB 1
        VAR_TEMP
                OB_TEMP : ARRAY[0..19] OF BYTE;
        END_VAR
BEGIN
        AUF     DI 9
        UC      FB 9
END_ORGANIZATION_BLOCK
"""


def _build_sim(source_name, source_bytes):
    parser = AwlParser()
    src = AwlSource.fromBytes(source_name, source_bytes)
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


def _read_m_byte(cpu, byte_offset):
    return cpu.flags.getDataBytes()[byte_offset]


def _read_m_word(cpu, byte_offset):
    raw = cpu.flags.getDataBytes()
    return (raw[byte_offset] << 8) | raw[byte_offset + 1]


class RawUcFcLStackSourceLoadedTest(unittest.TestCase):
    def test_raw_uc_fc_reads_caller_staged_l_byte_and_word(self):
        sim = _build_sim("raw_uc_fc_lstack.awl", RAW_UC_FC_AWL)
        cpu = sim.getCPU()

        sim.runCycle()

        self.assertEqual(_read_m_byte(cpu, 10), 0x5A)
        self.assertEqual(_read_m_word(cpu, 12), 0x1234)

    def test_high_level_call_fc_parameter_translation_still_works(self):
        sim = _build_sim("call_fc_params.awl", CALL_FC_AWL)
        cpu = sim.getCPU()

        sim.runCycle()

        self.assertEqual(_read_m_byte(cpu, 24), 0xA5)
        self.assertEqual(_read_m_word(cpu, 26), 0x2468)

    def test_raw_uc_fb_still_uses_open_instance_db(self):
        sim = _build_sim("raw_uc_fb_instance.awl", RAW_UC_FB_AWL)
        cpu = sim.getCPU()

        sim.runCycle()

        self.assertEqual(_read_m_byte(cpu, 30), 0x3C)


if __name__ == "__main__":
    unittest.main()
