# -*- coding: utf-8 -*-
"""
Unit tests for normalized MC7 load, transfer, timer, and counter decode results.

Fixtures are synthetic byte sequences only; they assert normalized decode
contract shape without retained corpus bytes or vendor opcode tables.
"""

import unittest

from quacks7.mc7 import disasm
from quacks7.mc7.model import (
    DECODE_STATUS_DECODED,
    DECODE_STATUS_MALFORMED_OPERAND,
    DECODE_STATUS_UNSUPPORTED_ENCODING,
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
    OPERAND_CLASS_COUNTER,
    OPERAND_CLASS_IMMEDIATE,
    OPERAND_CLASS_MEMORY,
    OPERAND_CLASS_TIMER,
    STATE_EFFECT_ACCUMULATOR,
    STATE_EFFECT_DIAGNOSTIC,
    STATE_EFFECT_MEMORY,
    STATE_EFFECT_PC,
    STATE_EFFECT_STATUS_WORD,
    STATE_EFFECT_TIMER_COUNTER,
    InstructionDecodeResult,
)


class DecodeDataOpsTestCase(unittest.TestCase):
    """Shared assertions for normalized data-operation decode tests."""

    def assert_decode_result(
        self,
        data,
        *,
        mnemonic,
        operand,
        operand_class,
        normalized_operands,
        state_effects,
        status=DECODE_STATUS_DECODED,
        length=None,
    ):
        raw = bytes(data)
        insns = disasm.disassemble_mc7(raw, start_offset=0x180)
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, mnemonic)
        self.assertEqual(insns[0].operand, operand)
        self.assertEqual(insns[0].raw, raw)
        self.assertEqual(insns[0].offset, 0x180)

        result = self.normalized_result(raw)
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.block_id, ("FC", 25))
        self.assertEqual(result.byte_offset, 0x180)
        self.assertEqual(result.instruction_length, length or len(raw))
        self.assertEqual(result.instruction_family, INSTRUCTION_FAMILY_LOAD_TRANSFER)
        self.assertEqual(result.operand_class, operand_class)
        self.assertEqual(dict(result.normalized_operands), normalized_operands)
        self.assertEqual(result.state_effects, tuple(state_effects))
        self.assertEqual(result.decode_status, status)

    def normalized_result(self, raw):
        if hasattr(disasm, "decode_mc7"):
            report = disasm.decode_mc7(raw, block_id=("FC", 25), start_offset=0x180)
            instructions = getattr(report, "instructions", report)
            return instructions[0]

        insn = disasm.disassemble_mc7(raw, start_offset=0x180)[0]
        result = getattr(insn, "decode_result", None)
        if result is not None:
            return result

        self.fail(
            "normalized InstructionDecodeResult metadata is not exposed by MC7 decode"
        )


class TestMemoryLoadTransferDecodeResults(DecodeDataOpsTestCase):
    """Memory load/transfer forms normalize area, width, and direction."""

    def test_load_memory_word(self):
        self.assert_decode_result(
            [0x12, 0x64],
            mnemonic="L",
            operand="MW 100",
            operand_class=OPERAND_CLASS_MEMORY,
            normalized_operands={
                "area": "M",
                "width": "word",
                "byte_offset": 100,
                "addressing": "direct",
                "direction": "load",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        )

    def test_transfer_memory_byte(self):
        self.assert_decode_result(
            [0x0B, 0x0A],
            mnemonic="T",
            operand="MB 10",
            operand_class=OPERAND_CLASS_MEMORY,
            normalized_operands={
                "area": "M",
                "width": "byte",
                "byte_offset": 10,
                "addressing": "direct",
                "direction": "transfer",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_MEMORY),
        )

    def test_load_input_byte_short_form(self):
        self.assert_decode_result(
            [0x4A, 0x05],
            mnemonic="L",
            operand="EB 5",
            operand_class=OPERAND_CLASS_MEMORY,
            normalized_operands={
                "area": "I",
                "width": "byte",
                "byte_offset": 5,
                "addressing": "direct",
                "direction": "load",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        )

    def test_transfer_output_word_short_form(self):
        self.assert_decode_result(
            [0x51, 0xE4],
            mnemonic="T",
            operand="AW 100",
            operand_class=OPERAND_CLASS_MEMORY,
            normalized_operands={
                "area": "Q",
                "width": "word",
                "byte_offset": 100,
                "addressing": "direct",
                "direction": "transfer",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_MEMORY),
        )

    def test_extended_db_dword_load_preserves_four_byte_boundary(self):
        self.assert_decode_result(
            [0x41, 0x50, 0x01, 0x2C],
            mnemonic="L",
            operand="DBD 300",
            operand_class=OPERAND_CLASS_MEMORY,
            normalized_operands={
                "area": "DB",
                "width": "dword",
                "byte_offset": 300,
                "addressing": "direct",
                "direction": "load",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
            length=4,
        )


class TestImmediateLoadDecodeResults(DecodeDataOpsTestCase):
    """Immediate loads normalize literal kind, value, and instruction length."""

    def test_load_byte_immediate(self):
        self.assert_decode_result(
            [0x28, 0xFF],
            mnemonic="L",
            operand="B#16#FF",
            operand_class=OPERAND_CLASS_IMMEDIATE,
            normalized_operands={
                "literal_kind": "byte",
                "value": 0xFF,
                "text": "B#16#FF",
                "direction": "load",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        )

    def test_load_signed_int_immediate_preserves_four_byte_boundary(self):
        self.assert_decode_result(
            [0x30, 0x03, 0xFF, 0x9C],
            mnemonic="L",
            operand="-100",
            operand_class=OPERAND_CLASS_IMMEDIATE,
            normalized_operands={
                "literal_kind": "int",
                "value": -100,
                "width": "word",
                "direction": "load",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
            length=4,
        )

    def test_load_dint_immediate_preserves_six_byte_boundary(self):
        self.assert_decode_result(
            [0x38, 0x02, 0xFF, 0xFF, 0xFF, 0xFF],
            mnemonic="L",
            operand="L#-1",
            operand_class=OPERAND_CLASS_IMMEDIATE,
            normalized_operands={
                "literal_kind": "dint",
                "value": -1,
                "width": "dword",
                "direction": "load",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
            length=6,
        )


class TestTimerCounterDecodeResults(DecodeDataOpsTestCase):
    """Timer and counter operands normalize index and state effects."""

    def test_load_timer_value(self):
        self.assert_decode_result(
            [0x02, 0x05],
            mnemonic="L",
            operand="T 5",
            operand_class=OPERAND_CLASS_TIMER,
            normalized_operands={
                "kind": "timer",
                "index": 5,
                "addressing": "direct",
                "direction": "load",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        )

    def test_start_timer_updates_timer_counter_state(self):
        self.assert_decode_result(
            [0x34, 0x0A],
            mnemonic="SI",
            operand="T 10",
            operand_class=OPERAND_CLASS_TIMER,
            normalized_operands={
                "kind": "timer",
                "index": 10,
                "addressing": "direct",
                "operation": "start_pulse",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_TIMER_COUNTER,
            ),
        )

    def test_load_counter_value(self):
        self.assert_decode_result(
            [0x42, 0x03],
            mnemonic="L",
            operand="Z 3",
            operand_class=OPERAND_CLASS_COUNTER,
            normalized_operands={
                "kind": "counter",
                "index": 3,
                "addressing": "direct",
                "direction": "load",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        )

    def test_increment_counter_updates_timer_counter_state(self):
        self.assert_decode_result(
            [0x6C, 0x01],
            mnemonic="ZV",
            operand="Z 1",
            operand_class=OPERAND_CLASS_COUNTER,
            normalized_operands={
                "kind": "counter",
                "index": 1,
                "addressing": "direct",
                "operation": "increment",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_TIMER_COUNTER,
            ),
        )


class TestDataOpsDiagnostics(unittest.TestCase):
    """Malformed and unsupported data-operation encodings report diagnostics."""

    def assert_diagnostic(self, data, *, status, operand_class):
        raw = bytes(data)
        result = self.normalized_result(raw)
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.block_id, ("FC", 25))
        self.assertEqual(result.byte_offset, 0x180)
        self.assertEqual(result.instruction_family, INSTRUCTION_FAMILY_LOAD_TRANSFER)
        self.assertEqual(result.operand_class, operand_class)
        self.assertEqual(result.state_effects, (STATE_EFFECT_DIAGNOSTIC,))
        self.assertEqual(result.decode_status, status)

    def normalized_result(self, raw):
        if hasattr(disasm, "decode_mc7"):
            report = disasm.decode_mc7(raw, block_id=("FC", 25), start_offset=0x180)
            instructions = getattr(report, "instructions", report)
            return instructions[0]

        insn = disasm.disassemble_mc7(raw, start_offset=0x180)[0]
        result = getattr(insn, "decode_result", None)
        if result is not None:
            return result

        self.fail(
            "normalized InstructionDecodeResult diagnostics are not exposed by MC7 decode"
        )

    def test_truncated_dword_immediate_is_malformed(self):
        self.assert_diagnostic(
            [0x38, 0x02, 0x00, 0x00, 0x00],
            status=DECODE_STATUS_MALFORMED_OPERAND,
            operand_class=OPERAND_CLASS_IMMEDIATE,
        )

    def test_unknown_area_internal_load_transfer_subtype_is_unsupported(self):
        self.assert_diagnostic(
            [0x7E, 0x7F, 0x10, 0x00],
            status=DECODE_STATUS_UNSUPPORTED_ENCODING,
            operand_class=OPERAND_CLASS_MEMORY,
        )


if __name__ == "__main__":
    unittest.main()
