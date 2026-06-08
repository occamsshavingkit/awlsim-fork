# -*- coding: utf-8 -*-
"""
Unit tests for normalized MC7 arithmetic, word-logic, and comparison decode.

Fixtures are synthetic byte sequences only; they assert the public decode
contract, not retained corpus bytes or vendor opcode tables.
"""

import unittest

from quacks7.mc7 import disasm
from quacks7.mc7.model import (
    DECODE_STATUS_DECODED,
    DECODE_STATUS_MALFORMED_OPERAND,
    DECODE_STATUS_UNSUPPORTED_ENCODING,
    INSTRUCTION_FAMILY_ARITHMETIC,
    INSTRUCTION_FAMILY_COMPARISON,
    INSTRUCTION_FAMILY_WORD_LOGIC,
    OPERAND_CLASS_IMMEDIATE,
    OPERAND_CLASS_NONE,
    STATE_EFFECT_ACCUMULATOR,
    STATE_EFFECT_DIAGNOSTIC,
    STATE_EFFECT_PC,
    STATE_EFFECT_STATUS_WORD,
    InstructionDecodeResult,
)


class DecodeMathCompareTestCase(unittest.TestCase):
    """Shared assertions for normalized math and comparison decode tests."""

    def assert_decode_result(
        self,
        data,
        *,
        mnemonic,
        operand,
        family,
        operand_class,
        normalized_operands,
        state_effects,
        status=DECODE_STATUS_DECODED,
        length=None,
    ):
        raw = bytes(data)
        insns = disasm.disassemble_mc7(raw, start_offset=0x120)
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, mnemonic)
        self.assertEqual(insns[0].operand, operand)
        self.assertEqual(insns[0].raw, raw)
        self.assertEqual(insns[0].offset, 0x120)

        result = self.normalized_result(raw)
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.byte_offset, 0x120)
        self.assertEqual(result.instruction_length, length or len(raw))
        self.assertEqual(result.instruction_family, family)
        self.assertEqual(result.operand_class, operand_class)
        self.assertEqual(dict(result.normalized_operands), normalized_operands)
        self.assertEqual(result.state_effects, tuple(state_effects))
        self.assertEqual(result.decode_status, status)

    def normalized_result(self, raw):
        if hasattr(disasm, "decode_mc7"):
            report = disasm.decode_mc7(raw, block_id=("FC", 24), start_offset=0x120)
            instructions = getattr(report, "instructions", report)
            return instructions[0]

        insn = disasm.disassemble_mc7(raw, start_offset=0x120)[0]
        result = getattr(insn, "decode_result", None)
        if result is not None:
            return result

        self.fail(
            "normalized InstructionDecodeResult metadata is not exposed by MC7 decode"
        )


class TestArithmeticDecodeResults(DecodeMathCompareTestCase):
    """Accumulator and immediate arithmetic normalize operand shape."""

    def test_integer_add_accumulator_only(self):
        self.assert_decode_result(
            [0x60, 0x00],
            mnemonic="+I",
            operand="",
            family=INSTRUCTION_FAMILY_ARITHMETIC,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operation": "+I",
                "numeric_type": "int16",
                "source": "ACCU2",
                "target": "ACCU1",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_ACCUMULATOR,
            ),
        )

    def test_real_sine_accumulator_only(self):
        self.assert_decode_result(
            [0x60, 0x14],
            mnemonic="SIN",
            operand="",
            family=INSTRUCTION_FAMILY_ARITHMETIC,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operation": "SIN",
                "numeric_type": "real",
                "source": "ACCU1",
                "target": "ACCU1",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_ACCUMULATOR,
            ),
        )

    def test_add_16_bit_immediate_preserves_literal_operand(self):
        self.assert_decode_result(
            [0x30, 0x05, 0x00, 0x07],
            mnemonic="+",
            operand="7",
            family=INSTRUCTION_FAMILY_ARITHMETIC,
            operand_class=OPERAND_CLASS_IMMEDIATE,
            normalized_operands={
                "operation": "+",
                "literal": 7,
                "literal_width_bits": 16,
                "target": "ACCU1",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_ACCUMULATOR,
            ),
            length=4,
        )


class TestWordLogicDecodeResults(DecodeMathCompareTestCase):
    """Word and dword logic normalize accumulator-only operands."""

    def test_word_and_accumulator_only(self):
        self.assert_decode_result(
            [0x68, 0x40],
            mnemonic="UW",
            operand="",
            family=INSTRUCTION_FAMILY_WORD_LOGIC,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operation": "UW",
                "width_bits": 16,
                "left": "ACCU2",
                "right": "ACCU1",
                "target": "ACCU1",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_ACCUMULATOR,
            ),
        )

    def test_dword_exclusive_or_accumulator_only(self):
        self.assert_decode_result(
            [0x68, 0x4A],
            mnemonic="XOD",
            operand="",
            family=INSTRUCTION_FAMILY_WORD_LOGIC,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operation": "XOD",
                "width_bits": 32,
                "left": "ACCU2",
                "right": "ACCU1",
                "target": "ACCU1",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_ACCUMULATOR,
            ),
        )

    def test_short_xow_zero_subtype_is_word_logic_not_transfer(self):
        self.assert_decode_result(
            [0x51, 0x00],
            mnemonic="XOW",
            operand="",
            family=INSTRUCTION_FAMILY_WORD_LOGIC,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operation": "XOW",
                "width_bits": 16,
                "left": "ACCU2",
                "right": "ACCU1",
                "target": "ACCU1",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_ACCUMULATOR,
            ),
        )


class TestComparisonDecodeResults(DecodeMathCompareTestCase):
    """Integer, real, and dword compares normalize predicate shape."""

    def test_integer_equal_short_form(self):
        self.assert_decode_result(
            [0x21, 0x80],
            mnemonic="==I",
            operand="",
            family=INSTRUCTION_FAMILY_COMPARISON,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operator": "==",
                "numeric_type": "int16",
                "left": "ACCU2",
                "right": "ACCU1",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        )

    def test_real_less_or_equal(self):
        self.assert_decode_result(
            [0x31, 0x05],
            mnemonic="<=R",
            operand="",
            family=INSTRUCTION_FAMILY_COMPARISON,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operator": "<=",
                "numeric_type": "real",
                "left": "ACCU2",
                "right": "ACCU1",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        )

    def test_dword_not_equal_short_form(self):
        self.assert_decode_result(
            [0x39, 0x60],
            mnemonic="<>D",
            operand="",
            family=INSTRUCTION_FAMILY_COMPARISON,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operator": "<>",
                "numeric_type": "int32",
                "left": "ACCU2",
                "right": "ACCU1",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        )


class TestMathCompareDiagnostics(unittest.TestCase):
    """Malformed and unsupported math encodings report deterministic diagnostics."""

    def assert_diagnostic(self, data, *, family, status):
        raw = bytes(data)
        result = self.normalized_result(raw)
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.byte_offset, 0x120)
        self.assertEqual(result.instruction_length, len(raw))
        self.assertEqual(result.instruction_family, family)
        self.assertEqual(result.operand_class, OPERAND_CLASS_NONE)
        self.assertEqual(dict(result.normalized_operands), {})
        self.assertEqual(result.state_effects, (STATE_EFFECT_DIAGNOSTIC,))
        self.assertEqual(result.decode_status, status)

    def normalized_result(self, raw):
        if hasattr(disasm, "decode_mc7"):
            report = disasm.decode_mc7(raw, block_id=("FC", 24), start_offset=0x120)
            instructions = getattr(report, "instructions", report)
            return instructions[0]

        insn = disasm.disassemble_mc7(raw, start_offset=0x120)[0]
        result = getattr(insn, "decode_result", None)
        if result is not None:
            return result

        self.fail(
            "normalized InstructionDecodeResult diagnostics are not exposed by MC7 decode"
        )

    def test_truncated_arithmetic_prefix_is_malformed(self):
        self.assert_diagnostic(
            [0x60],
            family=INSTRUCTION_FAMILY_ARITHMETIC,
            status=DECODE_STATUS_MALFORMED_OPERAND,
        )

    def test_unknown_word_logic_selector_is_unsupported(self):
        self.assert_diagnostic(
            [0x68, 0x41],
            family=INSTRUCTION_FAMILY_WORD_LOGIC,
            status=DECODE_STATUS_UNSUPPORTED_ENCODING,
        )

    def test_truncated_comparison_prefix_is_malformed(self):
        self.assert_diagnostic(
            [0x21],
            family=INSTRUCTION_FAMILY_COMPARISON,
            status=DECODE_STATUS_MALFORMED_OPERAND,
        )


if __name__ == "__main__":
    unittest.main()
