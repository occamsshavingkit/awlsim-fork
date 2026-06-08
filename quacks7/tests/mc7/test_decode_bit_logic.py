# -*- coding: utf-8 -*-
"""
Unit tests for normalized MC7 bit-logic decode results.

Fixtures are synthetic byte sequences only; they assert the public decode
contract, not retained corpus bytes or vendor opcode tables.
"""

import unittest

from quacks7.mc7 import disasm
from quacks7.mc7.model import (
    DECODE_STATUS_DECODED,
    DECODE_STATUS_MALFORMED_OPERAND,
    DECODE_STATUS_UNSUPPORTED_ENCODING,
    INSTRUCTION_FAMILY_BIT_LOGIC,
    INSTRUCTION_FAMILY_SET_RESET_ASSIGN,
    OPERAND_CLASS_MEMORY,
    STATE_EFFECT_DIAGNOSTIC,
    STATE_EFFECT_MEMORY,
    STATE_EFFECT_PC,
    STATE_EFFECT_STATUS_WORD,
    InstructionDecodeResult,
)


class DecodeBitLogicTestCase(unittest.TestCase):
    """Shared assertions for normalized bit-logic decode tests."""

    def assert_decode_result(
        self,
        data,
        *,
        mnemonic,
        operand,
        family,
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
        self.assertEqual(result.operand_class, OPERAND_CLASS_MEMORY)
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


class TestShortBitLogicDecodeResults(DecodeBitLogicTestCase):
    """Short M/E/A bit-logic forms normalize as status-word operations."""

    def test_and_memory_bit(self):
        self.assert_decode_result(
            [0x83, 0x0A],
            mnemonic="U",
            operand="M 10.3",
            family=INSTRUCTION_FAMILY_BIT_LOGIC,
            normalized_operands={
                "area": "M",
                "byte_offset": 10,
                "bit_offset": 3,
                "addressing": "direct",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        )

    def test_and_not_input_bit(self):
        self.assert_decode_result(
            [0xE4, 0x02],
            mnemonic="UN",
            operand="E 2.4",
            family=INSTRUCTION_FAMILY_BIT_LOGIC,
            normalized_operands={
                "area": "E",
                "byte_offset": 2,
                "bit_offset": 4,
                "addressing": "direct",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        )

    def test_or_output_bit(self):
        self.assert_decode_result(
            [0xCD, 0x8C],
            mnemonic="O",
            operand="A 12.5",
            family=INSTRUCTION_FAMILY_BIT_LOGIC,
            normalized_operands={
                "area": "A",
                "byte_offset": 12,
                "bit_offset": 5,
                "addressing": "direct",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        )


class TestSetResetAssignDecodeResults(DecodeBitLogicTestCase):
    """Set, reset, and assign forms normalize as memory-writing operations."""

    def test_set_memory_bit(self):
        self.assert_decode_result(
            [0x91, 0x03],
            mnemonic="S",
            operand="M 3.1",
            family=INSTRUCTION_FAMILY_SET_RESET_ASSIGN,
            normalized_operands={
                "area": "M",
                "byte_offset": 3,
                "bit_offset": 1,
                "addressing": "direct",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_MEMORY,
            ),
        )

    def test_reset_memory_bit(self):
        self.assert_decode_result(
            [0xB2, 0x04],
            mnemonic="R",
            operand="M 4.2",
            family=INSTRUCTION_FAMILY_SET_RESET_ASSIGN,
            normalized_operands={
                "area": "M",
                "byte_offset": 4,
                "bit_offset": 2,
                "addressing": "direct",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_MEMORY,
            ),
        )

    def test_assign_output_bit(self):
        self.assert_decode_result(
            [0xD9, 0x84],
            mnemonic="=",
            operand="A 4.1",
            family=INSTRUCTION_FAMILY_SET_RESET_ASSIGN,
            normalized_operands={
                "area": "A",
                "byte_offset": 4,
                "bit_offset": 1,
                "addressing": "direct",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_MEMORY,
            ),
        )


class TestAreaInternalBitDecodeResults(DecodeBitLogicTestCase):
    """Area-internal 4-byte forms preserve length and DB/DI memory shape."""

    def test_direct_dbx_assign_preserves_four_byte_boundary(self):
        self.assert_decode_result(
            [0x41, 0x46, 0x00, 0x14],
            mnemonic="=",
            operand="DBX 20.6",
            family=INSTRUCTION_FAMILY_SET_RESET_ASSIGN,
            normalized_operands={
                "area": "DBX",
                "byte_offset": 20,
                "bit_offset": 6,
                "addressing": "direct",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_MEMORY,
            ),
            length=4,
        )

    def test_area_internal_input_and_output_reads_preserve_four_byte_boundary(self):
        for raw, operand, expected in (
            (
                [0x79, 0x01, 0x10, 0x1D],
                "E 3.5",
                {"area": "E", "byte_offset": 3, "bit_offset": 5},
            ),
            (
                [0x79, 0x03, 0x20, 0x46],
                "A 8.6",
                {"area": "A", "byte_offset": 8, "bit_offset": 6},
            ),
        ):
            with self.subTest(raw=raw):
                self.assert_decode_result(
                    raw,
                    mnemonic="U" if raw[1] == 0x01 else "O",
                    operand=operand,
                    family=INSTRUCTION_FAMILY_BIT_LOGIC,
                    normalized_operands={
                        "area": expected["area"],
                        "byte_offset": expected["byte_offset"],
                        "bit_offset": expected["bit_offset"],
                        "addressing": "direct",
                    },
                    state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
                    length=4,
                )


class TestBitLogicDiagnostics(unittest.TestCase):
    """Malformed and unsupported bit encodings report deterministic diagnostics."""

    def assert_diagnostic(self, data, *, status):
        raw = bytes(data)
        result = self.normalized_result(raw)
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.byte_offset, 0x120)
        self.assertEqual(result.instruction_family, INSTRUCTION_FAMILY_BIT_LOGIC)
        self.assertEqual(result.operand_class, OPERAND_CLASS_MEMORY)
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

    def test_truncated_area_internal_bit_operand_is_malformed(self):
        self.assert_diagnostic(
            [0x79, 0x01, 0x10],
            status=DECODE_STATUS_MALFORMED_OPERAND,
        )

    def test_unknown_area_internal_bit_subtype_is_unsupported(self):
        self.assert_diagnostic(
            [0x79, 0x7F, 0x10, 0x00],
            status=DECODE_STATUS_UNSUPPORTED_ENCODING,
        )


if __name__ == "__main__":
    unittest.main()
