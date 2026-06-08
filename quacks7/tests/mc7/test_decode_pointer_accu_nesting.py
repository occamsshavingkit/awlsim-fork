# -*- coding: utf-8 -*-
"""
Unit tests for normalized MC7 pointer, accumulator, and nesting decode results.

Fixtures are synthetic byte sequences only; they assert the public decode
contract, not retained corpus bytes or vendor opcode tables.
"""

import unittest

from quacks7.mc7 import disasm
from quacks7.mc7.model import (
    DECODE_STATUS_DECODED,
    DECODE_STATUS_MALFORMED_OPERAND,
    DECODE_STATUS_UNSUPPORTED_ENCODING,
    INSTRUCTION_FAMILY_ACCUMULATOR,
    INSTRUCTION_FAMILY_BOOLEAN_NESTING,
    INSTRUCTION_FAMILY_POINTER,
    OPERAND_CLASS_MEMORY,
    OPERAND_CLASS_NONE,
    OPERAND_CLASS_POINTER,
    STATE_EFFECT_ACCUMULATOR,
    STATE_EFFECT_ADDRESS_REGISTER,
    STATE_EFFECT_DIAGNOSTIC,
    STATE_EFFECT_MEMORY,
    STATE_EFFECT_PC,
    STATE_EFFECT_STATUS_WORD,
    InstructionDecodeResult,
)


class DecodePointerAccumulatorNestingTestCase(unittest.TestCase):
    """Shared assertions for normalized pointer/accumulator/nesting tests."""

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
        insns = disasm.disassemble_mc7(raw, start_offset=0x240)
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, mnemonic)
        self.assertEqual(insns[0].operand, operand)
        self.assertEqual(insns[0].raw, raw)
        self.assertEqual(insns[0].offset, 0x240)

        result = self.normalized_result(raw)
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.byte_offset, 0x240)
        self.assertEqual(result.instruction_length, length or len(raw))
        self.assertEqual(result.instruction_family, family)
        self.assertEqual(result.operand_class, operand_class)
        self.assertEqual(dict(result.normalized_operands), normalized_operands)
        self.assertEqual(result.state_effects, tuple(state_effects))
        self.assertEqual(result.decode_status, status)

    def normalized_result(self, raw):
        if hasattr(disasm, "decode_mc7"):
            report = disasm.decode_mc7(raw, block_id=("FC", 28), start_offset=0x240)
            instructions = getattr(report, "instructions", report)
            return instructions[0]

        insn = disasm.disassemble_mc7(raw, start_offset=0x240)[0]
        result = getattr(insn, "decode_result", None)
        if result is not None:
            return result

        self.fail(
            "normalized InstructionDecodeResult metadata is not exposed by MC7 decode"
        )


class TestPointerDecodeResults(DecodePointerAccumulatorNestingTestCase):
    """Pointer literals and address-register operations normalize operands."""

    def test_load_pointer_literal_into_accumulator(self):
        self.assert_decode_result(
            [0x38, 0x01, 0x83, 0x00, 0x00, 0x2B],
            mnemonic="L",
            operand="P#M 5.3",
            family=INSTRUCTION_FAMILY_POINTER,
            operand_class=OPERAND_CLASS_POINTER,
            normalized_operands={
                "operation": "load_pointer_literal",
                "area": "M",
                "byte_offset": 5,
                "bit_offset": 3,
                "addressing": "pointer_literal",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        )

    def test_load_area_pointer_literal_into_ar1(self):
        self.assert_decode_result(
            [0xFE, 0x10, 0x86, 0x00, 0x00, 0x24],
            mnemonic="LAR1",
            operand="P#L 4.4",
            family=INSTRUCTION_FAMILY_POINTER,
            operand_class=OPERAND_CLASS_POINTER,
            normalized_operands={
                "operation": "load_address_register",
                "register": "AR1",
                "area": "L",
                "byte_offset": 4,
                "bit_offset": 4,
                "addressing": "pointer_literal",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ADDRESS_REGISTER),
        )

    def test_transfer_ar2_to_local_dword_memory(self):
        self.assert_decode_result(
            [0xFE, 0x6F, 0x00, 0x04],
            mnemonic="TAR2",
            operand="LD 4",
            family=INSTRUCTION_FAMILY_POINTER,
            operand_class=OPERAND_CLASS_MEMORY,
            normalized_operands={
                "operation": "transfer_address_register",
                "register": "AR2",
                "area": "L",
                "width": "dword",
                "byte_offset": 4,
                "addressing": "direct",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_ADDRESS_REGISTER,
                STATE_EFFECT_MEMORY,
            ),
        )

    def test_add_pointer_offset_to_ar1(self):
        self.assert_decode_result(
            [0xFE, 0x20, 0x00, 0x13],
            mnemonic="+AR1",
            operand="P#2.3",
            family=INSTRUCTION_FAMILY_POINTER,
            operand_class=OPERAND_CLASS_POINTER,
            normalized_operands={
                "operation": "add_address_register",
                "register": "AR1",
                "byte_offset": 2,
                "bit_offset": 3,
                "addressing": "pointer_offset",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ADDRESS_REGISTER),
        )


class TestAccumulatorDecodeResults(DecodePointerAccumulatorNestingTestCase):
    """Accumulator stack operations normalize as operand-less state changes."""

    def test_tak_exchanges_accumulator_registers(self):
        self.assert_decode_result(
            [0x68, 0x01],
            mnemonic="TAK",
            operand="",
            family=INSTRUCTION_FAMILY_ACCUMULATOR,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={"operation": "exchange_accumulators"},
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        )

    def test_push_accumulator_stack(self):
        self.assert_decode_result(
            [0x68, 0x02],
            mnemonic="PUSH",
            operand="",
            family=INSTRUCTION_FAMILY_ACCUMULATOR,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={"operation": "push_accumulator_stack"},
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        )


class TestBooleanNestingDecodeResults(DecodePointerAccumulatorNestingTestCase):
    """Parenthetical boolean operations normalize nesting direction."""

    def test_and_open_parenthesis_pushes_boolean_nesting(self):
        self.assert_decode_result(
            [0xBA, 0x00],
            mnemonic="U(",
            operand="",
            family=INSTRUCTION_FAMILY_BOOLEAN_NESTING,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operation": "open",
                "operator": "and",
                "negated": False,
                "nesting_delta": 1,
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        )

    def test_close_parenthesis_pops_boolean_nesting(self):
        self.assert_decode_result(
            [0xBF, 0x00],
            mnemonic=")",
            operand="",
            family=INSTRUCTION_FAMILY_BOOLEAN_NESTING,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "operation": "close",
                "nesting_delta": -1,
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        )


class TestPointerAccumulatorNestingDiagnostics(unittest.TestCase):
    """Malformed and unsupported encodings report deterministic diagnostics."""

    def assert_diagnostic(
        self,
        data,
        *,
        family,
        operand_class,
        normalized_operands,
        status,
    ):
        raw = bytes(data)
        result = self.normalized_result(raw)
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.byte_offset, 0x240)
        self.assertEqual(result.instruction_length, len(raw))
        self.assertEqual(result.instruction_family, family)
        self.assertEqual(result.operand_class, operand_class)
        self.assertEqual(dict(result.normalized_operands), normalized_operands)
        self.assertEqual(result.state_effects, (STATE_EFFECT_DIAGNOSTIC,))
        self.assertEqual(result.decode_status, status)

    def normalized_result(self, raw):
        if hasattr(disasm, "decode_mc7"):
            report = disasm.decode_mc7(raw, block_id=("FC", 28), start_offset=0x240)
            instructions = getattr(report, "instructions", report)
            return instructions[0]

        insn = disasm.disassemble_mc7(raw, start_offset=0x240)[0]
        result = getattr(insn, "decode_result", None)
        if result is not None:
            return result

        self.fail(
            "normalized InstructionDecodeResult diagnostics are not exposed by MC7 decode"
        )

    def test_truncated_pointer_literal_is_malformed(self):
        self.assert_diagnostic(
            [0x38, 0x01, 0x83, 0x00],
            family=INSTRUCTION_FAMILY_POINTER,
            operand_class=OPERAND_CLASS_POINTER,
            normalized_operands={
                "diagnostic": "truncated_pointer_literal",
                "expected_length": 6,
                "observed_length": 4,
            },
            status=DECODE_STATUS_MALFORMED_OPERAND,
        )

    def test_truncated_boolean_nesting_instruction_is_malformed(self):
        self.assert_diagnostic(
            [0xBA],
            family=INSTRUCTION_FAMILY_BOOLEAN_NESTING,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "diagnostic": "truncated_boolean_nesting",
                "expected_length": 2,
                "observed_length": 1,
            },
            status=DECODE_STATUS_MALFORMED_OPERAND,
        )

    def test_unknown_boolean_nesting_subtype_is_unsupported(self):
        self.assert_diagnostic(
            [0xBA, 0x7F],
            family=INSTRUCTION_FAMILY_BOOLEAN_NESTING,
            operand_class=OPERAND_CLASS_NONE,
            normalized_operands={
                "diagnostic": "unsupported_boolean_nesting_subtype",
                "subtype": 0x7F,
            },
            status=DECODE_STATUS_UNSUPPORTED_ENCODING,
        )


if __name__ == "__main__":
    unittest.main()
