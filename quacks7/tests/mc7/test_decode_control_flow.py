# -*- coding: utf-8 -*-
"""
Unit tests for normalized MC7 control-flow decode results.

Fixtures are synthetic byte sequences only; they assert the public decode
contract, not retained corpus bytes or vendor opcode tables.
"""

import unittest

from quacks7.mc7 import disasm
from quacks7.mc7.model import (
    DECODE_STATUS_DECODED,
    DECODE_STATUS_MALFORMED_OPERAND,
    DECODE_STATUS_UNSUPPORTED_ENCODING,
    INSTRUCTION_FAMILY_BRANCHING,
    INSTRUCTION_FAMILY_CALL,
    INSTRUCTION_FAMILY_DB_OPEN,
    OPERAND_CLASS_BLOCK,
    OPERAND_CLASS_BRANCH_TARGET,
    STATE_EFFECT_CALL_STACK,
    STATE_EFFECT_DB_REGISTER,
    STATE_EFFECT_DIAGNOSTIC,
    STATE_EFFECT_PC,
    STATE_EFFECT_STATUS_WORD,
    InstructionDecodeResult,
)
from quacks7.mc7.reject_log import (
    DIAG_BOUNDARY_CLASSIFICATION,
    DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
)


class DecodeControlFlowTestCase(unittest.TestCase):
    """Shared assertions for normalized control-flow decode tests."""

    start_offset = 0x120
    block_id = ("FC", 27)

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
        insns = disasm.disassemble_mc7(raw, start_offset=self.start_offset)
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, mnemonic)
        self.assertEqual(insns[0].operand, operand)
        self.assertEqual(insns[0].raw, raw)
        self.assertEqual(insns[0].offset, self.start_offset)

        result = self.normalized_result(raw)
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.block_id, self.block_id)
        self.assertEqual(result.byte_offset, self.start_offset)
        self.assertEqual(result.instruction_length, length or len(raw))
        self.assertEqual(result.instruction_family, family)
        self.assertEqual(result.operand_class, operand_class)
        self.assertEqual(dict(result.normalized_operands), normalized_operands)
        self.assertEqual(result.state_effects, tuple(state_effects))
        self.assertEqual(result.decode_status, status)

    def normalized_result(self, raw):
        return self.normalized_result_at(raw, 0, start_offset=self.start_offset)

    def normalized_result_at(self, data, index, start_offset=0):
        raw = bytes(data)
        if hasattr(disasm, "decode_mc7"):
            report = disasm.decode_mc7(
                raw,
                block_id=self.block_id,
                start_offset=start_offset,
            )
            instructions = getattr(report, "instructions", report)
            return instructions[index]

        insn = disasm.disassemble_mc7(raw, start_offset=start_offset)[index]
        result = getattr(insn, "decode_result", None)
        if result is not None:
            return result

        self.fail(
            "normalized InstructionDecodeResult metadata is not exposed by MC7 decode"
        )


class TestBranchDecodeResults(DecodeControlFlowTestCase):
    """Relative branches normalize byte targets and boundary status."""

    def assert_branch_result(
        self,
        data,
        index,
        *,
        mnemonic,
        operand,
        normalized_operands,
        state_effects,
    ):
        raw = bytes(data)
        insns = disasm.disassemble_mc7(raw, start_offset=self.start_offset)
        self.assertEqual(insns[index].mnemonic, mnemonic)
        self.assertEqual(insns[index].operand, operand)
        self.assertEqual(len(insns[index].raw), 4)

        result = self.normalized_result_at(
            raw,
            index,
            start_offset=self.start_offset,
        )
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.block_id, self.block_id)
        self.assertEqual(result.byte_offset, insns[index].offset)
        self.assertEqual(result.instruction_length, 4)
        self.assertEqual(result.instruction_family, INSTRUCTION_FAMILY_BRANCHING)
        self.assertEqual(result.operand_class, OPERAND_CLASS_BRANCH_TARGET)
        self.assertEqual(dict(result.normalized_operands), normalized_operands)
        self.assertEqual(result.state_effects, tuple(state_effects))
        self.assertEqual(result.decode_status, DECODE_STATUS_DECODED)

    def test_unconditional_branch_to_instruction_boundary(self):
        self.assert_branch_result(
            [
                0x70, 0x00, 0x00, 0x03,
                0x00, 0x00,
                0x00, 0x00,
            ],
            0,
            mnemonic="SPA",
            operand="$0006",
            normalized_operands={
                "branch_kind": "unconditional",
                "relative_word_offset": 3,
                "target_byte_offset": 0x126,
                "boundary_status": "instruction_boundary",
            },
            state_effects=(STATE_EFFECT_PC,),
        )

    def test_conditional_branch_records_status_word_dependency(self):
        self.assert_branch_result(
            [
                0x00, 0x00,
                0x70, 0x03, 0x00, 0x02,
                0x00, 0x00,
                0x00, 0x00,
            ],
            1,
            mnemonic="SPB",
            operand="$0006",
            normalized_operands={
                "branch_kind": "conditional",
                "condition": "RLO_true",
                "relative_word_offset": 2,
                "target_byte_offset": 0x126,
                "boundary_status": "instruction_boundary",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        )


class TestCallDecodeResults(DecodeControlFlowTestCase):
    """FC/FB calls preserve block identity and call-stack effects."""

    def test_short_unconditional_fc_call(self):
        self.assert_decode_result(
            [0x3D, 0x0A],
            mnemonic="UC",
            operand="FC 10",
            family=INSTRUCTION_FAMILY_CALL,
            operand_class=OPERAND_CLASS_BLOCK,
            normalized_operands={
                "call_kind": "unconditional",
                "block_type": "FC",
                "block_number": 10,
                "addressing": "direct",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_CALL_STACK),
            length=2,
        )

    def test_fb_call_with_instance_db_identity(self):
        self.assert_decode_result(
            [0xFF, 0xF1, 0x00, 0x07, 0x00, 0x09],
            mnemonic="CALL",
            operand="FB 7, DB 9",
            family=INSTRUCTION_FAMILY_CALL,
            operand_class=OPERAND_CLASS_BLOCK,
            normalized_operands={
                "call_kind": "parameterized",
                "block_type": "FB",
                "block_number": 7,
                "instance_db_type": "DB",
                "instance_db_number": 9,
                "addressing": "direct",
            },
            state_effects=(
                STATE_EFFECT_PC,
                STATE_EFFECT_CALL_STACK,
                STATE_EFFECT_DB_REGISTER,
            ),
            length=6,
        )


class TestDbOpenDecodeResults(DecodeControlFlowTestCase):
    """DB-open forms normalize the target DB register."""

    def test_short_shared_db_open_updates_db1(self):
        self.assert_decode_result(
            [0x20, 0x16],
            mnemonic="AUF",
            operand="DB 22",
            family=INSTRUCTION_FAMILY_DB_OPEN,
            operand_class=OPERAND_CLASS_BLOCK,
            normalized_operands={
                "block_type": "DB",
                "block_number": 22,
                "db_register": "DB1",
                "db_kind": "shared",
                "addressing": "direct",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_DB_REGISTER),
            length=2,
        )

    def test_extended_instance_db_open_updates_db2(self):
        self.assert_decode_result(
            [0x7F, 0x01, 0x00, 0x21],
            mnemonic="AUF",
            operand="DI 33",
            family=INSTRUCTION_FAMILY_DB_OPEN,
            operand_class=OPERAND_CLASS_BLOCK,
            normalized_operands={
                "block_type": "DB",
                "block_number": 33,
                "db_register": "DB2",
                "db_kind": "instance",
                "addressing": "direct",
            },
            state_effects=(STATE_EFFECT_PC, STATE_EFFECT_DB_REGISTER),
            length=4,
        )


class TestControlFlowDiagnostics(DecodeControlFlowTestCase):
    """Malformed control-flow encodings report deterministic diagnostics."""

    def assert_diagnostic(
        self,
        data,
        *,
        family,
        operand_class,
        status,
        normalized_operands,
        length=None,
    ):
        raw = bytes(data)
        result = self.normalized_result(raw)
        self.assertIsInstance(result, InstructionDecodeResult)
        self.assertEqual(result.block_id, self.block_id)
        self.assertEqual(result.byte_offset, self.start_offset)
        self.assertEqual(result.instruction_length, length or len(raw))
        self.assertEqual(result.instruction_family, family)
        self.assertEqual(result.operand_class, operand_class)
        self.assertEqual(dict(result.normalized_operands), normalized_operands)
        self.assertEqual(result.state_effects, (STATE_EFFECT_DIAGNOSTIC,))
        self.assertEqual(result.decode_status, status)

    def test_branch_target_inside_instruction_is_malformed_boundary(self):
        data = bytes([
            0x00, 0x00,
            0x70, 0x03, 0x00, 0x01,
            0x00, 0x00,
        ])
        if hasattr(disasm, "decode_mc7"):
            report = disasm.decode_mc7(data, block_id=self.block_id)
            instructions = getattr(report, "instructions", report)
            result = instructions[1]
        else:
            insns = disasm.disassemble_mc7(data)
            result = getattr(insns[1], "decode_result", None)
            if result is None:
                self.fail(
                    "normalized InstructionDecodeResult diagnostics are not "
                    "exposed by MC7 decode"
                )

        self.assertEqual(result.byte_offset, 2)
        self.assertEqual(result.instruction_length, 4)
        self.assertEqual(result.instruction_family, INSTRUCTION_FAMILY_BRANCHING)
        self.assertEqual(result.operand_class, OPERAND_CLASS_BRANCH_TARGET)
        self.assertEqual(
            dict(result.normalized_operands),
            {
                "branch_kind": "conditional",
                "condition": "RLO_true",
                "relative_word_offset": 1,
                "target_byte_offset": 4,
                "boundary_status": "inside_instruction",
                "diagnostic": DIAG_BOUNDARY_CLASSIFICATION,
            },
        )
        self.assertEqual(result.state_effects, (STATE_EFFECT_DIAGNOSTIC,))
        self.assertEqual(result.decode_status, DECODE_STATUS_MALFORMED_OPERAND)

    def test_truncated_extended_fc_call_is_malformed(self):
        self.assert_diagnostic(
            [0x7F, 0xF8, 0x00],
            family=INSTRUCTION_FAMILY_CALL,
            operand_class=OPERAND_CLASS_BLOCK,
            status=DECODE_STATUS_MALFORMED_OPERAND,
            normalized_operands={
                "call_kind": "parameterized",
                "block_type": "FC",
                "diagnostic": "truncated_block_operand",
            },
        )

    def test_unknown_extended_block_type_is_unsupported(self):
        self.assert_diagnostic(
            [0x7A, 0x00, 0x00, 0x01],
            family=INSTRUCTION_FAMILY_CALL,
            operand_class=OPERAND_CLASS_BLOCK,
            status=DECODE_STATUS_UNSUPPORTED_ENCODING,
            normalized_operands={
                "addressing": "direct",
                "diagnostic": DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
            },
            length=4,
        )


if __name__ == "__main__":
    unittest.main()
