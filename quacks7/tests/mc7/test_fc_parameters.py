# -*- coding: utf-8 -*-
"""RED tests for parameterized FC scalar parameter behavior.

Fixtures are synthetic public-safe instruction metadata. They contain no
retained corpus bytes, plant identifiers, decompiled AWL, or vendor opcode
tables.
"""

from __future__ import annotations

import copy
import unittest

from quacks7.mc7.pipeline import execute_or_translate
from quacks7.mc7.model import (
    DECODE_STATUS_DECODED,
    INSTRUCTION_FAMILY_CALL,
    INSTRUCTION_FAMILY_DB_OPEN,
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
    INSTRUCTION_FAMILY_POINTER,
    OPERAND_CLASS_BLOCK,
    OPERAND_CLASS_MEMORY,
    STATE_EFFECT_ADDRESS_REGISTER,
    STATE_EFFECT_CALL_STACK,
    STATE_EFFECT_DB_REGISTER,
    STATE_EFFECT_MEMORY,
    InstructionDecodeResult,
)


_FC_NUMBER = 9
_CALLER_DB1 = 1
_CALLER_DB2 = 2
_CALLER_AR2 = 0x00112233
_CALLER_ACTUAL_BYTE = 0x35
_FC_WRITTEN_BYTE = 0xA7


def _parameterized_fc_call():
    return InstructionDecodeResult(
        block_id=("OB", 1),
        byte_offset=0,
        instruction_length=4,
        instruction_family=INSTRUCTION_FAMILY_CALL,
        operand_class=OPERAND_CLASS_BLOCK,
        normalized_operands={
            "call_kind": "parameterized",
            "block_type": "FC",
            "block_number": _FC_NUMBER,
            "addressing": "direct",
        },
        state_effects=(STATE_EFFECT_CALL_STACK, STATE_EFFECT_MEMORY),
        decode_status=DECODE_STATUS_DECODED,
    )


def _formal_load(formal_name):
    return InstructionDecodeResult(
        block_id=("FC", _FC_NUMBER),
        byte_offset=0,
        instruction_length=2,
        instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "access": "formal_parameter",
            "formal_name": formal_name,
            "width": "byte",
            "direction": "load",
            "destination": "accu1",
        },
        state_effects=(),
        decode_status=DECODE_STATUS_DECODED,
    )


def _formal_transfer(formal_name, value):
    return InstructionDecodeResult(
        block_id=("FC", _FC_NUMBER),
        byte_offset=2,
        instruction_length=2,
        instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "access": "formal_parameter",
            "formal_name": formal_name,
            "width": "byte",
            "direction": "transfer",
            "source": "immediate",
            "value": value,
        },
        state_effects=(STATE_EFFECT_MEMORY,),
        decode_status=DECODE_STATUS_DECODED,
    )


def _db_open(db_register, db_number, offset):
    return InstructionDecodeResult(
        block_id=("FC", _FC_NUMBER),
        byte_offset=offset,
        instruction_length=4,
        instruction_family=INSTRUCTION_FAMILY_DB_OPEN,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "db_register": db_register,
            "db_number": db_number,
        },
        state_effects=(STATE_EFFECT_DB_REGISTER,),
        decode_status=DECODE_STATUS_DECODED,
    )


def _ar2_pointer_load(offset):
    return InstructionDecodeResult(
        block_id=("FC", _FC_NUMBER),
        byte_offset=offset,
        instruction_length=6,
        instruction_family=INSTRUCTION_FAMILY_POINTER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "operation": "load_address_register",
            "register": "AR2",
            "area": "L",
            "byte_offset": 3,
            "bit_offset": 1,
            "addressing": "pointer_literal",
        },
        state_effects=(STATE_EFFECT_ADDRESS_REGISTER,),
        decode_status=DECODE_STATUS_DECODED,
    )


def _local_byte_transfer(offset):
    return InstructionDecodeResult(
        block_id=("FC", _FC_NUMBER),
        byte_offset=offset,
        instruction_length=2,
        instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "area": "L",
            "width": "byte",
            "byte_offset": 1,
            "direction": "transfer",
            "source": "immediate",
            "value": 0xCC,
        },
        state_effects=(STATE_EFFECT_MEMORY,),
        decode_status=DECODE_STATUS_DECODED,
    )


def _callee_reads_out_before_write():
    return {
        "block_id": ("FC", _FC_NUMBER),
        "local_data_size": 0,
        "interface": (
            {"name": "out_byte", "direction": "OUT", "width": "byte"},
        ),
        "instructions": (_formal_load("out_byte"),),
    }


def _callee_reads_then_writes_in_out():
    return {
        "block_id": ("FC", _FC_NUMBER),
        "local_data_size": 0,
        "interface": (
            {"name": "in_out_byte", "direction": "IN_OUT", "width": "byte"},
        ),
        "instructions": (
            _formal_load("in_out_byte"),
            _formal_transfer("in_out_byte", _FC_WRITTEN_BYTE),
        ),
    }


def _callee_mutates_frame_then_writes_in_out():
    callee = _callee_reads_then_writes_in_out()
    callee["instructions"] = (
        _db_open("db1", 40, 0),
        _db_open("db2", 50, 4),
        _ar2_pointer_load(8),
        _local_byte_transfer(14),
    ) + callee["instructions"]
    return callee


def _caller_block(callee, parameter_binding):
    return {
        "block_id": ("OB", 1),
        "load_state": "loaded",
        "local_data_size": 16,
        "fixture_blocks": {
            ("FC", _FC_NUMBER): callee,
        },
        "fixture_parameter_bindings": {
            ("OB", 1, 0): (parameter_binding,),
        },
        "instructions": (_parameterized_fc_call(),),
    }


def _memory_binding(formal_name, direction):
    return {
        "formal_name": formal_name,
        "direction": direction,
        "actual": {
            "area": "M",
            "width": "byte",
            "byte_offset": 0,
        },
    }


def _vm_state():
    return {
        "pc": 0,
        "accu1": 0,
        "db1": _CALLER_DB1,
        "db2": _CALLER_DB2,
        "ar2": _CALLER_AR2,
        "memory_areas": {
            "L": bytearray([0x11] * 16),
            "M": bytearray([_CALLER_ACTUAL_BYTE, 0x00]),
            "DB": {},
        },
        "status_bits": {},
        "call_context": {"current": ("OB", 1)},
    }


def _diagnostic_text(result):
    return "\n".join(str(diagnostic) for diagnostic in result.diagnostics)


class TestParameterizedFcScalarParameters(unittest.TestCase):
    def test_out_formal_read_at_entry_is_explicitly_undefined_not_zero_or_actual(self):
        block = _caller_block(
            _callee_reads_out_before_write(),
            _memory_binding("out_byte", "OUT"),
        )
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        if result.status == "failed":
            self.assertIn(
                "undefined OUT formal read",
                _diagnostic_text(result),
            )
        else:
            self.assertEqual(result.status, "completed", result.diagnostics)
            read_value = result.call_outcomes[0]["formal_reads"]["out_byte"]
            self.assertIn(read_value["kind"], ("undefined", "diagnostic"))
            self.assertNotEqual(read_value.get("value"), 0x00)
            self.assertNotEqual(read_value.get("value"), _CALLER_ACTUAL_BYTE)

        self.assertEqual(vm_state, original_state)

    def test_in_out_scalar_copies_actual_in_and_written_formal_back_out(self):
        block = _caller_block(
            _callee_mutates_frame_then_writes_in_out(),
            _memory_binding("in_out_byte", "IN_OUT"),
        )
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(
            result.call_outcomes[0]["formal_reads"]["in_out_byte"],
            _CALLER_ACTUAL_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["M"][0],
            _FC_WRITTEN_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["L"],
            original_state["memory_areas"]["L"],
        )
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 4)
        self.assertEqual(result.final_vm_state["db1"], original_state["db1"])
        self.assertEqual(result.final_vm_state["db2"], original_state["db2"])
        self.assertEqual(result.final_vm_state["ar2"], original_state["ar2"])
        self.assertNotIn(
            {"area": "L", "byte_offset": 1, "value": 0xCC},
            result.memory_deltas,
        )
        self.assertEqual(vm_state, original_state)


if __name__ == "__main__":
    unittest.main()
