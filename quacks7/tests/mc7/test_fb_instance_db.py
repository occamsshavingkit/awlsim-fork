# -*- coding: utf-8 -*-
"""RED tests for parameterized FB instance DB behavior.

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


_FB_NUMBER = 7
_INSTANCE_DB_NUMBER = 9
_SHARED_DB_NUMBER = 12
_CALLER_VISIBLE_DI = 3
_CALLER_AR2 = 0x00123456
_CALLER_ACTUAL_BYTE = 0x42
_STAT_INITIAL_BYTE = 0x11
_STAT_WRITTEN_BYTE = 0xA6
_OUT_WRITTEN_BYTE = 0x5C
_STAT_BYTE_OFFSET = 4
_IN_BYTE_OFFSET = 0
_OUT_BYTE_OFFSET = 2


def _parameterized_fb_call():
    return InstructionDecodeResult(
        block_id=("OB", 1),
        byte_offset=0,
        instruction_length=6,
        instruction_family=INSTRUCTION_FAMILY_CALL,
        operand_class=OPERAND_CLASS_BLOCK,
        normalized_operands={
            "call_kind": "parameterized",
            "block_type": "FB",
            "block_number": _FB_NUMBER,
            "instance_db_type": "DB",
            "instance_db_number": _INSTANCE_DB_NUMBER,
            "addressing": "direct",
        },
        state_effects=(
            STATE_EFFECT_CALL_STACK,
            STATE_EFFECT_DB_REGISTER,
            STATE_EFFECT_ADDRESS_REGISTER,
            STATE_EFFECT_MEMORY,
        ),
        decode_status=DECODE_STATUS_DECODED,
    )


def _stat_load(formal_name):
    return _instance_byte_load(
        "stat",
        formal_name,
        _STAT_BYTE_OFFSET,
        0,
    )


def _instance_byte_load(access, formal_name, byte_offset, instruction_offset):
    return InstructionDecodeResult(
        block_id=("FB", _FB_NUMBER),
        byte_offset=instruction_offset,
        instruction_length=2,
        instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "access": access,
            "formal_name": formal_name,
            "area": "DI",
            "width": "byte",
            "byte_offset": byte_offset,
            "direction": "load",
            "destination": "accu1",
        },
        state_effects=(),
        decode_status=DECODE_STATUS_DECODED,
    )


def _instance_byte_transfer(access, formal_name, byte_offset, value):
    return InstructionDecodeResult(
        block_id=("FB", _FB_NUMBER),
        byte_offset=2,
        instruction_length=2,
        instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "access": access,
            "formal_name": formal_name,
            "area": "DI",
            "width": "byte",
            "byte_offset": byte_offset,
            "direction": "transfer",
            "source": "immediate",
            "value": value,
        },
        state_effects=(STATE_EFFECT_MEMORY,),
        decode_status=DECODE_STATUS_DECODED,
    )


def _db_open(db_register, db_number, offset):
    return InstructionDecodeResult(
        block_id=("FB", _FB_NUMBER),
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
        block_id=("FB", _FB_NUMBER),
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
        block_id=("FB", _FB_NUMBER),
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


def _callee_writes_stat_and_out():
    return {
        "block_id": ("FB", _FB_NUMBER),
        "local_data_size": 0,
        "interface": (
            {
                "name": "in_byte",
                "direction": "IN",
                "width": "byte",
                "instance_db_offset": _IN_BYTE_OFFSET,
            },
            {
                "name": "out_byte",
                "direction": "OUT",
                "width": "byte",
                "instance_db_offset": _OUT_BYTE_OFFSET,
            },
            {
                "name": "counter_stat",
                "direction": "STAT",
                "width": "byte",
                "instance_db_offset": _STAT_BYTE_OFFSET,
            },
        ),
        "instructions": (
            _db_open("db1", 40, 0),
            _db_open("db2", 50, 4),
            _ar2_pointer_load(8),
            _local_byte_transfer(14),
            _instance_byte_load(
                "formal_parameter",
                "in_byte",
                _IN_BYTE_OFFSET,
                0,
            ),
            _stat_load("counter_stat"),
            _instance_byte_transfer(
                "stat",
                "counter_stat",
                _STAT_BYTE_OFFSET,
                _STAT_WRITTEN_BYTE,
            ),
            _instance_byte_transfer(
                "formal_parameter",
                "out_byte",
                _OUT_BYTE_OFFSET,
                _OUT_WRITTEN_BYTE,
            ),
        ),
    }


def _caller_block():
    return {
        "block_id": ("OB", 1),
        "load_state": "loaded",
        "local_data_size": 16,
        "fixture_blocks": {
            ("FB", _FB_NUMBER): _callee_writes_stat_and_out(),
        },
        "fixture_parameter_bindings": {
            ("OB", 1, 0): (
                {
                    "formal_name": "in_byte",
                    "direction": "IN",
                    "actual": {
                        "area": "M",
                        "width": "byte",
                        "byte_offset": 0,
                    },
                },
                {
                    "formal_name": "out_byte",
                    "direction": "OUT",
                    "actual": {
                        "area": "M",
                        "width": "byte",
                        "byte_offset": 1,
                    },
                },
            ),
        },
        "fixture_instance_dbs": {
            _INSTANCE_DB_NUMBER: {
                "fb_block_id": ("FB", _FB_NUMBER),
                "memory_area": "DB",
                "db_number": _INSTANCE_DB_NUMBER,
            },
        },
        "instructions": (_parameterized_fb_call(),),
    }


def _vm_state():
    return {
        "pc": 0,
        "accu1": 0,
        "db1": _SHARED_DB_NUMBER,
        "db2": _CALLER_VISIBLE_DI,
        "ar2": _CALLER_AR2,
        "memory_areas": {
            "L": bytearray([0x00] * 16),
            "M": bytearray([_CALLER_ACTUAL_BYTE, 0x00]),
            "DB": {
                _SHARED_DB_NUMBER: bytearray([0xE1] * 8),
                _CALLER_VISIBLE_DI: bytearray([0xD1] * 8),
                _INSTANCE_DB_NUMBER: bytearray(
                    [
                        0x00,
                        0x00,
                        0x00,
                        0x00,
                        _STAT_INITIAL_BYTE,
                        0x00,
                        0x00,
                        0x00,
                    ]
                ),
            },
        },
        "status_bits": {},
        "call_context": {"current": ("OB", 1)},
    }


class TestFbInstanceDbBehavior(unittest.TestCase):
    def test_fb_call_opens_di_for_stat_access_and_persists_instance_db_stat(self):
        block = _caller_block()
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(
            result.call_outcomes[0]["formal_reads"]["in_byte"],
            _CALLER_ACTUAL_BYTE,
        )
        self.assertEqual(
            result.call_outcomes[0]["formal_reads"]["counter_stat"],
            _STAT_INITIAL_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][_INSTANCE_DB_NUMBER][
                _STAT_BYTE_OFFSET
            ],
            _STAT_WRITTEN_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][_SHARED_DB_NUMBER],
            original_state["memory_areas"]["DB"][_SHARED_DB_NUMBER],
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][_CALLER_VISIBLE_DI],
            original_state["memory_areas"]["DB"][_CALLER_VISIBLE_DI],
        )
        self.assertEqual(result.final_vm_state["db1"], original_state["db1"])
        self.assertEqual(result.final_vm_state["db2"], original_state["db2"])
        self.assertEqual(result.final_vm_state["ar2"], original_state["ar2"])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 6)
        self.assertEqual(vm_state, original_state)

    def test_fb_out_copy_reads_instance_db_formal_on_exit_and_restores_caller_state(self):
        block = _caller_block()
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(
            result.final_vm_state["memory_areas"]["M"][0],
            _CALLER_ACTUAL_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["M"][1],
            _OUT_WRITTEN_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][_INSTANCE_DB_NUMBER][
                _OUT_BYTE_OFFSET
            ],
            _OUT_WRITTEN_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["L"],
            original_state["memory_areas"]["L"],
        )
        self.assertEqual(result.final_vm_state["db1"], original_state["db1"])
        self.assertEqual(result.final_vm_state["db2"], original_state["db2"])
        self.assertEqual(result.final_vm_state["ar2"], original_state["ar2"])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 6)
        self.assertNotIn(
            {"area": "L", "byte_offset": 1, "value": 0xCC},
            result.memory_deltas,
        )
        self.assertEqual(vm_state, original_state)


if __name__ == "__main__":
    unittest.main()
