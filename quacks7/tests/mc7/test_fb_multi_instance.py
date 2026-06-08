# -*- coding: utf-8 -*-
"""RED tests for FB multi-instance AR2/DI behavior.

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


_PARENT_FB_NUMBER = 20
_CHILD_FB_NUMBER = 21
_GRANDCHILD_FB_NUMBER = 22
_PARENT_INSTANCE_DB_NUMBER = 30
_SHARED_DB_NUMBER = 31
_PARENT_AR2 = 0x00000004
_NESTED_PARENT_AR2 = 0x00000018
_CHILD_INSTANCE_BASE_OFFSET = 8
_GRANDCHILD_INSTANCE_BASE_OFFSET = 4
_CHILD_STAT_OFFSET = 2
_CHILD_STAT_ABSOLUTE_OFFSET = (
    _CHILD_INSTANCE_BASE_OFFSET + _CHILD_STAT_OFFSET
)
_GRANDCHILD_STAT_OFFSET = 3
_GRANDCHILD_STAT_ABSOLUTE_OFFSET = (
    (_NESTED_PARENT_AR2 >> 3)
    + _CHILD_INSTANCE_BASE_OFFSET
    + _GRANDCHILD_INSTANCE_BASE_OFFSET
    + _GRANDCHILD_STAT_OFFSET
)
_PARENT_STAT_OFFSET = 1
_SIBLING_STAT_OFFSET = 6
_FOLLOWING_PARENT_STAT_OFFSET = 14
_PARENT_STAT_BYTE = 0xA1
_SIBLING_STAT_BYTE = 0xB2
_FOLLOWING_PARENT_STAT_BYTE = 0xC3
_CHILD_STAT_INITIAL_BYTE = 0x34
_CHILD_STAT_WRITTEN_BYTE = 0x7D
_GRANDCHILD_STAT_INITIAL_BYTE = 0x46
_GRANDCHILD_STAT_WRITTEN_BYTE = 0x8E


def _uc_child_fb_call():
    return InstructionDecodeResult(
        block_id=("FB", _PARENT_FB_NUMBER),
        byte_offset=0,
        instruction_length=4,
        instruction_family=INSTRUCTION_FAMILY_CALL,
        operand_class=OPERAND_CLASS_BLOCK,
        normalized_operands={
            "call_kind": "unconditional",
            "block_type": "FB",
            "block_number": _CHILD_FB_NUMBER,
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


def _uc_grandchild_fb_call():
    return InstructionDecodeResult(
        block_id=("FB", _CHILD_FB_NUMBER),
        byte_offset=0,
        instruction_length=4,
        instruction_family=INSTRUCTION_FAMILY_CALL,
        operand_class=OPERAND_CLASS_BLOCK,
        normalized_operands={
            "call_kind": "unconditional",
            "block_type": "FB",
            "block_number": _GRANDCHILD_FB_NUMBER,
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


def _child_stat_load():
    return InstructionDecodeResult(
        block_id=("FB", _CHILD_FB_NUMBER),
        byte_offset=0,
        instruction_length=2,
        instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "access": "stat",
            "formal_name": "child_stat",
            "area": "DI",
            "width": "byte",
            "byte_offset": _CHILD_STAT_OFFSET,
            "direction": "load",
            "destination": "accu1",
        },
        state_effects=(),
        decode_status=DECODE_STATUS_DECODED,
    )


def _child_stat_transfer():
    return InstructionDecodeResult(
        block_id=("FB", _CHILD_FB_NUMBER),
        byte_offset=2,
        instruction_length=2,
        instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "access": "stat",
            "formal_name": "child_stat",
            "area": "DI",
            "width": "byte",
            "byte_offset": _CHILD_STAT_OFFSET,
            "direction": "transfer",
            "source": "immediate",
            "value": _CHILD_STAT_WRITTEN_BYTE,
        },
        state_effects=(STATE_EFFECT_MEMORY,),
        decode_status=DECODE_STATUS_DECODED,
    )


def _grandchild_stat_load():
    return InstructionDecodeResult(
        block_id=("FB", _GRANDCHILD_FB_NUMBER),
        byte_offset=0,
        instruction_length=2,
        instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "access": "stat",
            "formal_name": "grandchild_stat",
            "area": "DI",
            "width": "byte",
            "byte_offset": _GRANDCHILD_STAT_OFFSET,
            "direction": "load",
            "destination": "accu1",
        },
        state_effects=(),
        decode_status=DECODE_STATUS_DECODED,
    )


def _grandchild_stat_transfer():
    return InstructionDecodeResult(
        block_id=("FB", _GRANDCHILD_FB_NUMBER),
        byte_offset=2,
        instruction_length=2,
        instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class=OPERAND_CLASS_MEMORY,
        normalized_operands={
            "access": "stat",
            "formal_name": "grandchild_stat",
            "area": "DI",
            "width": "byte",
            "byte_offset": _GRANDCHILD_STAT_OFFSET,
            "direction": "transfer",
            "source": "immediate",
            "value": _GRANDCHILD_STAT_WRITTEN_BYTE,
        },
        state_effects=(STATE_EFFECT_MEMORY,),
        decode_status=DECODE_STATUS_DECODED,
    )


def _child_db_open(db_register, db_number, offset):
    return InstructionDecodeResult(
        block_id=("FB", _CHILD_FB_NUMBER),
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


def _child_ar2_pointer_load(offset):
    return InstructionDecodeResult(
        block_id=("FB", _CHILD_FB_NUMBER),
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


def _child_local_byte_transfer(offset):
    return InstructionDecodeResult(
        block_id=("FB", _CHILD_FB_NUMBER),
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


def _child_fb_block():
    return {
        "block_id": ("FB", _CHILD_FB_NUMBER),
        "local_data_size": 0,
        "interface": (
            {
                "name": "child_stat",
                "direction": "STAT",
                "width": "byte",
                "instance_db_offset": _CHILD_STAT_OFFSET,
            },
        ),
        "instructions": (
            _child_db_open("db1", 40, 0),
            _child_db_open("db2", 50, 4),
            _child_ar2_pointer_load(8),
            _child_local_byte_transfer(14),
            _child_stat_load(),
            _child_stat_transfer(),
            _child_stat_load(),
        ),
    }


def _grandchild_fb_block():
    return {
        "block_id": ("FB", _GRANDCHILD_FB_NUMBER),
        "local_data_size": 0,
        "interface": (
            {
                "name": "grandchild_stat",
                "direction": "STAT",
                "width": "byte",
                "instance_db_offset": _GRANDCHILD_STAT_OFFSET,
            },
        ),
        "instructions": (
            _grandchild_stat_load(),
            _grandchild_stat_transfer(),
            _grandchild_stat_load(),
        ),
    }


def _nested_child_fb_block():
    return {
        "block_id": ("FB", _CHILD_FB_NUMBER),
        "local_data_size": 0,
        "interface": (),
        "fixture_blocks": {
            ("FB", _GRANDCHILD_FB_NUMBER): _grandchild_fb_block(),
        },
        "fixture_multi_instances": {
            ("FB", _CHILD_FB_NUMBER, 0): {
                "child_block_id": ("FB", _GRANDCHILD_FB_NUMBER),
                "inherited_di": _PARENT_INSTANCE_DB_NUMBER,
                "base_offset": _GRANDCHILD_INSTANCE_BASE_OFFSET,
                "layout": {
                    "grandchild_stat": {
                        "width": "byte",
                        "relative_offset": _GRANDCHILD_STAT_OFFSET,
                    },
                },
            },
        },
        "instructions": (_uc_grandchild_fb_call(),),
    }


def _parent_fb_block():
    return {
        "block_id": ("FB", _PARENT_FB_NUMBER),
        "load_state": "loaded",
        "local_data_size": 0,
        "fixture_blocks": {
            ("FB", _CHILD_FB_NUMBER): _child_fb_block(),
        },
        "fixture_instance_dbs": {
            _PARENT_INSTANCE_DB_NUMBER: {
                "fb_block_id": ("FB", _PARENT_FB_NUMBER),
                "memory_area": "DB",
                "db_number": _PARENT_INSTANCE_DB_NUMBER,
            },
        },
        "fixture_multi_instances": {
            ("FB", _PARENT_FB_NUMBER, 0): {
                "child_block_id": ("FB", _CHILD_FB_NUMBER),
                "inherited_di": _PARENT_INSTANCE_DB_NUMBER,
                "base_offset": _CHILD_INSTANCE_BASE_OFFSET,
                "layout": {
                    "child_stat": {
                        "width": "byte",
                        "relative_offset": _CHILD_STAT_OFFSET,
                    },
                },
            },
        },
        "instructions": (_uc_child_fb_call(),),
    }


def _nested_parent_fb_block():
    block = _parent_fb_block()
    block["fixture_blocks"] = {
        ("FB", _CHILD_FB_NUMBER): _nested_child_fb_block(),
    }
    block["fixture_multi_instances"] = {
        ("FB", _PARENT_FB_NUMBER, 0): {
            "child_block_id": ("FB", _CHILD_FB_NUMBER),
            "inherited_di": _PARENT_INSTANCE_DB_NUMBER,
            "base_offset": _CHILD_INSTANCE_BASE_OFFSET,
            "layout": {},
        },
    }
    return block


def _vm_state():
    parent_db = bytearray([0x00] * 16)
    parent_db[_PARENT_STAT_OFFSET] = _PARENT_STAT_BYTE
    parent_db[_SIBLING_STAT_OFFSET] = _SIBLING_STAT_BYTE
    parent_db[_CHILD_STAT_ABSOLUTE_OFFSET] = _CHILD_STAT_INITIAL_BYTE
    parent_db[_FOLLOWING_PARENT_STAT_OFFSET] = _FOLLOWING_PARENT_STAT_BYTE

    return {
        "pc": 0,
        "accu1": 0,
        "db1": _SHARED_DB_NUMBER,
        "db2": _PARENT_INSTANCE_DB_NUMBER,
        "ar2": _PARENT_AR2,
        "memory_areas": {
            "L": bytearray([0x11] * 4),
            "M": bytearray(),
            "DB": {
                _SHARED_DB_NUMBER: bytearray([0xE1] * 4),
                _PARENT_INSTANCE_DB_NUMBER: parent_db,
            },
        },
        "status_bits": {},
        "call_context": {
            "current": ("FB", _PARENT_FB_NUMBER),
            "instance_db_number": _PARENT_INSTANCE_DB_NUMBER,
            "ar2_base_offset": _PARENT_AR2,
        },
    }


def _nested_vm_state():
    vm_state = _vm_state()
    parent_db = bytearray([0x00] * 24)
    parent_db[_PARENT_STAT_OFFSET] = _PARENT_STAT_BYTE
    parent_db[_SIBLING_STAT_OFFSET] = _SIBLING_STAT_BYTE
    parent_db[_FOLLOWING_PARENT_STAT_OFFSET] = _FOLLOWING_PARENT_STAT_BYTE
    parent_db[
        _GRANDCHILD_STAT_ABSOLUTE_OFFSET
    ] = _GRANDCHILD_STAT_INITIAL_BYTE
    vm_state["ar2"] = _NESTED_PARENT_AR2
    vm_state["memory_areas"]["DB"][_PARENT_INSTANCE_DB_NUMBER] = parent_db
    vm_state["call_context"]["ar2_base_offset"] = _NESTED_PARENT_AR2
    return vm_state


class TestFbMultiInstanceBehavior(unittest.TestCase):
    def test_uc_child_fb_inherits_di_and_uses_ar2_base_for_nested_stat(self):
        block = _parent_fb_block()
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(
            result.call_outcomes[0]["inherited_db2"],
            _PARENT_INSTANCE_DB_NUMBER,
        )
        self.assertEqual(
            result.call_outcomes[0]["ar2_base_offset"],
            _CHILD_INSTANCE_BASE_OFFSET,
        )
        self.assertEqual(
            result.call_outcomes[0]["stat_reads"]["child_stat"],
            (
                _CHILD_STAT_INITIAL_BYTE,
                _CHILD_STAT_WRITTEN_BYTE,
            ),
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][
                _PARENT_INSTANCE_DB_NUMBER
            ][_CHILD_STAT_ABSOLUTE_OFFSET],
            _CHILD_STAT_WRITTEN_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][
                _PARENT_INSTANCE_DB_NUMBER
            ][_PARENT_STAT_OFFSET],
            _PARENT_STAT_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][
                _PARENT_INSTANCE_DB_NUMBER
            ][_SIBLING_STAT_OFFSET],
            _SIBLING_STAT_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][
                _PARENT_INSTANCE_DB_NUMBER
            ][_FOLLOWING_PARENT_STAT_OFFSET],
            _FOLLOWING_PARENT_STAT_BYTE,
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][_SHARED_DB_NUMBER],
            original_state["memory_areas"]["DB"][_SHARED_DB_NUMBER],
        )

    def test_uc_child_fb_restores_parent_di_ar2_and_does_not_mutate_input_state(self):
        block = _parent_fb_block()
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.final_vm_state["db1"], original_state["db1"])
        self.assertEqual(result.final_vm_state["db2"], original_state["db2"])
        self.assertEqual(result.final_vm_state["ar2"], original_state["ar2"])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 4)
        self.assertEqual(
            result.final_vm_state["memory_areas"]["L"],
            original_state["memory_areas"]["L"],
        )
        self.assertNotIn(
            {"area": "L", "byte_offset": 1, "value": 0xCC},
            result.memory_deltas,
        )
        self.assertEqual(
            result.final_vm_state["call_context"],
            original_state["call_context"],
        )
        self.assertEqual(vm_state, original_state)

    def test_nested_multi_instance_composes_caller_ar2_byte_base(self):
        block = _nested_parent_fb_block()
        vm_state = _nested_vm_state()

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][
                _PARENT_INSTANCE_DB_NUMBER
            ][_GRANDCHILD_STAT_ABSOLUTE_OFFSET],
            _GRANDCHILD_STAT_WRITTEN_BYTE,
        )
        self.assertEqual(
            result.call_outcomes[0]["block_id"],
            ("FB", _GRANDCHILD_FB_NUMBER),
        )
        self.assertEqual(
            result.call_outcomes[0]["stat_reads"]["grandchild_stat"],
            (
                _GRANDCHILD_STAT_INITIAL_BYTE,
                _GRANDCHILD_STAT_WRITTEN_BYTE,
            ),
        )
        self.assertEqual(
            result.call_outcomes[0]["ar2_base_offset"],
            _GRANDCHILD_INSTANCE_BASE_OFFSET,
        )
        self.assertEqual(
            result.call_outcomes[1]["block_id"],
            ("FB", _CHILD_FB_NUMBER),
        )
        self.assertEqual(
            result.call_outcomes[1]["ar2_base_offset"],
            _CHILD_INSTANCE_BASE_OFFSET,
        )


if __name__ == "__main__":
    unittest.main()
