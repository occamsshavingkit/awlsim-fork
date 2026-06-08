# -*- coding: utf-8 -*-
"""RED runtime tests for MC7 pointer and ANY references.

Fixtures are synthetic public-safe instruction metadata only. They contain no
retained corpus bytes, plant identifiers, decompiled AWL, or vendor opcode
tables.
"""

from __future__ import annotations

import copy
import unittest

from quacks7.mc7.pipeline import execute_or_translate
from quacks7.mc7.model import (
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
    INSTRUCTION_FAMILY_POINTER,
)


def _area_crossing_pointer_block():
    return {
        "block_id": ("FC", 75),
        "instructions": (
            {
                "instruction_family": INSTRUCTION_FAMILY_POINTER,
                "normalized_operands": {
                    "operation": "load_address_register",
                    "register": "AR1",
                    "area": "DB",
                    "db_number": 20,
                    "byte_offset": 1,
                    "bit_offset": 0,
                    "addressing": "pointer_literal",
                },
            },
            {
                "instruction_family": INSTRUCTION_FAMILY_LOAD_TRANSFER,
                "normalized_operands": {
                    "operation": "load",
                    "area": "DB",
                    "width": "byte",
                    "byte_offset": 0,
                    "bit_offset": 0,
                    "addressing": "ar_relative",
                    "register": "AR1",
                    "direction": "load",
                    "destination": "accu1",
                },
            },
            {
                "instruction_family": INSTRUCTION_FAMILY_LOAD_TRANSFER,
                "normalized_operands": {
                    "operation": "transfer",
                    "area": "DB",
                    "width": "byte",
                    "byte_offset": 1,
                    "bit_offset": 0,
                    "addressing": "ar_relative",
                    "register": "AR1",
                    "direction": "transfer",
                    "source": "accu1",
                },
            },
        ),
    }


def _any_copy_block():
    return {
        "block_id": ("FC", 76),
        "instructions": (
            {
                "instruction_family": INSTRUCTION_FAMILY_POINTER,
                "normalized_operands": {
                    "operation": "copy_any_reference",
                    "addressing": "any_literal",
                    "any_bytes": bytes(
                        [0x10, 0x02, 0x00, 0x02, 0x00, 0x14, 0x84, 0, 0, 8]
                    ),
                    "destination": {
                        "area": "M",
                        "byte_offset": 4,
                    },
                },
            },
        ),
    }


def _vm_state():
    return {
        "pc": 0,
        "accu1": 0,
        "db1": 7,
        "db2": None,
        "ar1": None,
        "ar2": None,
        "memory_areas": {
            "DB": {
                7: bytearray(b"\x70\x71\x72\x73"),
                20: bytearray(b"\x20\xa5\x22\x23"),
            },
            "M": bytearray(b"\x00\x00\x00\x00\x00\x00\x00\x00"),
        },
        "status_bits": {},
        "call_context": {"current": ("FC", 75)},
    }


class TestPointerRuntime(unittest.TestCase):
    def test_area_crossing_ar1_db_byte_load_transfer_resolves_db20(self):
        block = _area_crossing_pointer_block()
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(
            result.final_vm_state["ar1"],
            {
                "reference_kind": "area_pointer",
                "area": "DB",
                "db_number": 20,
                "byte_offset": 1,
                "bit_offset": 0,
            },
        )
        self.assertEqual(result.final_vm_state["db1"], original_state["db1"])
        self.assertEqual(result.final_vm_state["accu1"], 0xA5)
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][20],
            bytearray(b"\x20\xa5\xa5\x23"),
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][7],
            original_state["memory_areas"]["DB"][7],
        )
        self.assertEqual(
            result.memory_deltas,
            [
                {
                    "area": "DB",
                    "db_number": 20,
                    "byte_offset": 2,
                    "value": 0xA5,
                    "addressing": "ar_relative",
                    "register": "AR1",
                },
            ],
        )
        self.assertEqual(vm_state, original_state)


class TestAnyRuntime(unittest.TestCase):
    def test_standard_any_db_byte_range_copies_to_m_and_reports_reference(self):
        block = _any_copy_block()
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(
            result.final_vm_state["memory_areas"]["M"],
            bytearray(b"\x00\x00\x00\x00\xa5\x22\x00\x00"),
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][20],
            original_state["memory_areas"]["DB"][20],
        )
        self.assertEqual(
            result.evidence_ref["pointer_any_references"],
            [
                {
                    "reference_kind": "any_pointer",
                    "decode_status": "decoded",
                    "quantity": 2,
                    "data_type_or_object_type": "BYTE",
                    "area": "DB",
                    "db_number": 20,
                    "byte_offset": 1,
                    "bit_offset": 0,
                },
            ],
        )
        self.assertEqual(
            result.memory_deltas,
            [
                {
                    "area": "M",
                    "byte_offset": 4,
                    "values": [0xA5, 0x22],
                    "source": {
                        "area": "DB",
                        "db_number": 20,
                        "byte_offset": 1,
                    },
                },
            ],
        )
        self.assertEqual(vm_state, original_state)


if __name__ == "__main__":
    unittest.main()
