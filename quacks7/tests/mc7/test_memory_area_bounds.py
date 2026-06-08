# -*- coding: utf-8 -*-
"""RED tests for MC7 memory area routing and bounds checks.

Fixtures are synthetic public-safe instruction metadata only. They contain no
retained corpus bytes, plant identifiers, decompiled AWL, or vendor opcode
tables.
"""

from __future__ import annotations

import copy
import unittest

from quacks7.mc7.model import INSTRUCTION_FAMILY_LOAD_TRANSFER
from quacks7.mc7.pipeline import execute_or_translate
from quacks7.mc7.reject_log import (
    DIAG_MALFORMED_POINTER,
    DIAG_OUT_OF_BOUNDS_MEMORY_ACCESS,
)


def _load_transfer_instruction(
        area, direction, byte_offset, instruction_length=2, **extra_operands):
    operands = {
        "area": area,
        "width": "byte",
        "byte_offset": byte_offset,
        "direction": direction,
    }
    operands.update(extra_operands)
    return {
        "instruction_family": INSTRUCTION_FAMILY_LOAD_TRANSFER,
        "instruction_length": instruction_length,
        "normalized_operands": operands,
    }


def _cross_area_byte_routing_block():
    return {
        "block_id": ("FC", 81),
        "instructions": (
            _load_transfer_instruction(
                "I",
                "load",
                1,
                instruction_length=2,
                destination="accu1",
            ),
            _load_transfer_instruction(
                "M",
                "transfer",
                2,
                instruction_length=3,
                source="accu1",
            ),
            _load_transfer_instruction(
                "M",
                "load",
                2,
                instruction_length=4,
                destination="accu1",
            ),
            _load_transfer_instruction(
                "Q",
                "transfer",
                0,
                instruction_length=5,
                source="accu1",
            ),
        ),
    }


def _out_of_range_m_transfer_block():
    return {
        "block_id": ("FC", 82),
        "instructions": (
            _load_transfer_instruction(
                "M",
                "transfer",
                4,
                source="accu1",
            ),
        ),
    }


def _vm_state():
    return {
        "pc": 0,
        "accu1": 0x5A,
        "db1": 1,
        "db2": None,
        "memory_areas": {
            "I": bytearray(b"\x10\xa7"),
            "Q": bytearray(b"\x00\x00"),
            "M": bytearray(b"\x00\x00\x00\x00"),
            "L": bytearray(b"\x00\x00\x00\x00"),
            "DB": {
                1: bytearray(b"\xd1\xd2\xd3\xd4"),
            },
        },
        "status_bits": {},
        "call_context": {"current": ("FC", 81)},
    }


def _diagnostic_text(result):
    return "\n".join(str(diagnostic) for diagnostic in result.diagnostics)


def _diagnostic_categories(result):
    categories = []
    for diagnostic in result.diagnostics:
        if isinstance(diagnostic, dict):
            category = diagnostic.get("category") or diagnostic.get("diagnostic")
            if category is not None:
                categories.append(category)
    return categories


class TestMemoryAreaBounds(unittest.TestCase):
    def test_load_transfer_routes_non_db_bytes_by_operand_area(self):
        block = _cross_area_byte_routing_block()
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 14)
        self.assertEqual(result.final_vm_state["accu1"], 0xA7)
        self.assertEqual(result.final_vm_state["db1"], original_state["db1"])
        self.assertEqual(
            result.final_vm_state["memory_areas"]["I"],
            original_state["memory_areas"]["I"],
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["M"],
            bytearray(b"\x00\x00\xa7\x00"),
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["Q"],
            bytearray(b"\xa7\x00"),
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][1],
            original_state["memory_areas"]["DB"][1],
        )
        self.assertEqual(
            result.memory_deltas,
            [
                {"area": "M", "byte_offset": 2, "value": 0xA7},
                {"area": "Q", "byte_offset": 0, "value": 0xA7},
            ],
        )
        self.assertEqual(vm_state, original_state)

    def test_out_of_bounds_bytearray_area_fails_without_state_change(self):
        block = _out_of_range_m_transfer_block()
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.final_vm_state, original_state)
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(result.call_outcomes, [])
        self.assertEqual(vm_state, original_state)
        self.assertTrue(result.diagnostics)
        self.assertIn(
            DIAG_OUT_OF_BOUNDS_MEMORY_ACCESS,
            _diagnostic_categories(result) or _diagnostic_text(result),
        )
        self.assertIn("M", _diagnostic_text(result))
        self.assertIn("4", _diagnostic_text(result))

    def test_missing_db_mapping_returns_structured_memory_diagnostic(self):
        block = {
            "block_id": ("FC", 83),
            "instructions": (
                _load_transfer_instruction("DB", "load", 0),
            ),
        }
        vm_state = _vm_state()
        vm_state["memory_areas"].pop("DB")
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.final_vm_state, original_state)
        self.assertIn(
            DIAG_OUT_OF_BOUNDS_MEMORY_ACCESS,
            _diagnostic_categories(result),
        )
        self.assertEqual(vm_state, original_state)

    def test_inactive_db_register_returns_structured_pointer_diagnostic(self):
        block = {
            "block_id": ("FC", 84),
            "instructions": (
                _load_transfer_instruction("DB", "load", 0),
            ),
        }
        vm_state = _vm_state()
        vm_state["db1"] = None
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.final_vm_state, original_state)
        self.assertIn(DIAG_MALFORMED_POINTER, _diagnostic_categories(result))
        self.assertEqual(vm_state, original_state)


if __name__ == "__main__":
    unittest.main()
