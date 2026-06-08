# -*- coding: utf-8 -*-
"""RED tests for implicit DB1 side effects from DB-qualified operands.

Fixtures are synthetic public-safe instruction metadata only.
"""

from __future__ import annotations

import copy
import unittest

from quacks7.mc7 import pipeline
from quacks7.mc7.model import INSTRUCTION_FAMILY_LOAD_TRANSFER


def _require_callable(module, name):
    candidate = getattr(module, name, None)
    if candidate is None:
        raise AssertionError(
            "%s.%s is not implemented" % (module.__name__, name)
        )
    if not callable(candidate):
        raise AssertionError(
            "%s.%s must be callable" % (module.__name__, name)
        )
    return candidate


def _direct_db_qualified_then_db_relative_block():
    return {
        "block_id": ("FC", 74),
        "instructions": [
            {
                "instruction_family": INSTRUCTION_FAMILY_LOAD_TRANSFER,
                "normalized_operands": {
                    "area": "DB",
                    "width": "byte",
                    "byte_offset": 1,
                    "direction": "transfer",
                    "db_number": 20,
                    "db_qualified": True,
                    "addressing": "direct-qualified",
                },
            },
            {
                "instruction_family": INSTRUCTION_FAMILY_LOAD_TRANSFER,
                "normalized_operands": {
                    "area": "DB",
                    "width": "byte",
                    "byte_offset": 2,
                    "direction": "transfer",
                },
            },
        ],
    }


def _direct_db_qualified_block(db_number, byte_offset):
    return {
        "block_id": ("FC", 75),
        "instructions": [
            _direct_db_qualified_transfer_instruction(db_number, byte_offset),
        ],
    }


def _direct_db_qualified_transfer_instruction(db_number, byte_offset):
    return {
        "instruction_family": INSTRUCTION_FAMILY_LOAD_TRANSFER,
        "instruction_length": 2,
        "normalized_operands": {
            "area": "DB",
            "width": "byte",
            "byte_offset": byte_offset,
            "direction": "transfer",
            "db_number": db_number,
            "db_qualified": True,
            "addressing": "direct-qualified",
        },
    }


def _vm_state():
    return {
        "pc": 0,
        "accu1": 0xC3,
        "db1": 7,
        "db2": None,
        "memory_areas": {
            "DB": {
                7: bytearray(b"\x70\x71\x72\x73"),
                20: bytearray(b"\x20\x21\x22\x23"),
            },
        },
        "status_bits": {},
        "call_context": {"current": ("FC", 74)},
    }


class TestDb1SideEffects(unittest.TestCase):
    def test_direct_db_qualified_transfer_sets_db1_for_later_db_relative_transfer(self):
        execute_or_translate = _require_callable(
            pipeline,
            "execute_or_translate",
        )
        block = _direct_db_qualified_then_db_relative_block()
        vm_state = _vm_state()

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.final_vm_state["db1"], 20)
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][20],
            bytearray(b"\x20\xc3\xc3\x23"),
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][7],
            bytearray(b"\x70\x71\x72\x73"),
        )
        self.assertEqual(
            result.memory_deltas,
            [
                {"area": "DB", "db_number": 20, "byte_offset": 1, "value": 0xC3},
                {"area": "DB", "db_number": 20, "byte_offset": 2, "value": 0xC3},
            ],
        )
        self.assertEqual(vm_state["db1"], 7)
        self.assertEqual(
            vm_state["memory_areas"]["DB"][7],
            bytearray(b"\x70\x71\x72\x73"),
        )
        self.assertEqual(
            vm_state["memory_areas"]["DB"][20],
            bytearray(b"\x20\x21\x22\x23"),
        )

    def test_direct_db_qualified_missing_db_fails_without_db1_side_effect(self):
        execute_or_translate = _require_callable(
            pipeline,
            "execute_or_translate",
        )
        block = _direct_db_qualified_block(99, 1)
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.final_vm_state["db1"], original_state["db1"])
        self.assertEqual(result.final_vm_state, original_state)
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(vm_state, original_state)

        internal_state = copy.deepcopy(original_state)
        ok, diagnostic = pipeline._execute_byte_load_transfer(
            internal_state,
            block["instructions"][0],
            block["instructions"][0]["normalized_operands"],
            0,
        )
        self.assertFalse(ok, diagnostic)
        self.assertEqual(internal_state["db1"], original_state["db1"])

    def test_direct_db_qualified_out_of_bounds_fails_without_db1_side_effect(self):
        execute_or_translate = _require_callable(
            pipeline,
            "execute_or_translate",
        )
        block = _direct_db_qualified_block(20, 9)
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.final_vm_state["db1"], original_state["db1"])
        self.assertEqual(result.final_vm_state, original_state)
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(vm_state, original_state)

        internal_state = copy.deepcopy(original_state)
        ok, diagnostic = pipeline._execute_byte_load_transfer(
            internal_state,
            block["instructions"][0],
            block["instructions"][0]["normalized_operands"],
            0,
        )
        self.assertFalse(ok, diagnostic)
        self.assertEqual(internal_state["db1"], original_state["db1"])


if __name__ == "__main__":
    unittest.main()
