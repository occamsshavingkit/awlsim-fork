# -*- coding: utf-8 -*-
"""RED tests for MC7 boolean nesting runtime semantics.

Fixtures are synthetic public-safe instruction metadata only. They contain no
retained corpus bytes, plant identifiers, AWL excerpts, vendor opcode tables,
or restricted material.
"""

from __future__ import annotations

import copy
import unittest

from quacks7.mc7.model import INSTRUCTION_FAMILY_BOOLEAN_NESTING
from quacks7.mc7.pipeline import execute_or_translate
from quacks7.mc7.reject_log import DIAG_NESTING_OVERFLOW


LOWER_STATUS_BITS = ("FC", "RLO", "STA", "OR", "OS", "OV", "CC0", "CC1", "BR")


def _nesting_instruction(
    operation,
    *,
    operator=None,
    negated=False,
    length=2,
    offset=0,
):
    operands = {
        "operation": operation,
        "nesting_delta": 1 if operation == "open" else -1,
    }
    if operation == "open":
        operands.update({
            "operator": operator,
            "negated": bool(negated),
        })

    return {
        "instruction_family": INSTRUCTION_FAMILY_BOOLEAN_NESTING,
        "instruction_length": length,
        "byte_offset": offset,
        "normalized_operands": operands,
    }


def _block(*instructions):
    return {
        "block_id": ("FC", 78),
        "instructions": tuple(instructions),
    }


def _vm_state():
    return {
        "pc": 0x200,
        "accu1": 0x11111111,
        "accu2": 0x22222222,
        "accu3": 0x33333333,
        "accu4": 0x44444444,
        "ar1": 0x01020304,
        "ar2": 0x05060708,
        "db1": 10,
        "db2": 20,
        "status_bits": {
            "FC": True,
            "RLO": False,
            "STA": True,
            "OR": False,
            "OS": False,
            "OV": False,
            "CC0": False,
            "CC1": True,
            "BR": True,
            "seeded_probe": "keep",
        },
        "boolean_stack": [],
        "nesting_stack": [],
        "memory_areas": {
            "I": bytearray(b"\x01\x02"),
            "Q": bytearray(b"\x03\x04"),
            "M": bytearray(b"\x05\x06"),
            "L": bytearray(b"\x07\x08"),
            "DB": {10: bytearray(b"\x10\x11"), 20: bytearray(b"\x20\x21")},
        },
        "call_context": {"current": ("FC", 78), "depth": 1},
    }


def _visible_nesting_depth(vm_state):
    candidates = []
    if "paren_stack_depth" in vm_state:
        candidates.append(vm_state["paren_stack_depth"])
    if "boolean_stack_depth" in vm_state:
        candidates.append(vm_state["boolean_stack_depth"])
    if "boolean_stack" in vm_state:
        candidates.append(len(vm_state["boolean_stack"]))
    if "nesting_stack" in vm_state:
        candidates.append(len(vm_state["nesting_stack"]))
    if not candidates:
        raise AssertionError("final VM state exposes no boolean nesting depth")
    return max(candidates)


def _diagnostic_category(diagnostic):
    if isinstance(diagnostic, dict):
        return diagnostic.get("category") or diagnostic.get("diagnostic")
    return str(diagnostic)


def _diagnostic_text(diagnostic):
    if isinstance(diagnostic, dict):
        return " ".join(
            str(diagnostic.get(key, ""))
            for key in ("category", "diagnostic", "message", "text", "depth", "limit")
        )
    return str(diagnostic)


def _assert_nesting_overflow_diagnostic(test_case, diagnostics):
    overflow_diagnostics = [
        diagnostic
        for diagnostic in diagnostics
        if (
            isinstance(diagnostic, dict)
            and _diagnostic_category(diagnostic) == DIAG_NESTING_OVERFLOW
        )
    ]
    if overflow_diagnostics:
        diagnostic = overflow_diagnostics[0]
        test_case.assertIn("depth", diagnostic)
        test_case.assertIn("limit", diagnostic)
        test_case.assertEqual(diagnostic["depth"], 8)
        test_case.assertEqual(diagnostic["limit"], 7)
        return

    for diagnostic in diagnostics:
        category = _diagnostic_category(diagnostic)
        if category != DIAG_NESTING_OVERFLOW:
            continue
        return

    texts = [
        _diagnostic_text(diagnostic)
        for diagnostic in diagnostics
        if not isinstance(diagnostic, dict)
    ]
    test_case.assertTrue(
        any(DIAG_NESTING_OVERFLOW in text for text in texts),
        diagnostics,
    )
    test_case.assertTrue(any("8" in text for text in texts), texts)
    test_case.assertTrue(any("7" in text for text in texts), texts)


class TestBooleanNestingRuntime(unittest.TestCase):
    def assert_lower_status_bits_preserved(self, before, after):
        self.assertEqual(after["status_bits"], before["status_bits"])
        for bit in LOWER_STATUS_BITS:
            self.assertIn(bit, after["status_bits"])

    def test_seven_boolean_nesting_opens_are_allowed(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)
        instructions = tuple(
            _nesting_instruction(
                "open",
                operator=("and", "or", "xor")[index % 3],
                negated=bool(index % 2),
                offset=index * 2,
            )
            for index in range(7)
        )

        result = execute_or_translate(
            _block(*instructions),
            vm_state,
            mode="interpret",
        )

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(result.call_outcomes, [])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 14)
        self.assertEqual(_visible_nesting_depth(result.final_vm_state), 7)
        self.assert_lower_status_bits_preserved(
            original_state,
            result.final_vm_state,
        )
        for key in (
            "accu1",
            "accu2",
            "accu3",
            "accu4",
            "ar1",
            "ar2",
            "db1",
            "db2",
        ):
            self.assertEqual(result.final_vm_state[key], original_state[key])
        self.assertEqual(
            result.final_vm_state["memory_areas"],
            original_state["memory_areas"],
        )
        self.assertEqual(vm_state, original_state)

    def test_eighth_boolean_nesting_open_fails_atomically(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)
        instructions = tuple(
            _nesting_instruction("open", operator="and", offset=index * 2)
            for index in range(8)
        )

        result = execute_or_translate(
            _block(*instructions),
            vm_state,
            mode="interpret",
        )

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.final_vm_state, original_state)
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(result.call_outcomes, [])
        self.assertTrue(result.diagnostics)
        _assert_nesting_overflow_diagnostic(self, result.diagnostics)
        self.assertEqual(vm_state, original_state)

    def test_open_then_close_leaves_zero_nesting_depth(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)
        block = _block(
            _nesting_instruction("open", operator="and", offset=0),
            _nesting_instruction("close", offset=2),
        )

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(result.call_outcomes, [])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 4)
        self.assertEqual(_visible_nesting_depth(result.final_vm_state), 0)
        self.assert_lower_status_bits_preserved(
            original_state,
            result.final_vm_state,
        )
        self.assertEqual(vm_state, original_state)


if __name__ == "__main__":
    unittest.main()
