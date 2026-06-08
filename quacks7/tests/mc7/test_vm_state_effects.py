# -*- coding: utf-8 -*-
"""RED tests for MC7 VM state effects.

Fixtures are synthetic public-safe instruction metadata only. They contain no
retained corpus bytes, plant identifiers, AWL excerpts, or vendor opcode
tables.
"""

from __future__ import annotations

import copy
import unittest

from quacks7.mc7.model import (
    INSTRUCTION_FAMILY_ACCUMULATOR,
    INSTRUCTION_FAMILY_ARITHMETIC,
    INSTRUCTION_FAMILY_CALL,
    INSTRUCTION_FAMILY_COMPARISON,
    INSTRUCTION_FAMILY_DB_OPEN,
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
    INSTRUCTION_FAMILY_POINTER,
)
from quacks7.mc7.pipeline import execute_or_translate
from quacks7.mc7.reject_log import (
    DIAG_EXECUTION_MISMATCH,
    DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
)


LOWER_STATUS_BITS = ("FC", "RLO", "STA", "OR", "OS", "OV", "CC0", "CC1", "BR")


def _instruction(family, operands, length=2, offset=0):
    return {
        "instruction_family": family,
        "instruction_length": length,
        "byte_offset": offset,
        "normalized_operands": dict(operands),
    }


def _block(*instructions):
    return {
        "block_id": ("FC", 77),
        "instructions": tuple(instructions),
    }


def _direct_fc_call(block_number, offset=0):
    return _instruction(
        INSTRUCTION_FAMILY_CALL,
        {
            "call_kind": "unconditional",
            "block_type": "FC",
            "block_number": block_number,
            "addressing": "direct",
        },
        length=4,
        offset=offset,
    )


def _db_open(db_register, db_number, offset=0):
    return _instruction(
        INSTRUCTION_FAMILY_DB_OPEN,
        {
            "db_register": db_register,
            "db_number": db_number,
        },
        length=4,
        offset=offset,
    )


def _l_byte_transfer(byte_offset, value, offset=0):
    return _instruction(
        INSTRUCTION_FAMILY_LOAD_TRANSFER,
        {
            "area": "L",
            "width": "byte",
            "byte_offset": byte_offset,
            "direction": "transfer",
            "source": "immediate",
            "value": value,
        },
        length=2,
        offset=offset,
    )


def _ar2_pointer_load(byte_offset, bit_offset, offset=0):
    return _instruction(
        INSTRUCTION_FAMILY_POINTER,
        {
            "operation": "load_address_register",
            "register": "AR2",
            "area": "L",
            "byte_offset": byte_offset,
            "bit_offset": bit_offset,
            "addressing": "pointer_literal",
        },
        length=6,
        offset=offset,
    )


def _vm_state():
    return {
        "pc": 0x120,
        "accu1": 5,
        "accu2": 7,
        "accu3": 0x33333333,
        "accu4": 0x44444444,
        "ar1": 0x01020304,
        "ar2": 0x05060708,
        "db1": 20,
        "db2": 30,
        "status_bits": {
            "FC": False,
            "RLO": False,
            "STA": True,
            "OR": True,
            "OS": True,
            "OV": True,
            "CC0": True,
            "CC1": False,
            "BR": True,
            "seeded_probe": "keep",
        },
        "memory_areas": {
            "L": bytearray(b"\x10\x11\x12\x13"),
            "DB": {
                20: bytearray(b"\x00\x00\x00\x00"),
                30: bytearray(b"\x11\x22\x33\x44"),
                40: bytearray(b"\x40\x40\x40\x40"),
                50: bytearray(b"\x50\x50\x50\x50"),
            },
        },
        "call_context": {"current": ("FC", 77), "depth": 1},
    }


class TestVmStateEffects(unittest.TestCase):
    def assert_preserved_address_and_db_registers(self, before, after):
        for key in ("ar1", "ar2", "db1", "db2"):
            self.assertEqual(after[key], before[key])

    def assert_status_bits(self, after, expected_bits):
        status_bits = after["status_bits"]
        for key in LOWER_STATUS_BITS:
            self.assertIn(key, status_bits)
            self.assertEqual(status_bits[key], expected_bits[key])
        self.assertEqual(status_bits["seeded_probe"], "keep")

    def test_push_accumulator_stack_advances_pc_and_preserves_registers(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)
        block = _block(
            _instruction(
                INSTRUCTION_FAMILY_ACCUMULATOR,
                {"operation": "push_accumulator_stack"},
                length=2,
            )
        )

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(result.call_outcomes, [])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 2)
        self.assertEqual(result.final_vm_state["accu1"], original_state["accu1"])
        self.assertEqual(result.final_vm_state["accu2"], original_state["accu1"])
        self.assertEqual(result.final_vm_state["accu3"], original_state["accu2"])
        self.assertEqual(result.final_vm_state["accu4"], original_state["accu3"])
        self.assert_preserved_address_and_db_registers(
            original_state,
            result.final_vm_state,
        )
        self.assertEqual(
            result.final_vm_state["status_bits"],
            original_state["status_bits"],
        )
        self.assertEqual(vm_state, original_state)

    def test_db_open_advances_pc_and_updates_selected_register(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)
        block = _block(_db_open("db2", 40, offset=0))

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 4)
        self.assertEqual(result.final_vm_state["db1"], original_state["db1"])
        self.assertEqual(result.final_vm_state["db2"], 40)
        self.assertEqual(vm_state, original_state)

    def test_direct_fc_call_restores_db_ar2_and_l_stack_after_success(self):
        callee_number = 88
        caller = {
            "block_id": ("FC", 77),
            "fixture_blocks": {
                ("FC", callee_number): {
                    "block_id": ("FC", callee_number),
                    "instructions": (
                        _db_open("db1", 40, offset=0),
                        _db_open("db2", 50, offset=4),
                        _ar2_pointer_load(2, 3, offset=8),
                        _l_byte_transfer(1, 0xA5, offset=14),
                    ),
                },
            },
            "instructions": (_direct_fc_call(callee_number),),
        }
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(caller, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(
            result.call_outcomes,
            [
                {
                    "block_id": ("FC", callee_number),
                    "call_kind": "unconditional",
                },
            ],
        )
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 4)
        for key in ("db1", "db2", "ar2"):
            self.assertEqual(result.final_vm_state[key], original_state[key])
        self.assertEqual(
            result.final_vm_state["memory_areas"]["L"],
            original_state["memory_areas"]["L"],
        )
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"],
            original_state["memory_areas"]["DB"],
        )
        self.assertEqual(vm_state, original_state)

    def test_direct_fc_call_restores_db_ar2_and_l_stack_after_failure(self):
        callee_number = 88
        caller = {
            "block_id": ("FC", 77),
            "fixture_blocks": {
                ("FC", callee_number): {
                    "block_id": ("FC", callee_number),
                    "instructions": (
                        _db_open("db1", 40, offset=0),
                        _db_open("db2", 50, offset=4),
                        _ar2_pointer_load(2, 3, offset=8),
                        _l_byte_transfer(1, 0xA5, offset=14),
                        _instruction(
                            "unsupported_failure_probe",
                            {},
                            length=2,
                            offset=16,
                        ),
                    ),
                },
            },
            "instructions": (_direct_fc_call(callee_number),),
        }
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(caller, vm_state, mode="interpret")

        self.assertEqual(result.status, "failed")
        self.assertTrue(result.diagnostics)
        self.assertEqual(
            result.diagnostics[0],
            {
                "category": DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
                "instruction_index": 4,
                "instruction_family": "unsupported_failure_probe",
                "message": (
                    "instruction 4 unsupported instruction family: "
                    "unsupported_failure_probe"
                ),
            },
        )
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"])
        for key in ("db1", "db2", "ar2"):
            self.assertEqual(result.final_vm_state[key], original_state[key])
        self.assertEqual(
            result.final_vm_state["memory_areas"]["L"],
            original_state["memory_areas"]["L"],
        )
        self.assertEqual(vm_state, original_state)

    def test_integer_add_updates_accu1_pc_and_lower_status_bits(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)
        block = _block(
            _instruction(
                INSTRUCTION_FAMILY_ARITHMETIC,
                {
                    "operation": "+I",
                    "numeric_type": "int16",
                    "source": "ACCU2",
                    "target": "ACCU1",
                },
                length=2,
            )
        )

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(result.call_outcomes, [])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 2)
        self.assertEqual(result.final_vm_state["accu1"], 12)
        self.assertEqual(result.final_vm_state["accu2"], original_state["accu2"])
        self.assertEqual(result.final_vm_state["accu3"], original_state["accu3"])
        self.assertEqual(result.final_vm_state["accu4"], original_state["accu4"])
        self.assert_preserved_address_and_db_registers(
            original_state,
            result.final_vm_state,
        )
        self.assert_status_bits(
            result.final_vm_state,
            {
                "FC": True,
                "RLO": True,
                "STA": True,
                "OR": False,
                "OS": False,
                "OV": False,
                "CC0": False,
                "CC1": True,
                "BR": True,
            },
        )
        self.assertEqual(vm_state, original_state)

    def test_integer_equal_updates_rlo_condition_bits_without_data_mutation(self):
        vm_state = _vm_state()
        vm_state["accu1"] = 7
        original_state = copy.deepcopy(vm_state)
        block = _block(
            _instruction(
                INSTRUCTION_FAMILY_COMPARISON,
                {
                    "operator": "==",
                    "numeric_type": "int16",
                    "left": "ACCU2",
                    "right": "ACCU1",
                },
                length=2,
            )
        )

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(result.call_outcomes, [])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 2)
        for key in ("accu1", "accu2", "accu3", "accu4"):
            self.assertEqual(result.final_vm_state[key], original_state[key])
        self.assert_preserved_address_and_db_registers(
            original_state,
            result.final_vm_state,
        )
        self.assert_status_bits(
            result.final_vm_state,
            {
                "FC": True,
                "RLO": True,
                "STA": True,
                "OR": False,
                "OS": False,
                "OV": False,
                "CC0": False,
                "CC1": False,
                "BR": True,
            },
        )
        self.assertEqual(vm_state, original_state)

    def test_load_area_pointer_literal_updates_ar1_and_preserves_state(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)
        block = _block(
            _instruction(
                INSTRUCTION_FAMILY_POINTER,
                {
                    "operation": "load_address_register",
                    "register": "AR1",
                    "area": "L",
                    "byte_offset": 4,
                    "bit_offset": 4,
                    "addressing": "pointer_literal",
                },
                length=6,
            )
        )

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(result.call_outcomes, [])
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 6)
        ar1 = result.final_vm_state["ar1"]
        self.assertEqual(ar1["reference_kind"], "area_pointer")
        self.assertEqual(ar1["area"], "L")
        self.assertIsNone(ar1.get("db_number"))
        self.assertEqual(ar1["byte_offset"], 4)
        self.assertEqual(ar1["bit_offset"], 4)
        for key in ("ar2", "db1", "db2"):
            self.assertEqual(result.final_vm_state[key], original_state[key])
        for key in ("accu1", "accu2", "accu3", "accu4"):
            self.assertEqual(result.final_vm_state[key], original_state[key])
        self.assertEqual(
            result.final_vm_state["status_bits"],
            original_state["status_bits"],
        )
        self.assertEqual(vm_state, original_state)

    def test_unsupported_in_family_operands_return_structured_diagnostic(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)
        block = _block(
            _instruction(
                INSTRUCTION_FAMILY_ARITHMETIC,
                {
                    "operation": "-I",
                    "numeric_type": "int16",
                    "source": "ACCU2",
                    "target": "ACCU1",
                },
            )
        )

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.final_vm_state, original_state)
        self.assertEqual(
            result.diagnostics,
            [
                {
                    "category": DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
                    "instruction_index": 0,
                    "instruction_family": INSTRUCTION_FAMILY_ARITHMETIC,
                    "operation": "-I",
                    "message": "instruction 0 unsupported arithmetic operands",
                },
            ],
        )
        self.assertEqual(vm_state, original_state)

    def test_oracle_comparison_mismatch_returns_structured_diagnostic(self):
        vm_state = _vm_state()
        block = _block(
            _instruction(
                INSTRUCTION_FAMILY_ACCUMULATOR,
                {"operation": "push_accumulator_stack"},
                length=2,
            )
        )

        result = execute_or_translate(
            block,
            vm_state,
            mode="interpret",
            oracle_comparison={
                "matches": False,
                "field": "accu1",
                "expected": 9,
                "actual": 5,
            },
        )

        self.assertEqual(result.status, "failed")
        self.assertEqual(
            result.diagnostics,
            [
                {
                    "actual": 5,
                    "category": DIAG_EXECUTION_MISMATCH,
                    "expected": 9,
                    "field": "accu1",
                    "instruction_index": 0,
                    "message": "oracle comparison mismatch",
                },
            ],
        )


if __name__ == "__main__":
    unittest.main()
