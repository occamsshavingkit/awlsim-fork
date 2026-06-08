# -*- coding: utf-8 -*-
"""Focused probes for direct timer/counter runtime operands."""

from __future__ import annotations

import copy
import unittest

from quacks7.mc7.model import (
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
    STATUS_BIT_CC1,
    STATUS_BIT_FC,
    STATUS_BIT_RLO,
    STATUS_BIT_STA,
)
from quacks7.mc7.pipeline import execute_or_translate


def _instruction(instruction_length=2, **operands):
    return {
        "instruction_family": INSTRUCTION_FAMILY_LOAD_TRANSFER,
        "instruction_length": instruction_length,
        "normalized_operands": operands,
    }


def _block(*instructions):
    return {
        "block_id": ("FC", 84),
        "instructions": instructions,
    }


def _vm_state():
    return {
        "pc": 0,
        "accu1": 0,
        "timers": {
            5: 123,
            10: {"value": 0, "running": False},
        },
        "counters": {
            1: {"value": 4},
            3: 77,
        },
        "memory_areas": {
            "T": bytearray(b"\x00\x01"),
            "C": bytearray(b"\x02\x03"),
        },
        "status_bits": {},
    }


class TestTimerCounterRuntime(unittest.TestCase):
    def test_load_timer_value_sets_accu1(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(_block(_instruction(
            kind="timer",
            index=5,
            addressing="direct",
            direction="load",
        )), vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 2)
        self.assertEqual(result.final_vm_state["accu1"], 123)
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(vm_state, original_state)

    def test_start_pulse_timer_updates_state_status_and_delta(self):
        vm_state = _vm_state()
        vm_state["accu1"] = 9
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(_block(_instruction(
            instruction_length=3,
            kind="timer",
            index=10,
            addressing="direct",
            operation="start_pulse",
        )), vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 3)
        self.assertEqual(result.final_vm_state["timers"][10]["value"], 9)
        self.assertIs(result.final_vm_state["timers"][10]["running"], True)
        self.assertEqual(result.memory_deltas, [{
            "area": "T",
            "kind": "timer",
            "index": 10,
            "operation": "start_pulse",
            "value": 9,
        }])
        status_bits = result.final_vm_state["status_bits"]
        self.assertIs(status_bits[STATUS_BIT_FC], True)
        self.assertIs(status_bits[STATUS_BIT_RLO], True)
        self.assertIs(status_bits[STATUS_BIT_STA], True)
        self.assertIs(status_bits[STATUS_BIT_CC1], True)
        self.assertEqual(vm_state, original_state)

    def test_load_counter_value_sets_accu1(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(_block(_instruction(
            instruction_length=4,
            kind="counter",
            index=3,
            addressing="direct",
            direction="load",
        )), vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 4)
        self.assertEqual(result.final_vm_state["accu1"], 77)
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(vm_state, original_state)

    def test_increment_counter_updates_state_status_and_delta(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(_block(_instruction(
            instruction_length=5,
            kind="counter",
            index=1,
            addressing="direct",
            operation="increment",
        )), vm_state, mode="interpret")

        self.assertEqual(result.status, "completed", result.diagnostics)
        self.assertEqual(result.final_vm_state["pc"], original_state["pc"] + 5)
        self.assertEqual(result.final_vm_state["counters"][1]["value"], 5)
        self.assertEqual(result.memory_deltas, [{
            "area": "C",
            "kind": "counter",
            "index": 1,
            "operation": "increment",
            "value": 5,
        }])
        status_bits = result.final_vm_state["status_bits"]
        self.assertIs(status_bits[STATUS_BIT_FC], True)
        self.assertIs(status_bits[STATUS_BIT_RLO], True)
        self.assertIs(status_bits[STATUS_BIT_STA], True)
        self.assertIs(status_bits[STATUS_BIT_CC1], True)
        self.assertEqual(vm_state, original_state)

    def test_negative_index_fails_without_state_change(self):
        vm_state = _vm_state()
        original_state = copy.deepcopy(vm_state)

        result = execute_or_translate(_block(_instruction(
            kind="counter",
            index=-1,
            addressing="direct",
            operation="increment",
        )), vm_state, mode="interpret")

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.final_vm_state, original_state)
        self.assertEqual(result.memory_deltas, [])
        self.assertEqual(vm_state, original_state)
        self.assertIn("invalid index", str(result.diagnostics))


if __name__ == "__main__":
    unittest.main()
