# -*- coding: utf-8 -*-
"""RED tests for OB local start information during MC7 execution.

Fixtures are synthetic public-safe block frames. They assert the planned
ordinary OB execution contract without retained corpus bytes, plant
identifiers, decompiled AWL, or copied vendor opcode tables.
"""

from __future__ import annotations

import unittest

from quacks7.mc7 import pipeline
from quacks7.mc7.model import (
    BLOCK_FRAME_VALIDATION_VALIDATED,
    BlockFrameValidation,
    BlockType,
)


_LANG_CODE = 1
_HEADER_LENGTH = 36
_FOOTER_LENGTH = 36
_LOCAL_SENTINEL = 0xCC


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


def _validated_ob_block(block_number):
    return BlockFrameValidation(
        status=BLOCK_FRAME_VALIDATION_VALIDATED,
        block_type=BlockType.OB,
        block_number=block_number,
        language_marker=_LANG_CODE,
        properties={"executable": True, "raw_flags": 0x05},
        version=1,
        declared_block_length=_HEADER_LENGTH + _FOOTER_LENGTH,
        declared_body_length=0,
        observed_body_length=0,
        local_data_size=20,
        body_ref=b"",
        footer_metadata={"footer_length": _FOOTER_LENGTH},
        diagnostic=None,
    )


def _loaded_ob_execution_slice(block_number):
    load_ordinary_program = _require_callable(
        pipeline,
        "load_ordinary_program",
    )
    loaded = load_ordinary_program((_validated_ob_block(block_number),))
    loaded_block = loaded.code_blocks[("OB", block_number)]
    return {
        "block_id": loaded_block.block_id,
        "load_state": loaded_block.load_state,
        "local_data_size": loaded_block.local_data_size,
        "instructions": (),
    }


def _vm_state():
    return {
        "pc": 0,
        "accu1": 0,
        "db1": None,
        "db2": None,
        "memory_areas": {
            "L": bytearray([_LOCAL_SENTINEL] * 20),
            "DB": {},
        },
        "status_bits": {},
        "call_context": {"current": ("OB", 1)},
        "cycle_times_ms": {
            "avg": 0,
            "min": 0,
            "max": 0,
        },
    }


class TestObLocalStartInformation(unittest.TestCase):
    def test_execute_or_translate_populates_ob1_start_info_before_instructions(self):
        execute_or_translate = _require_callable(
            pipeline,
            "execute_or_translate",
        )
        block = _loaded_ob_execution_slice(1)
        vm_state = _vm_state()

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        local_data = result.final_vm_state["memory_areas"]["L"]
        self.assertGreaterEqual(len(local_data), 20)
        self.assertEqual(
            list(local_data[:12]),
            [
                0x11,  # OB1_EV_CLASS
                0x03,  # OB1_SCAN_1
                0x01,  # OB1_PRIORITY
                0x01,  # OB1_OB_NUMBR
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ],
        )
        self.assertEqual(len(local_data[12:20]), 8)
        self.assertEqual(
            vm_state["memory_areas"]["L"],
            bytearray([_LOCAL_SENTINEL] * 20),
        )

    def test_execute_or_translate_populates_ob35_interrupt_start_info(self):
        execute_or_translate = _require_callable(
            pipeline,
            "execute_or_translate",
        )
        block = _loaded_ob_execution_slice(35)
        vm_state = _vm_state()
        vm_state["call_context"] = {"current": ("OB", 35)}

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        local_data = result.final_vm_state["memory_areas"]["L"]
        self.assertGreaterEqual(len(local_data), 20)
        self.assertEqual(
            list(local_data[:12]),
            [
                0x11,  # OB35_EV_CLASS
                0x00,
                0x0C,  # OB35_PRIORITY
                0x23,  # OB35_OB_NUMBR
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ],
        )
        self.assertEqual(len(local_data[12:20]), 8)
        self.assertEqual(
            vm_state["memory_areas"]["L"],
            bytearray([_LOCAL_SENTINEL] * 20),
        )


if __name__ == "__main__":
    unittest.main()
