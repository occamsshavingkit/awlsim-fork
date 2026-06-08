# -*- coding: utf-8 -*-
"""RED tests for ordinary MC7 block pipeline execution.

Fixtures are synthetic public-safe block frames.  They assert the planned
contract shape without retained corpus bytes, plant identifiers, decompiled
AWL, or copied opcode tables.
"""

from __future__ import annotations

import struct
import unittest
from types import MappingProxyType

from quacks7.mc7 import blockparse, pipeline
from quacks7.mc7.model import (
    BLOCK_FRAME_SOURCE_LOCAL_FIXTURE,
    BLOCK_FRAME_VALIDATION_VALIDATED,
    BlockFrameSource,
    BlockFrameValidation,
    BlockType,
    INSTRUCTION_FAMILY_DB_OPEN,
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
)


_HEADER_LENGTH = 36
_FOOTER_LENGTH = 36
_LANG_CODE = 1
_LANG_DATA = 5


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


def _source(name, payload):
    return BlockFrameSource(
        source_kind=BLOCK_FRAME_SOURCE_LOCAL_FIXTURE,
        source_ref=name,
        payload_ref=payload,
    )


def _code_frame(block_type, block_number, body, local_data_size=0):
    body = bytes(body)
    total_length = _HEADER_LENGTH + len(body) + _FOOTER_LENGTH
    raw = bytearray(total_length)
    raw[0:2] = b"pp"
    raw[2] = 1
    raw[3] = _LANG_CODE
    raw[4] = 0x05
    raw[5] = int(block_type)
    struct.pack_into(">H", raw, 6, block_number)
    struct.pack_into(">I", raw, 8, total_length)
    struct.pack_into(">H", raw, 24, local_data_size)
    struct.pack_into(">H", raw, 34, len(body))
    raw[_HEADER_LENGTH:_HEADER_LENGTH + len(body)] = body

    footer_start = total_length - _FOOTER_LENGTH
    raw[footer_start:footer_start + 2] = b"\x00\x00"
    struct.pack_into(">H", raw, footer_start + 2, block_number)
    raw[footer_start + 4] = int(block_type)
    raw[footer_start + 5] = 1
    return bytes(raw)


def _validated_code_block(block_type, block_number, body, local_data_size=0):
    return BlockFrameValidation(
        status=BLOCK_FRAME_VALIDATION_VALIDATED,
        block_type=block_type,
        block_number=block_number,
        language_marker=_LANG_CODE,
        properties={"executable": True, "raw_flags": 0x05},
        version=1,
        declared_block_length=_HEADER_LENGTH + len(body) + _FOOTER_LENGTH,
        declared_body_length=len(body),
        observed_body_length=len(body),
        local_data_size=local_data_size,
        body_ref=bytes(body),
        footer_metadata={"footer_length": _FOOTER_LENGTH},
        diagnostic=None,
    )


def _validated_data_block(block_number, initial_bytes, db_kind="shared"):
    initial_bytes = bytes(initial_bytes)
    return BlockFrameValidation(
        status=BLOCK_FRAME_VALIDATION_VALIDATED,
        block_type=BlockType.DB,
        block_number=block_number,
        language_marker=_LANG_DATA,
        properties={"executable": False, "db_kind": db_kind},
        version=1,
        declared_block_length=_HEADER_LENGTH + len(initial_bytes) + _FOOTER_LENGTH,
        declared_body_length=len(initial_bytes),
        observed_body_length=len(initial_bytes),
        local_data_size=0,
        body_ref=initial_bytes,
        footer_metadata={"footer_length": _FOOTER_LENGTH},
        diagnostic=None,
    )


def _validated_udt(block_number, layout_length):
    return BlockFrameValidation(
        status=BLOCK_FRAME_VALIDATION_VALIDATED,
        block_type=BlockType.UDT,
        block_number=block_number,
        language_marker=_LANG_DATA,
        properties={
            "executable": False,
            "db_kind": "udt_layout_source",
            "layout_length": layout_length,
        },
        version=1,
        declared_block_length=_HEADER_LENGTH + layout_length + _FOOTER_LENGTH,
        declared_body_length=0,
        observed_body_length=0,
        local_data_size=0,
        body_ref=b"",
        footer_metadata={
            "footer_length": _FOOTER_LENGTH,
            "layout_length": layout_length,
        },
        diagnostic=None,
    )


def _db_transfer_block(db_number=42, byte_offset=0):
    return {
        "block_id": ("FC", 12),
        "instructions": [
            {
                "instruction_family": INSTRUCTION_FAMILY_DB_OPEN,
                "normalized_operands": {"db_number": db_number},
            },
            {
                "instruction_family": INSTRUCTION_FAMILY_LOAD_TRANSFER,
                "normalized_operands": {
                    "area": "DB",
                    "width": "byte",
                    "byte_offset": byte_offset,
                    "direction": "transfer",
                },
            },
        ],
    }


def _mapping_proxy_db_transfer_block(db_number=42, byte_offset=1):
    return MappingProxyType({
        "block_id": ("FC", 12),
        "instructions": (
            MappingProxyType({
                "instruction_family": INSTRUCTION_FAMILY_DB_OPEN,
                "normalized_operands": MappingProxyType({
                    "block_number": db_number,
                }),
            }),
            MappingProxyType({
                "instruction_family": INSTRUCTION_FAMILY_LOAD_TRANSFER,
                "normalized_operands": MappingProxyType({
                    "area": "DB",
                    "width": "byte",
                    "byte_offset": byte_offset,
                    "direction": "transfer",
                }),
            }),
        ),
    })


def _vm_state(db_memory=None, accu1=0x5A):
    if db_memory is None:
        db_memory = bytearray(b"\x00\x00")
    return {
        "pc": 0,
        "accu1": accu1,
        "db1": None,
        "db2": None,
        "memory_areas": {"DB": {42: db_memory}},
        "status_bits": {},
        "call_context": {"current": ("OB", 1)},
    }


class TestOrdinaryMc7FramePipeline(unittest.TestCase):
    def test_ordinary_block_frames_validate_before_pipeline_load(self):
        parse_block_frame = _require_callable(blockparse, "parse_block_frame")
        cases = (
            ("ob1", BlockType.OB, 1, b"\x00\x00"),
            ("fc12", BlockType.FC, 12, b"\x12\x00\x0b\x02"),
            ("fb7", BlockType.FB, 7, b"\x0a\x00\x0b\x04"),
        )

        for name, block_type, block_number, body in cases:
            with self.subTest(block=name):
                payload = _code_frame(block_type, block_number, body)

                result = parse_block_frame(_source(name, payload))

                self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_VALIDATED)
                self.assertEqual(result.block_type, block_type)
                self.assertEqual(result.block_number, block_number)
                self.assertEqual(result.body_ref, body)
                self.assertIn("executable", result.properties)
                self.assertTrue(result.properties["executable"])

    def test_decode_block_exposes_report_for_loadable_fc_body(self):
        decode_block = _require_callable(pipeline, "decode_block")
        frame = _validated_code_block(
            BlockType.FC,
            12,
            b"\x12\x00\x0b\x02",
        )

        report = decode_block(frame)

        self.assertEqual(report.block_id, ("FC", 12))
        self.assertEqual(report.diagnostics, [])
        self.assertEqual(report.unsupported_encodings, [])
        self.assertGreaterEqual(len(report.instructions), 2)
        self.assertEqual(report.instructions[0].byte_offset, 0)
        self.assertEqual(report.coverage_summary["block_type"], "FC")
        self.assertEqual(report.coverage_summary["load_state"], "decoded")

    def test_load_ordinary_program_preserves_code_data_and_udt_roles(self):
        load_ordinary_program = _require_callable(
            pipeline,
            "load_ordinary_program",
        )
        db_body = bytearray(b"\x01\x02\x03\x04")
        db_frame = _validated_data_block(42, db_body)
        udt_frame = _validated_udt(3, layout_length=8)
        blocks = (
            _validated_code_block(BlockType.OB, 1, b"\x00\x00", 20),
            _validated_code_block(BlockType.FC, 12, b"\x12\x00\x0b\x02"),
            _validated_code_block(BlockType.FB, 7, b"\x0a\x00\x0b\x04"),
            db_frame,
            udt_frame,
        )

        loaded = load_ordinary_program(blocks)

        self.assertEqual(loaded.load_state, "loaded")
        self.assertIn(("OB", 1), loaded.code_blocks)
        self.assertIn(("FC", 12), loaded.code_blocks)
        self.assertIn(("FB", 7), loaded.code_blocks)
        self.assertIn(42, loaded.data_blocks)
        self.assertIn(3, loaded.udt_layouts)
        self.assertNotIn(("UDT", 3), loaded.code_blocks)
        self.assertNotIn(3, loaded.data_blocks)

        data_block = loaded.data_blocks[42]
        self.assertEqual(data_block.initial_bytes_ref, b"\x01\x02\x03\x04")
        self.assertIsInstance(data_block.current_memory_ref, bytearray)
        self.assertEqual(data_block.current_memory_ref, bytearray(db_frame.body_ref))
        self.assertIsNot(data_block.current_memory_ref, data_block.initial_bytes_ref)

        data_block.current_memory_ref[0] = 0xFF
        self.assertEqual(data_block.current_memory_ref, bytearray(b"\xff\x02\x03\x04"))
        self.assertEqual(data_block.initial_bytes_ref, b"\x01\x02\x03\x04")
        self.assertEqual(db_frame.body_ref, b"\x01\x02\x03\x04")
        self.assertEqual(db_body, bytearray(b"\x01\x02\x03\x04"))

        udt_layout = loaded.udt_layouts[3]
        self.assertEqual(udt_layout.layout_ref, b"")
        self.assertEqual(udt_layout.layout_metadata["layout_length"], 8)
        self.assertFalse(hasattr(udt_layout, "current_memory_ref"))

    def test_execute_or_translate_updates_vm_state_and_db_side_effects(self):
        execute_or_translate = _require_callable(
            pipeline,
            "execute_or_translate",
        )
        block = _db_transfer_block()
        vm_state = _vm_state()

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.final_vm_state["db1"], 42)
        self.assertEqual(result.final_vm_state["memory_areas"]["DB"][42][0], 0x5A)
        self.assertEqual(
            result.memory_deltas,
            [{"area": "DB", "db_number": 42, "byte_offset": 0, "value": 0x5A}],
        )
        self.assertEqual(result.call_outcomes, [])
        self.assertEqual(result.diagnostics, [])
        self.assertEqual(vm_state["db1"], None)
        self.assertEqual(vm_state["memory_areas"]["DB"][42], bytearray(b"\x00\x00"))

    def test_execute_or_translate_accepts_immutable_mapping_metadata(self):
        execute_or_translate = _require_callable(
            pipeline,
            "execute_or_translate",
        )
        block = _mapping_proxy_db_transfer_block()
        vm_state = _vm_state(accu1=0xA5)

        result = execute_or_translate(block, vm_state, mode="interpret")

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.final_vm_state["db1"], 42)
        self.assertEqual(
            result.final_vm_state["memory_areas"]["DB"][42],
            bytearray(b"\x00\xa5"),
        )
        self.assertEqual(
            result.memory_deltas,
            [{"area": "DB", "db_number": 42, "byte_offset": 1, "value": 0xA5}],
        )
        self.assertEqual(vm_state["memory_areas"]["DB"][42], bytearray(b"\x00\x00"))

    def test_execute_or_translate_rejects_non_code_metadata_without_side_effects(self):
        load_ordinary_program = _require_callable(
            pipeline,
            "load_ordinary_program",
        )
        execute_or_translate = _require_callable(
            pipeline,
            "execute_or_translate",
        )
        loaded = load_ordinary_program((
            _validated_code_block(BlockType.FC, 12, b"\x12\x00\x0b\x02"),
            _validated_data_block(42, b"\x11\x22"),
            _validated_udt(3, layout_length=8),
        ))
        cases = (
            ("loaded DB", loaded.data_blocks[42]),
            ("loaded UDT", loaded.udt_layouts[3]),
            ("DB metadata mapping", {"block_id": ("DB", 42), "load_state": "loaded"}),
            ("missing instructions", {"block_id": ("FC", 12)}),
        )

        for name, block in cases:
            with self.subTest(block=name):
                vm_state = _vm_state()
                original_db = bytearray(vm_state["memory_areas"]["DB"][42])

                result = execute_or_translate(block, vm_state, mode="interpret")

                self.assertEqual(result.status, "failed")
                self.assertEqual(
                    result.diagnostics,
                    ["block has no executable instruction metadata"],
                )
                self.assertEqual(result.memory_deltas, [])
                self.assertEqual(result.call_outcomes, [])
                self.assertEqual(result.final_vm_state["db1"], None)
                self.assertEqual(
                    result.final_vm_state["memory_areas"]["DB"][42],
                    original_db,
                )
                self.assertEqual(vm_state["db1"], None)
                self.assertEqual(vm_state["memory_areas"]["DB"][42], original_db)


if __name__ == "__main__":
    unittest.main()
