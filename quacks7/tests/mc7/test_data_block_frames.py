# -*- coding: utf-8 -*-
"""Unit tests for DB and UDT MC7 block-frame validation.

Fixtures are synthetic load-memory frames. They preserve only public
structural expectations: identity, section lengths, body boundaries,
footer presence, and non-executable data-block availability.
"""

from __future__ import annotations

import struct
import unittest

from quacks7.mc7 import blockparse
from quacks7.mc7.model import (
    BLOCK_FRAME_SOURCE_LOCAL_FIXTURE,
    BLOCK_FRAME_VALIDATION_REJECTED,
    BLOCK_FRAME_VALIDATION_VALIDATED,
    BlockFrameSource,
    BlockType,
)


_HEADER_LENGTH = 36
_FOOTER_LENGTH = 36
_LANG_DB = 5
_LANG_UDT = 5


def _fixture_source(name, payload):
    return BlockFrameSource(
        source_kind=BLOCK_FRAME_SOURCE_LOCAL_FIXTURE,
        source_ref=name,
        payload_ref=payload,
    )


def _shared_db_frame(block_number=42, data=b"\x11\x22\x33\x44"):
    layout = b"\x01\x02DB-LAYOUT\x00"
    return _db_frame(
        block_number=block_number,
        data=data,
        interface=layout,
        property_flags=0x00,
    )


def _instance_db_frame(block_number=7, associated_fb=3):
    layout = b"\x01\x02IDB-LAYOUT\x00" + struct.pack(">H", associated_fb)
    return _db_frame(
        block_number=block_number,
        data=b"\x80\x00\x00\x01",
        interface=layout,
        property_flags=0x20,
    )


def _db_frame(block_number, data, interface, property_flags):
    total_length = _HEADER_LENGTH + len(interface) + len(data) + _FOOTER_LENGTH
    raw = bytearray(total_length)
    raw[0:2] = b"pp"
    raw[2] = 1
    raw[3] = 1
    raw[4] = property_flags
    raw[5] = int(BlockType.DB)
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", total_length)
    raw[12] = _LANG_DB
    raw[13] = 1
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", len(data))
    data_start = _HEADER_LENGTH + len(interface)
    raw[_HEADER_LENGTH:data_start] = interface
    raw[data_start:data_start + len(data)] = data
    raw[-_FOOTER_LENGTH:-_FOOTER_LENGTH + 4] = b"DBFT"
    return bytes(raw)


def _udt_frame(block_number=11, layout=b"\x01\x02UDT-LAYOUT\x00"):
    total_length = _HEADER_LENGTH + len(layout) + _FOOTER_LENGTH
    raw = bytearray(total_length)
    raw[0:2] = b"pp"
    raw[2] = 1
    raw[3] = 1
    raw[4] = 0x00
    raw[5] = int(BlockType.UDT)
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", total_length)
    raw[12] = _LANG_UDT
    raw[13] = 1
    raw[28:30] = struct.pack(">H", len(layout))
    raw[34:36] = struct.pack(">H", 0)
    raw[_HEADER_LENGTH:_HEADER_LENGTH + len(layout)] = layout
    raw[-_FOOTER_LENGTH:-_FOOTER_LENGTH + 4] = b"UDTF"
    return bytes(raw)


def _parse(payload, name="data-block-frame"):
    parse_block_frame = getattr(blockparse, "parse_block_frame", None)
    if parse_block_frame is None:
        raise AssertionError("parse_block_frame is not implemented")
    return parse_block_frame(_fixture_source(name, payload))


class TestDbFrameValidation(unittest.TestCase):
    """DB frames validate as data blocks before runtime load effects."""

    def test_shared_db_frame_validates_identity_lengths_and_initial_bytes(self):
        payload = _shared_db_frame(block_number=42, data=b"\x11\x22\x33\x44")

        result = _parse(payload, name="shared-db42")

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_VALIDATED)
        self.assertEqual(result.block_type, BlockType.DB)
        self.assertEqual(result.block_number, 42)
        self.assertEqual(result.language_marker, _LANG_DB)
        self.assertEqual(result.version, 1)
        self.assertEqual(result.declared_block_length, len(payload))
        self.assertEqual(result.declared_body_length, 4)
        self.assertEqual(result.observed_body_length, 4)
        self.assertEqual(result.local_data_size, 0)
        self.assertEqual(result.body_ref, b"\x11\x22\x33\x44")
        self.assertEqual(result.properties["db_kind"], "shared")
        self.assertFalse(result.properties["executable"])
        self.assertEqual(result.footer_metadata["footer_length"], _FOOTER_LENGTH)
        self.assertEqual(
            result.footer_metadata["layout_length"],
            len(b"\x01\x02DB-LAYOUT\x00"),
        )
        self.assertIsNone(result.diagnostic)

    def test_instance_db_frame_retains_instance_distinction_and_fb_binding(self):
        payload = _instance_db_frame(block_number=7, associated_fb=3)

        result = _parse(payload, name="instance-db7")

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_VALIDATED)
        self.assertEqual(result.block_type, BlockType.DB)
        self.assertEqual(result.block_number, 7)
        self.assertEqual(result.declared_body_length, 4)
        self.assertEqual(result.body_ref, b"\x80\x00\x00\x01")
        self.assertEqual(result.properties["db_kind"], "instance")
        self.assertEqual(result.properties["associated_fb"], 3)
        self.assertFalse(result.properties["executable"])
        self.assertEqual(
            result.footer_metadata["layout_length"],
            len(b"\x01\x02IDB-LAYOUT\x00") + 2,
        )

    def test_db_length_mismatch_rejects_without_body_ref(self):
        raw = bytearray(_shared_db_frame(block_number=42, data=b"\x11\x22"))
        raw[32:36] = struct.pack(">I", 9)

        result = _parse(bytes(raw), name="malformed-db42")

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_REJECTED)
        self.assertEqual(result.block_type, BlockType.DB)
        self.assertEqual(result.block_number, 42)
        self.assertIsNone(result.body_ref)
        self.assertIn("length", result.diagnostic)
        self.assertFalse(result.properties.get("runtime_state_changed", True))


class TestUdtFrameValidation(unittest.TestCase):
    """UDT frames expose layout metadata without executable body state."""

    def test_udt_frame_validates_layout_source_as_non_executable(self):
        layout = b"\x01\x02UDT-LAYOUT\x00"
        payload = _udt_frame(block_number=11, layout=layout)

        result = _parse(payload, name="udt11")

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_VALIDATED)
        self.assertEqual(result.block_type, BlockType.UDT)
        self.assertEqual(result.block_number, 11)
        self.assertEqual(result.language_marker, _LANG_UDT)
        self.assertEqual(result.declared_block_length, len(payload))
        self.assertEqual(result.declared_body_length, 0)
        self.assertEqual(result.observed_body_length, 0)
        self.assertEqual(result.body_ref, b"")
        self.assertEqual(result.properties["db_kind"], "udt_layout_source")
        self.assertFalse(result.properties["executable"])
        self.assertEqual(result.footer_metadata["layout_length"], len(layout))
        self.assertEqual(result.footer_metadata["footer_length"], _FOOTER_LENGTH)
        self.assertIsNone(result.diagnostic)

    def test_udt_with_body_bytes_rejects_before_runtime_effects(self):
        raw = bytearray(_udt_frame(block_number=11))
        raw[34:36] = struct.pack(">H", 1)

        result = _parse(bytes(raw), name="malformed-udt11")

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_REJECTED)
        self.assertEqual(result.block_type, BlockType.UDT)
        self.assertEqual(result.block_number, 11)
        self.assertIsNone(result.body_ref)
        self.assertIn("UDT", result.diagnostic)
        self.assertFalse(result.properties.get("runtime_state_changed", True))

    def test_unsupported_system_class_rejects_before_data_block_load(self):
        raw = bytearray(_shared_db_frame(block_number=42, data=b"\x01"))
        raw[5] = int(BlockType.SFB)

        result = _parse(bytes(raw), name="unsupported-sfb42")

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_REJECTED)
        self.assertEqual(result.block_type, BlockType.SFB)
        self.assertEqual(result.block_number, 42)
        self.assertIsNone(result.body_ref)
        self.assertIn("unsupported", result.diagnostic)
        self.assertFalse(result.properties.get("runtime_state_changed", True))


if __name__ == "__main__":
    unittest.main()
