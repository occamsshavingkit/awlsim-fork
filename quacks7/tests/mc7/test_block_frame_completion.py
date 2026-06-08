# -*- coding: utf-8 -*-
"""Unit tests for MC7 block frame completion validation.

The payloads in this module are synthetic public-safe frames.  They are
small enough to show the required structural fields without copying any
retained project block, plant identifier, AWL source, or opcode table.
"""

from __future__ import annotations

import struct
import unittest

from quacks7.mc7 import blockparse
from quacks7.mc7.model import (
    BLOCK_FRAME_SOURCE_LOCAL_FIXTURE,
    BLOCK_FRAME_SOURCE_S7COMM_DOWNLOAD,
    BLOCK_FRAME_VALIDATION_INCOMPLETE,
    BLOCK_FRAME_VALIDATION_REJECTED,
    BLOCK_FRAME_VALIDATION_VALIDATED,
    BlockFrameSource,
    BlockType,
)
from quacks7.mc7.reject_log import (
    DIAG_ENCRYPTED_BLOCK_EXCLUDED,
    DIAG_INCOMPLETE_BLOCK_TRANSFER_PAYLOAD,
    DIAG_LIBRARY_BLOCK_EXCLUDED,
    DIAG_PROTECTED_BLOCK_EXCLUDED,
    DIAG_S7_1200_1500_EXCLUDED,
    DIAG_SDB_BLOCK_EXCLUDED,
    DIAG_SYSTEM_BLOCK_EXCLUDED,
    DIAG_UNSUPPORTED_BLOCK_CLASS,
    EXCLUSION_RULE_ENCRYPTED_BLOCK,
    EXCLUSION_RULE_LIBRARY_BLOCK,
    EXCLUSION_RULE_NON_CLASSIC_S7_1200_1500,
    EXCLUSION_RULE_PROTECTED_BLOCK,
    EXCLUSION_RULE_SDB_BLOCK,
    EXCLUSION_RULE_SYSTEM_BLOCK,
    EXCLUSION_CATEGORY_FIRMWARE_RESIDENT,
    classify_mc7_exclusion,
)


HEADER_LENGTH = 36
FOOTER_LENGTH = 36
FOOTER_RESERVED = b"\x00\x00"

PROPERTY_PROTECTED = 0x40
PROPERTY_ENCRYPTED = 0x80
PROPERTY_LIBRARY = 0x20
PROPERTY_SDB = 0x10


def _source(payload, source_kind=BLOCK_FRAME_SOURCE_LOCAL_FIXTURE,
            transfer_ref=None, source_ref="synthetic-frame",
            offline_record_ref=None):
    return BlockFrameSource(
        source_kind=source_kind,
        source_ref=source_ref,
        payload_ref=payload,
        transfer_ref=transfer_ref,
        offline_record_ref=offline_record_ref,
    )


def _make_block_frame(block_type=BlockType.FC, block_number=12,
                      body=b"\x00\x00", language_marker=1,
                      properties=0x05, version=1, local_data_size=8,
                      declared_block_length=None,
                      declared_body_length=None, footer_reserved=FOOTER_RESERVED):
    body = bytes(body)
    if declared_body_length is None:
        declared_body_length = len(body)
    if declared_block_length is None:
        declared_block_length = HEADER_LENGTH + len(body) + FOOTER_LENGTH

    raw = bytearray(declared_block_length)
    raw[0:2] = b"pp"
    raw[2] = version
    raw[3] = language_marker
    raw[4] = properties
    raw[5] = int(block_type)
    struct.pack_into(">H", raw, 6, block_number)
    struct.pack_into(">I", raw, 8, declared_block_length)
    struct.pack_into(">H", raw, 24, local_data_size)
    struct.pack_into(">H", raw, 34, declared_body_length)
    raw[HEADER_LENGTH:HEADER_LENGTH + len(body)] = body

    footer_start = declared_block_length - FOOTER_LENGTH
    raw[footer_start:footer_start + 2] = footer_reserved
    struct.pack_into(">H", raw, footer_start + 2, block_number)
    raw[footer_start + 4] = int(block_type)
    raw[footer_start + 5] = version
    return bytes(raw)


class TestBlockFrameCompletion(unittest.TestCase):
    """Tests for the phase-7 block-frame validation contract."""

    def test_valid_ordinary_code_frame_parses_required_metadata(self):
        body = b"\x00\x01\x02\x03"
        payload = _make_block_frame(
            block_type=BlockType.FC,
            block_number=42,
            body=body,
            language_marker=1,
            properties=0x05,
            version=7,
            local_data_size=16,
        )

        result = blockparse.parse_block_frame(_source(payload))

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_VALIDATED)
        self.assertEqual(result.block_type, BlockType.FC)
        self.assertEqual(result.block_number, 42)
        self.assertEqual(result.language_marker, 1)
        self.assertEqual(result.properties["raw_flags"], 0x05)
        self.assertEqual(result.version, 7)
        self.assertEqual(result.declared_block_length, len(payload))
        self.assertEqual(result.declared_body_length, len(body))
        self.assertEqual(result.observed_body_length, len(body))
        self.assertEqual(result.local_data_size, 16)
        self.assertEqual(result.body_ref, body)
        self.assertEqual(result.footer_metadata["marker"], FOOTER_RESERVED)
        self.assertIsNone(result.diagnostic)

    def test_malformed_marker_rejects_before_body_is_exposed(self):
        payload = bytearray(_make_block_frame())
        payload[0:2] = b"NO"

        result = blockparse.parse_block_frame(_source(bytes(payload)))

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_REJECTED)
        self.assertIsNone(result.block_type)
        self.assertIsNone(result.body_ref)
        self.assertIn("marker", result.diagnostic)

    def test_declared_block_length_mismatch_rejects_frame(self):
        payload = bytearray(_make_block_frame())
        struct.pack_into(">I", payload, 8, len(payload) + 1)

        result = blockparse.parse_block_frame(_source(bytes(payload)))

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_REJECTED)
        self.assertEqual(result.declared_block_length, len(payload) + 1)
        self.assertIn("length", result.diagnostic)

    def test_body_bounds_must_end_before_footer(self):
        payload = _make_block_frame(
            body=b"\x11\x22",
            declared_body_length=FOOTER_LENGTH + 1,
        )

        result = blockparse.parse_block_frame(_source(payload))

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_REJECTED)
        self.assertEqual(result.declared_body_length, FOOTER_LENGTH + 1)
        self.assertIn("body", result.diagnostic)

    def test_mismatched_footer_metadata_rejects_frame(self):
        payload = bytearray(_make_block_frame(block_number=12))
        footer_start = len(payload) - FOOTER_LENGTH
        struct.pack_into(">H", payload, footer_start + 2, 13)

        result = blockparse.parse_block_frame(_source(bytes(payload)))

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_REJECTED)
        self.assertIn("footer", result.diagnostic)

    def test_protected_and_encrypted_frames_are_excluded_before_decode(self):
        cases = (
            (PROPERTY_PROTECTED, DIAG_PROTECTED_BLOCK_EXCLUDED),
            (PROPERTY_ENCRYPTED, DIAG_ENCRYPTED_BLOCK_EXCLUDED),
        )

        for property_flag, diagnostic in cases:
            payload = _make_block_frame(properties=property_flag)
            with self.subTest(diagnostic=diagnostic):
                result = blockparse.parse_block_frame(_source(payload))

                self.assertEqual(
                    result.status,
                    BLOCK_FRAME_VALIDATION_REJECTED,
                )
                self.assertEqual(result.diagnostic, diagnostic)
                self.assertIsNone(result.body_ref)

    def test_out_of_scope_block_classes_are_excluded_before_decode(self):
        cases = (
            (BlockType.SFC, 1, DIAG_SYSTEM_BLOCK_EXCLUDED),
            (BlockType.SFB, 2, DIAG_SYSTEM_BLOCK_EXCLUDED),
            (BlockType.VAT, 3, DIAG_UNSUPPORTED_BLOCK_CLASS),
        )

        for block_type, block_number, diagnostic in cases:
            payload = _make_block_frame(
                block_type=block_type,
                block_number=block_number,
            )
            with self.subTest(block_type=block_type.name):
                result = blockparse.parse_block_frame(_source(payload))

                self.assertEqual(
                    result.status,
                    BLOCK_FRAME_VALIDATION_REJECTED,
                )
                self.assertEqual(result.diagnostic, diagnostic)
                self.assertIsNone(result.body_ref)

    def test_sdb_property_rejects_as_out_of_scope_class(self):
        payload = _make_block_frame(
            block_type=BlockType.DB,
            properties=PROPERTY_SDB,
        )

        result = blockparse.parse_block_frame(_source(payload))

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_REJECTED)
        self.assertEqual(result.diagnostic, DIAG_SDB_BLOCK_EXCLUDED)
        self.assertIsNone(result.body_ref)

    def test_exclusion_classifier_returns_accepted_rule_diagnostics(self):
        cases = (
            (
                EXCLUSION_RULE_PROTECTED_BLOCK,
                DIAG_PROTECTED_BLOCK_EXCLUDED,
                {"protected": True},
                BlockType.FC,
            ),
            (
                EXCLUSION_RULE_ENCRYPTED_BLOCK,
                DIAG_ENCRYPTED_BLOCK_EXCLUDED,
                {"encrypted": True},
                BlockType.FC,
            ),
            (
                EXCLUSION_RULE_SYSTEM_BLOCK,
                DIAG_SYSTEM_BLOCK_EXCLUDED,
                {},
                BlockType.SFC,
            ),
            (
                EXCLUSION_RULE_SDB_BLOCK,
                DIAG_SDB_BLOCK_EXCLUDED,
                {"sdb": True},
                BlockType.DB,
            ),
            (
                EXCLUSION_RULE_LIBRARY_BLOCK,
                DIAG_LIBRARY_BLOCK_EXCLUDED,
                {"inventory_classification": "third-party library"},
                BlockType.FC,
            ),
            (
                EXCLUSION_RULE_NON_CLASSIC_S7_1200_1500,
                DIAG_S7_1200_1500_EXCLUDED,
                {"cpu_family": "S7-1500"},
                BlockType.FC,
            ),
        )

        for rule_id, diagnostic, properties, block_type in cases:
            with self.subTest(rule_id=rule_id):
                classification = classify_mc7_exclusion(
                    block_type=block_type,
                    properties=properties,
                )

                self.assertIsNotNone(classification)
                self.assertEqual(classification.rule_id, rule_id)
                self.assertEqual(classification.diagnostic, diagnostic)

    def test_reference_names_do_not_drive_exclusion_classification(self):
        payload = _make_block_frame(block_type=BlockType.FC)
        cases = (
            {"source_ref": "ordinary-not-encrypted-frame"},
            {"source_ref": "ordinary not S7-1500"},
            {"transfer_ref": "third-party library transfer name"},
            {"offline_record_ref": "firmware-resident record name"},
        )

        for source_kwargs in cases:
            with self.subTest(source_kwargs=source_kwargs):
                result = blockparse.parse_block_frame(_source(
                    payload,
                    **source_kwargs
                ))

                self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_VALIDATED)
                self.assertIsNone(result.diagnostic)
                self.assertEqual(result.body_ref, b"\x00\x00")

    def test_classifier_does_not_infer_from_negative_source_words(self):
        classification = classify_mc7_exclusion(
            block_type=BlockType.FC,
            properties={"inventory_classification": "ordinary unprotected"},
        )

        self.assertIsNone(classification)

    def test_classifier_ignores_reference_text_tokens(self):
        cases = (
            {"source_ref": "ordinary-not-encrypted-frame"},
            {"source_ref": "ordinary not S7-1500"},
            {"transfer_ref": "third-party library transfer name"},
            {"offline_record_ref": "firmware-resident record name"},
        )

        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                classification = classify_mc7_exclusion(
                    block_type=BlockType.FC,
                    properties={},
                    **kwargs
                )

                self.assertIsNone(classification)

    def test_classifier_preserves_firmware_resident_category(self):
        classification = classify_mc7_exclusion(
            block_type=BlockType.SFC,
            properties={"firmware_resident": True},
        )

        self.assertIsNotNone(classification)
        self.assertEqual(classification.category,
                         EXCLUSION_CATEGORY_FIRMWARE_RESIDENT)
        self.assertEqual(classification.diagnostic, DIAG_SYSTEM_BLOCK_EXCLUDED)

    def test_incomplete_s7comm_payload_stays_non_executable(self):
        complete_payload = _make_block_frame(body=b"\xaa\x55\x00\x00")
        incomplete_payload = complete_payload[:-8]

        result = blockparse.parse_block_frame(_source(
            incomplete_payload,
            source_kind=BLOCK_FRAME_SOURCE_S7COMM_DOWNLOAD,
            transfer_ref="synthetic-transfer",
        ))

        self.assertEqual(result.status, BLOCK_FRAME_VALIDATION_INCOMPLETE)
        self.assertEqual(
            result.diagnostic,
            DIAG_INCOMPLETE_BLOCK_TRANSFER_PAYLOAD,
        )
        self.assertIsNone(result.body_ref)


if __name__ == "__main__":
    unittest.main()
