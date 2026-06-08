# -*- coding: utf-8 -*-
"""Smoke tests for foundational MC7 completion symbols."""

from __future__ import annotations

import unittest

from quacks7.mc7.model import (
    BLOCK_FRAME_SOURCE_LOCAL_FIXTURE,
    BLOCK_FRAME_VALIDATION_VALIDATED,
    DECODE_STATUS_DECODED,
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
    MC7_CLASSIC_EXCLUDED_BLOCK_TYPES,
    MC7_CLASSIC_EXCLUDED_TARGET_FAMILIES,
    MC7_CLASSIC_ORDINARY_BLOCK_TYPES,
    MC7_CLASSIC_TARGET_FAMILIES,
    OPERAND_CLASS_MEMORY,
    STATE_EFFECT_ACCUMULATOR,
    STATE_EFFECT_MEMORY,
    BlockFrameSource,
    BlockFrameSourceKind,
    BlockFrameValidation,
    BlockType,
    InstructionDecodeResult,
)
from quacks7.mc7.reject_log import (
    DIAG_ENCRYPTED_BLOCK_EXCLUDED,
    DIAG_INCOMPLETE_BLOCK_TRANSFER_PAYLOAD,
    DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
    MC7_DIAGNOSTIC_CATEGORIES,
    MC7_EXCLUSION_DIAGNOSTIC_CATEGORIES,
)


class TestMc7CompletionSmoke(unittest.TestCase):
    """Focused import and instantiation checks for completion foundations."""

    def test_scope_and_diagnostic_symbols_import(self):
        self.assertIn("S7-400", MC7_CLASSIC_TARGET_FAMILIES)
        self.assertIn(BlockType.FC, MC7_CLASSIC_ORDINARY_BLOCK_TYPES)
        self.assertIn(BlockType.SFC, MC7_CLASSIC_EXCLUDED_BLOCK_TYPES)
        self.assertIn("S7-1500", MC7_CLASSIC_EXCLUDED_TARGET_FAMILIES)
        self.assertIn(
            DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
            MC7_DIAGNOSTIC_CATEGORIES,
        )
        self.assertIn(
            DIAG_INCOMPLETE_BLOCK_TRANSFER_PAYLOAD,
            MC7_DIAGNOSTIC_CATEGORIES,
        )
        self.assertIn(
            DIAG_ENCRYPTED_BLOCK_EXCLUDED,
            MC7_EXCLUSION_DIAGNOSTIC_CATEGORIES,
        )

    def test_block_frame_models_instantiate(self):
        source = BlockFrameSource(
            source_kind=BLOCK_FRAME_SOURCE_LOCAL_FIXTURE,
            source_ref="completion-smoke",
            payload_ref=b"\x00\x01",
        )
        validation = BlockFrameValidation(
            status=BLOCK_FRAME_VALIDATION_VALIDATED,
            block_type=BlockType.FC,
            block_number=1,
            language_marker=1,
            properties={"source_kind": BlockFrameSourceKind.LOCAL_FIXTURE.value},
            version=1,
            declared_block_length=2,
            declared_body_length=2,
            observed_body_length=2,
            local_data_size=0,
            body_ref=source.payload_ref,
            footer_metadata={"fixture": "smoke"},
            diagnostic=None,
        )

        self.assertEqual(source.source_kind, BlockFrameSourceKind.LOCAL_FIXTURE)
        self.assertEqual(validation.status, BLOCK_FRAME_VALIDATION_VALIDATED)
        self.assertEqual(validation.body_ref, b"\x00\x01")
        self.assertEqual(validation.properties["source_kind"], "local_fixture")

    def test_instruction_decode_result_instantiates(self):
        result = InstructionDecodeResult(
            block_id=("FC", 1),
            byte_offset=0,
            instruction_length=2,
            instruction_family=INSTRUCTION_FAMILY_LOAD_TRANSFER,
            operand_class=OPERAND_CLASS_MEMORY,
            normalized_operands={"area": "M", "byte": 0},
            state_effects=(STATE_EFFECT_ACCUMULATOR, STATE_EFFECT_MEMORY),
            decode_status=DECODE_STATUS_DECODED,
        )

        self.assertEqual(result.block_id, ("FC", 1))
        self.assertEqual(result.instruction_length, 2)
        self.assertEqual(result.normalized_operands["area"], "M")
        self.assertEqual(
            result.state_effects,
            (STATE_EFFECT_ACCUMULATOR, STATE_EFFECT_MEMORY),
        )
        self.assertEqual(result.decode_status, DECODE_STATUS_DECODED)


if __name__ == "__main__":
    unittest.main()
