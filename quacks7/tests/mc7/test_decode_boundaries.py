# -*- coding: utf-8 -*-
"""
Boundary-focused MC7 decode tests using synthetic public-safe byte streams.
"""

import unittest

from quacks7.mc7.disasm import disassemble_mc7
from quacks7.mc7.reject_log import (
    DIAG_BOUNDARY_CLASSIFICATION,
    DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
)


class DecodeBoundaryAssertions:
    def assert_offsets_and_raw_lengths(self, data, insns, start_offset=0):
        expected_offset = start_offset
        for insn in insns:
            self.assertEqual(insn.offset, expected_offset)
            self.assertIn(len(insn.raw), (2, 4, 6))
            expected_offset += len(insn.raw)
        self.assertEqual(expected_offset, start_offset + len(data))

    def assert_has_diagnostic(self, insns, diagnostic):
        comments = [insn.comment for insn in insns if insn.comment]
        self.assertTrue(
            any(diagnostic in comment for comment in comments),
            "missing diagnostic %r in comments %r" % (diagnostic, comments),
        )


class TestInstructionBoundaries(DecodeBoundaryAssertions, unittest.TestCase):
    def test_mixed_instruction_widths_have_monotonic_offsets_and_lengths(self):
        data = bytes([
            0x38, 0x00, 0x12, 0x34, 0x56, 0x78,  # 6-byte literal
            0x7E, 0x42, 0x10, 0x80,              # 4-byte extended EW 128
            0x00, 0x2A,                          # 2-byte BLD
        ])

        insns = disassemble_mc7(data, start_offset=0x0200)

        self.assert_offsets_and_raw_lengths(data, insns, start_offset=0x0200)
        self.assertEqual([len(insn.raw) for insn in insns], [6, 4, 2])
        self.assertEqual([insn.offset for insn in insns], [0x0200, 0x0206, 0x020A])

    def test_truncated_extended_operand_reports_diagnostic_without_partial_instruction(self):
        data = bytes([
            0x7E, 0x42, 0x10,  # truncated 4-byte extended word operand
        ])

        insns = disassemble_mc7(data)

        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].offset, 0)
        self.assertEqual(insns[0].raw, data)
        self.assert_has_diagnostic(insns, DIAG_UNSUPPORTED_INSTRUCTION_ENCODING)

    def test_branch_target_inside_instruction_reports_boundary_diagnostic(self):
        data = bytes([
            0x00, 0x00,              # NOP 0 at 0
            0x70, 0x03, 0x00, 0x01,  # SPB target byte offset 4
            0x00, 0x00,              # NOP 0 at 6
        ])

        insns = disassemble_mc7(data)

        self.assert_offsets_and_raw_lengths(data, insns)
        self.assertEqual([insn.offset for insn in insns], [0, 2, 6])
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("SPB", "$0004"))
        self.assert_has_diagnostic(insns, DIAG_BOUNDARY_CLASSIFICATION)


class TestOperandThresholds(DecodeBoundaryAssertions, unittest.TestCase):
    def test_short_and_extended_memory_thresholds_are_distinct(self):
        data = bytes([
            0x80, 0xFF,              # short M 255.0
            0x79, 0x40, 0x38, 0x00,  # extended M 256.0
        ])

        insns = disassemble_mc7(data)

        self.assert_offsets_and_raw_lengths(data, insns)
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("U", "M 255.0"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("U", "M 256.0"))
        self.assertEqual([len(insn.raw) for insn in insns], [2, 4])

    def test_short_iq_selector_boundary_and_extended_address_threshold(self):
        data = bytes([
            0x4A, 0x7F,              # short EB 127
            0x4A, 0x80,              # short AB 0, not EB 128
            0x7E, 0x42, 0x10, 0x80,  # extended EW 128
            0x7E, 0x43, 0x20, 0x80,  # extended AW 128
        ])

        insns = disassemble_mc7(data)

        self.assert_offsets_and_raw_lengths(data, insns)
        self.assertEqual(
            [(insn.mnemonic, insn.operand) for insn in insns],
            [("L", "EB 127"), ("L", "AB 0"), ("L", "EW 128"), ("T", "AW 128")],
        )
        self.assertEqual([len(insn.raw) for insn in insns], [2, 2, 4, 4])


if __name__ == "__main__":
    unittest.main()
