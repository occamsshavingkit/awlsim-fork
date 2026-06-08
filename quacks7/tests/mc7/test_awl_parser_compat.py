# -*- coding: utf-8 -*-
"""
Integration tests: verify MC7 disassembler output parses in awlsim.

These tests create synthetic MC7 byte sequences, disassemble them via
our MC7 disassembler, wrap the result in proper AWL block structure, and
pass it through awlsim's AwlParser. If the parser raises, the test fails.

This exercises Phase 5 criterion 1: "awlsim parser accepts every .awl
file without syntax errors."
"""

import unittest

from quacks7.mc7.disasm import disassemble_mc7, assign_labels, extract_mc7_from_mc5
from quacks7.mc7.awl_writer import block_to_awl
from quacks7.mc7.model import (
    BlockType, BlockHeader, BlockBody, InterfaceSection, ParsedBlock,
)

try:
    from awlsim.awlcompiler.tokenizer import AwlParser
    HAS_PARSER = True
except ImportError:
    HAS_PARSER = False


def _make_block(block_type, block_number, mc7_bytes, local_data_len=20):
    """Build a minimal ParsedBlock with given MC7 body."""
    header = BlockHeader(
        block_type=block_type,
        block_number=block_number,
        mc7_length=len(mc7_bytes),
        local_data_len=local_data_len,
    )
    body = BlockBody(bytes(mc7_bytes))
    return ParsedBlock(header=header, body=body)


def _parse_awl(awl_text):
    """Run awlsim's parser on AWL text. Raises on error."""
    parser = AwlParser()
    parser.parseText(awl_text)
    return parser.getParseTree()


def _parse_and_build_awl(awl_text):
    """Run awlsim parse+build on AWL text. Raises on error."""
    from awlsim.core.main import AwlSim

    parser = AwlParser()
    parser.parseText(awl_text)
    parse_tree = parser.getParseTree()
    sim = AwlSim()
    sim.reset()
    sim.load(parse_tree)
    sim.build()


@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestOBParseCompat(unittest.TestCase):
    """OB blocks parse in awlsim."""

    def test_ob1_nop(self):
        """OB1 with just NOP 0 + BE."""
        block = _make_block(BlockType.OB, 1, [0x00, 0x00, 0x65, 0x00])
        awl = block_to_awl(block, prefer_source=False)
        self.assertIn("ORGANIZATION_BLOCK", awl)
        _parse_awl(awl)

    def test_ob1_bit_logic(self):
        """OB1 with U M 0.0 / = M 1.0 / BE."""
        block = _make_block(BlockType.OB, 1, [
            0x80, 0x00,  # U M 0.0
            0x98, 0x01,  # = M 1.0
            0x65, 0x00,  # BE
        ])
        awl = block_to_awl(block, prefer_source=False)
        _parse_awl(awl)

    def test_ob35_timer(self):
        """OB35 with timer operation."""
        block = _make_block(BlockType.OB, 35, [
            0x34, 0x05,  # SI T 5
            0x65, 0x00,  # BE
        ])
        awl = block_to_awl(block, prefer_source=False)
        _parse_awl(awl)


@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestFCParseCompat(unittest.TestCase):
    """FC blocks parse in awlsim."""

    def test_fc1_simple(self):
        """FC1 with load/transfer + BE."""
        block = _make_block(BlockType.FC, 1, [
            0x0A, 0x0A,  # L MB 10
            0x0B, 0x14,  # T MB 20
            0x65, 0x00,  # BE
        ], local_data_len=0)
        awl = block_to_awl(block, prefer_source=False)
        self.assertIn("FUNCTION", awl)
        _parse_awl(awl)

    def test_fc_math(self):
        """FC with arithmetic and comparison."""
        block = _make_block(BlockType.FC, 10, [
            0x30, 0x03, 0x00, 0x64,  # L 100
            0x30, 0x03, 0x00, 0x0A,  # L 10
            0x60, 0x00,              # +I
            0x65, 0x00,              # BE
        ], local_data_len=0)
        awl = block_to_awl(block, prefer_source=False)
        _parse_awl(awl)

    def test_fc_vw_timer_store_builds(self):
        """FC with T VW stores in V-area build and parse successfully."""
        awl = """FUNCTION FC 77 : VOID
BEGIN
\tT\tVW 20
\tBE
END_FUNCTION
"""
        _parse_and_build_awl(awl)


@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestFBParseCompat(unittest.TestCase):
    """FB blocks parse in awlsim."""

    def test_fb1_minimal(self):
        """FB1 with just BE."""
        block = _make_block(BlockType.FB, 1, [0x65, 0x00])
        awl = block_to_awl(block, prefer_source=False)
        self.assertIn("FUNCTION_BLOCK", awl)
        _parse_awl(awl)


@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestJumpLabelCompat(unittest.TestCase):
    """Jump instructions with labels parse in awlsim."""

    def test_conditional_jump(self):
        """OB1 with SPB (conditional jump) and label."""
        block = _make_block(BlockType.OB, 1, [
            0x80, 0x00,              # U M 0.0
            0x70, 0x03, 0x00, 0x0A,  # SPB to offset 10
            0x98, 0x01,              # = M 1.0
            0x80, 0x02,              # U M 2.0  (offset 8)
            0x98, 0x03,              # = M 3.0  (offset 10 - target)
            0x65, 0x00,              # BE
        ])
        awl = block_to_awl(block, prefer_source=False)
        _parse_awl(awl)


@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestPeripheralCompat(unittest.TestCase):
    """Peripheral I/O instructions parse in awlsim."""

    def test_l_pew(self):
        """FC with L PEW 256."""
        block = _make_block(BlockType.FC, 50, [
            0x0E, 0x00,  # L PEW 0
            0x0B, 0x10,  # T MB 16
            0x65, 0x00,  # BE
        ], local_data_len=0)
        awl = block_to_awl(block, prefer_source=False)
        _parse_awl(awl)

    def test_area_code_zero_bit_ops_parse(self):
        """Area-code 0 bit ops use process-image E/A fallback syntax."""
        block = _make_block(BlockType.FC, 51, [
            0x79, 0x01, 0x00, 0x05,  # U area-code 0 bit
            0x79, 0x09, 0x00, 0x06,  # = area-code 0 bit
            0x65, 0x00,              # BE
        ], local_data_len=0)
        awl = block_to_awl(block, prefer_source=False)
        self.assertNotIn("PE ", awl)
        self.assertNotIn("PA ", awl)
        _parse_awl(awl)

@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestConversionCompat(unittest.TestCase):
    """Conversion and extended ops parse in awlsim."""

    def test_bti_itd(self):
        """FC with BTI + ITD conversion chain."""
        block = _make_block(BlockType.FC, 99, [
            0x68, 0x28,  # BTI
            0x68, 0x22,  # ITD
            0x65, 0x00,  # BE
        ], local_data_len=0)
        awl = block_to_awl(block, prefer_source=False)
        _parse_awl(awl)

    def test_caw_alias_emits_german_taw_for_awlsim(self):
        """CAW disassembly is emitted as awlsim-compatible German TAW."""
        block = _make_block(BlockType.FC, 98, [
            0x68, 0x3C,  # TAW/CAW
            0x65, 0x00,  # BE
        ], local_data_len=0)
        awl = block_to_awl(block, prefer_source=False, body_is_mc7=True)

        self.assertIn("\tTAW", awl)
        self.assertNotIn("\tCAW", awl)
        _parse_and_build_awl(awl)


@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestStatusWordCompat(unittest.TestCase):
    """Status-word logic output parses and builds in awlsim."""

    def test_ff_e0_br_status_bit_emits_bie_for_german_u(self):
        """MC7 FF E0 is U BIE in awlsim-compatible German AWL."""
        block = _make_block(BlockType.FC, 61, [
            0xFF, 0xE0,  # U BIE (English STL spelling would be A BR)
            0x65, 0x00,  # BE
        ], local_data_len=0)
        awl = block_to_awl(block, prefer_source=False, body_is_mc7=True)

        self.assertIn("\tU\tBIE", awl)
        self.assertNotIn("\tU\tBR", awl)
        _parse_and_build_awl(awl)


@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestBlockCallCompat(unittest.TestCase):
    """Block call instructions parse in awlsim."""

    def test_uc_fc(self):
        """OB1 with UC FC 10."""
        block = _make_block(BlockType.OB, 1, [
            0x3D, 0x0A,  # UC FC 10
            0x65, 0x00,  # BE
        ])
        awl = block_to_awl(block, prefer_source=False)
        _parse_awl(awl)

    def test_auf_db(self):
        """FC with AUF DB 100."""
        block = _make_block(BlockType.FC, 20, [
            0x20, 0x00, 0x00, 0x64,  # AUF DB 100
            0x65, 0x00,              # BE
        ], local_data_len=0)
        awl = block_to_awl(block, prefer_source=False)
        _parse_awl(awl)

    def test_indirect_db_open_uses_german_mnemonic_for_awlsim(self):
        """FC with memory-indirect DB open builds under awlsim."""
        block = _make_block(BlockType.FC, 21, [
            0xFB, 0x68, 0x00, 0x0A,  # AUF DB [LW 10]
            0x65, 0x00,              # BE
        ], local_data_len=20)
        awl = block_to_awl(block, prefer_source=False, body_is_mc7=True)

        self.assertIn("\tAUF\tDB [LW 10]", awl)
        self.assertNotIn("\tOPN\t", awl)
        _parse_and_build_awl(awl)

@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestBlockTitleCompat(unittest.TestCase):
    """Blocks with TITLE = lines parse in awlsim."""

    def _make_mc5_body(self, title, mc7_bytes):
        """Build an MC5 body with title header + MC7 bytes."""
        title_bytes = title.encode("latin-1") + b"\x00"
        mc7_offset = 4 + len(title_bytes)
        header = bytes([0x06, 0x00])
        header += (mc7_offset).to_bytes(2, "big")
        return header + title_bytes + bytes(mc7_bytes)

    def test_ob1_with_title(self):
        """OB1 with TITLE = parses."""
        mc5 = self._make_mc5_body("Main Program", [0x00, 0x00, 0x65, 0x00])
        header = BlockHeader(
            block_type=BlockType.OB, block_number=1,
            mc7_length=4, local_data_len=20,
        )
        block = ParsedBlock(header=header, body=BlockBody(mc5))
        awl = block_to_awl(block, prefer_source=False)
        self.assertIn("TITLE = Main Program", awl)
        _parse_awl(awl)

    def test_fc_with_title(self):
        """FC with TITLE = parses."""
        mc5 = self._make_mc5_body("Reset All", [0x65, 0x00])
        header = BlockHeader(
            block_type=BlockType.FC, block_number=5,
            mc7_length=2, local_data_len=0,
        )
        block = ParsedBlock(header=header, body=BlockBody(mc5))
        awl = block_to_awl(block, prefer_source=False)
        self.assertIn("TITLE = Reset All", awl)
        _parse_awl(awl)


@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestUDTStructCompat(unittest.TestCase):
    """UDT blocks emit STRUCT/END_STRUCT and parse in awlsim."""

    def test_udt_with_ssb_interface(self):
        """UDT with SSB interface uses STRUCT, not VAR_INPUT."""
        from quacks7.mc7.ssb_decode import SSBSection, SSBVariable, format_ssb_as_awl

        # Simulate what format_ssb_as_awl produces for a UDT
        sections = [SSBSection("VAR_INPUT", [
            SSBVariable("field1", "BYTE", 0, 0),
            SSBVariable("field2", "WORD", 1, 0),
        ])]
        result = format_ssb_as_awl(sections, block_type=0)  # 0 = UDT
        self.assertIn("STRUCT", result)
        self.assertNotIn("VAR_INPUT", result)
        self.assertIn("END_STRUCT", result)

        # Full block parse
        header = BlockHeader(
            block_type=BlockType.UDT, block_number=99,
            mc7_length=0, local_data_len=0,
        )
        block = ParsedBlock(header=header, body=None)
        # Manually build the AWL with the STRUCT section
        awl_text = f"TYPE UDT 99\r\n{result}\r\nEND_TYPE"
        _parse_awl(awl_text)

    def test_sfb_sfb_blocks_skipped(self):
        """SFC/SFB blocks produce empty AWL (not user code)."""
        for bt in (BlockType.SFC, BlockType.SFB):
            header = BlockHeader(
                block_type=bt, block_number=1,
                mc7_length=0, local_data_len=0,
            )
            block = ParsedBlock(header=header, body=None)
            awl = block_to_awl(block, prefer_source=False)
            self.assertEqual(awl, "", f"{bt.name} should produce empty AWL")


@unittest.skipUnless(HAS_PARSER, "awlsim parser not available")
class TestDBStructCompat(unittest.TestCase):
    """DB declarations use awlsim-compatible storage types."""

    def test_db_any_storage_emits_byte_array(self):
        """DB ANY fields are represented as their 10-byte storage layout."""
        from quacks7.mc7.ssb_decode import SSBSection, SSBVariable, format_ssb_as_awl

        struct_text = format_ssb_as_awl(
            [SSBSection("VAR", [SSBVariable("field", "ANY", 0, 0)])],
            block_type=10,
        )
        awl_text = (
            "DATA_BLOCK DB 77\r\n"
            f"{struct_text}\r\n"
            "BEGIN\r\n"
            "END_DATA_BLOCK"
        )

        self.assertIn("ARRAY[0..9] OF BYTE", awl_text)
        self.assertNotIn(" : ANY;", awl_text)
        _parse_and_build_awl(awl_text)


if __name__ == "__main__":
    unittest.main()
