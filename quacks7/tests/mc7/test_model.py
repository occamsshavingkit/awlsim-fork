# -*- coding: utf-8 -*-
"""Unit tests for quacks7.mc7.model data classes."""

from __future__ import annotations

import unittest

from quacks7.mc7.model import (
    BlockBody,
    BlockContainer,
    BlockHeader,
    BlockType,
    InterfaceSection,
    ParsedBlock,
    S7Project,
    SymbolEntry,
    SymbolTable,
)


class TestBlockType(unittest.TestCase):
    """Tests for BlockType enum."""

    def test_known_values(self):
        self.assertEqual(BlockType.UDT, 0)
        self.assertEqual(BlockType.OB, 8)
        self.assertEqual(BlockType.DB, 10)
        self.assertEqual(BlockType.FC, 12)
        self.assertEqual(BlockType.SFC, 13)
        self.assertEqual(BlockType.FB, 14)
        self.assertEqual(BlockType.SFB, 15)
        self.assertEqual(BlockType.VAT, 27)

    def test_label_known(self):
        self.assertEqual(BlockType.label(8), "OB")
        self.assertEqual(BlockType.label(14), "FB")
        self.assertEqual(BlockType.label(12), "FC")

    def test_label_unknown(self):
        self.assertEqual(BlockType.label(99), "UNK_99")


class TestBlockHeader(unittest.TestCase):
    """Tests for BlockHeader."""

    def test_init_and_repr(self):
        h = BlockHeader(
            block_type=BlockType.FB,
            block_number=42,
            mc7_length=128,
            ssb_length=24,
        )
        self.assertEqual(h.block_type, BlockType.FB)
        self.assertEqual(h.block_number, 42)
        self.assertEqual(h.mc7_length, 128)
        self.assertIn("FB42", repr(h))

    def test_defaults_none(self):
        h = BlockHeader()
        self.assertIsNone(h.block_type)
        self.assertIsNone(h.block_number)


class TestBlockBody(unittest.TestCase):
    """Tests for BlockBody."""

    def test_len(self):
        body = BlockBody(b"\x01\x02\x03\x04")
        self.assertEqual(len(body), 4)

    def test_empty(self):
        body = BlockBody(b"")
        self.assertEqual(len(body), 0)

    def test_repr(self):
        body = BlockBody(b"\xAA" * 100)
        self.assertIn("100B", repr(body))


class TestInterfaceSection(unittest.TestCase):
    """Tests for InterfaceSection."""

    def test_raw_and_local_data(self):
        iface = InterfaceSection(b"\x00\x01\x02", local_data_len=20)
        self.assertEqual(iface.raw, b"\x00\x01\x02")
        self.assertEqual(iface.local_data_len, 20)


class TestParsedBlock(unittest.TestCase):
    """Tests for ParsedBlock."""

    def test_properties(self):
        h = BlockHeader(block_type=BlockType.OB, block_number=1)
        b = BlockBody(b"\xfe\x0d")
        blk = ParsedBlock(header=h, body=b)
        self.assertEqual(blk.block_type, BlockType.OB)
        self.assertEqual(blk.block_number, 1)
        self.assertIn("OB1", repr(blk))

    def test_optional_fields(self):
        h = BlockHeader(block_type=BlockType.DB, block_number=100)
        b = BlockBody(b"\x00" * 50)
        blk = ParsedBlock(header=h, body=b, source_text=b"VAR_INPUT\r\n")
        self.assertIsNotNone(blk.source_text)
        self.assertIsNone(blk.interface)
        self.assertIsNone(blk.comment_raw)


class TestBlockContainer(unittest.TestCase):
    """Tests for BlockContainer."""

    def test_block_counts(self):
        blocks = [
            ParsedBlock(
                BlockHeader(block_type=BlockType.FB, block_number=1),
                BlockBody(b"\x01"),
            ),
            ParsedBlock(
                BlockHeader(block_type=BlockType.FB, block_number=2),
                BlockBody(b"\x02"),
            ),
            ParsedBlock(
                BlockHeader(block_type=BlockType.FC, block_number=1),
                BlockBody(b"\x03"),
            ),
        ]
        c = BlockContainer("0000000d", "Test", blocks)
        counts = c.block_counts
        self.assertEqual(counts["FB"], 2)
        self.assertEqual(counts["FC"], 1)

    def test_empty_container(self):
        c = BlockContainer("00000001")
        self.assertEqual(len(c.blocks), 0)
        self.assertEqual(c.block_counts, {})


class TestSymbolTable(unittest.TestCase):
    """Tests for SymbolTable and SymbolEntry."""

    def test_lookup(self):
        entries = [
            SymbolEntry(name="Motor1", operand="Q    0.0", data_type="BOOL"),
            SymbolEntry(name="Temp1", operand="MW  100", data_type="INT"),
        ]
        st = SymbolTable("12345", entries)
        found = st.lookup_by_name("Motor1")
        self.assertIsNotNone(found)
        self.assertEqual(found.operand, "Q    0.0")

        not_found = st.lookup_by_name("Nonexistent")
        self.assertIsNone(not_found)


class TestS7Project(unittest.TestCase):
    """Tests for S7Project."""

    def test_all_blocks_and_counts(self):
        proj = S7Project("/fake/path")
        proj.containers = [
            BlockContainer("c1", blocks=[
                ParsedBlock(BlockHeader(block_type=BlockType.OB, block_number=1), BlockBody(b"\x01")),
                ParsedBlock(BlockHeader(block_type=BlockType.FB, block_number=1), BlockBody(b"\x02")),
            ]),
            BlockContainer("c2", blocks=[
                ParsedBlock(BlockHeader(block_type=BlockType.OB, block_number=35), BlockBody(b"\x03")),
            ]),
        ]
        self.assertEqual(len(proj.all_blocks), 3)
        self.assertEqual(proj.block_counts, {"OB": 2, "FB": 1})


if __name__ == "__main__":
    unittest.main()
