# -*- coding: utf-8 -*-
"""
Unit tests for quacks7.mc7.blockparse -- dBASE reader and block parser.

Uses synthetic dBASE III + memo files to test parsing logic without
requiring access to the proprietary Siemens corpus.
"""

from __future__ import annotations

import os
import struct
import tempfile
import unittest

from quacks7.mc7.blockparse import (
    DBaseReader,
    LiveCodeLoadMemoryDecodeError,
    LiveDbLoadMemoryDecodeError,
    decode_live_code_load_memory,
    decode_live_db_load_memory,
    read_baustein_catalog,
    read_subblk_records,
    parse_container_blocks,
    serialize_subblk_sections,
)
from quacks7.mc7.model import BlockType


# ---------------------------------------------------------------------------
# Helpers to synthesize dBASE III files
# ---------------------------------------------------------------------------

def _make_dbf(fields, records):
    """
    Build a minimal dBASE III .DBF file in memory.

    Args:
        fields: list of (name: str, type: str, length: int)
        records: list of list-of-bytes (one per record, field values)

    Returns:
        bytes -- the complete .DBF file content
    """
    # Calculate sizes
    record_length = 1  # deletion flag
    for _name, _ftype, flen in fields:
        record_length += flen
    header_length = 32 + (len(fields) * 32) + 1  # +1 for 0x0D terminator

    # Header
    hdr = bytearray(32)
    hdr[0] = 0x8B  # version: dBASE IV w/ memo
    hdr[1], hdr[2], hdr[3] = 26, 1, 15  # date
    struct.pack_into("<I", hdr, 4, len(records))
    struct.pack_into("<H", hdr, 8, header_length)
    struct.pack_into("<H", hdr, 10, record_length)

    # Field descriptors
    field_descs = bytearray()
    for name, ftype, flen in fields:
        fd = bytearray(32)
        name_bytes = name.encode("ascii")[:11]
        fd[: len(name_bytes)] = name_bytes
        fd[11] = ord(ftype)
        fd[16] = flen
        field_descs += fd

    # Terminator
    field_descs += b"\x0d"

    # Records
    rec_data = bytearray()
    for rec_values in records:
        rec_data += b" "  # not deleted
        for val in rec_values:
            rec_data += val

    return bytes(hdr + field_descs + rec_data)


def _make_dbt(block_size, memo_blocks):
    """
    Build a minimal dBASE IV .DBT (memo) file in memory.

    Args:
        block_size: memo block size (typically 512)
        memo_blocks: dict of {logical_id: bytes} -- raw data for each memo

    Returns:
        (bytes, dict) -- the complete .DBT file content + a mapping of
        logical_id -> physical_block_offset (the pointer value to use in
        the .DBF memo field to reference this data).
    """
    # Calculate how many physical blocks each memo occupies
    next_free = 1
    block_offsets = {}
    for bn in sorted(memo_blocks.keys()):
        block_offsets[bn] = next_free
        data = memo_blocks[bn]
        # 8-byte header + data, rounded up to block_size
        total = 8 + len(data)
        num_blocks = (total + block_size - 1) // block_size
        next_free += num_blocks

    hdr = bytearray(block_size)
    struct.pack_into("<I", hdr, 0, next_free)
    # Identifier at offset 8
    hdr[8:14] = b"SUBBLK"
    struct.pack_into("<H", hdr, 20, block_size)

    # Build the file
    result = bytearray(hdr)
    # Pad to correct size, then write each memo
    result.extend(b"\x00" * (next_free * block_size - len(result)))

    for bn, data in sorted(memo_blocks.items()):
        offset = block_offsets[bn] * block_size
        # Memo header: type (LE) + length (LE)
        memo_hdr = struct.pack("<II", 0x0008FFFF, len(data))
        result[offset : offset + 8] = memo_hdr
        result[offset + 8 : offset + 8 + len(data)] = data

    return bytes(result), block_offsets


def _pad(s: str, length: int) -> bytes:
    """Pad a string to fixed length with spaces (dBASE field format)."""
    return s.encode("latin-1").ljust(length)[:length]


def _live_db_payload(block_number=999, data=b"\xa5\x5a",
                     interface=b"\x5a\x00\x05\xe7\x03\x05\x00\x01"
                               b"\x00\x11\x04\x01\x02\x0c",
                     load_memory_length=88):
    raw = bytearray(load_memory_length)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = BlockType.DB
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_memory_length)
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", len(data))
    data_start = 36 + len(interface)
    raw[36:data_start] = interface
    raw[data_start:data_start + len(data)] = data
    return bytes(raw)


def _live_code_payload(block_type=BlockType.FB, block_number=101,
                       mc7=b"\x00\x00\x00\x35\x03\xa0\x79\x59",
                       interface=b"\x04\x01\x00\x11\x04\x01",
                       extra=b"", load_memory_length=None):
    if load_memory_length is None:
        load_memory_length = (
            36 + len(mc7) + len(extra) + len(interface) + 36)
    raw = bytearray(load_memory_length)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = int(block_type)
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_memory_length)
    raw[28:30] = struct.pack(">H", len(interface))
    raw[30:32] = struct.pack(">H", len(extra))
    raw[32:36] = struct.pack(">I", len(mc7))
    suffix_start = 36 + len(mc7)
    raw[36:suffix_start] = mc7
    raw[suffix_start:suffix_start + len(extra)] = extra
    raw[suffix_start + len(extra):
        suffix_start + len(extra) + len(interface)] = interface
    return bytes(raw)


DB110_RETAINED_LOAD_MEMORY = bytes.fromhex(
    "70700101050a006e000000500000000001e747f73c6301d57f103c6300080000"
    "000000000a0a0000000000000000000000000000000000000000000000000000"
    "00000000010001c30000000000000000")


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestDBaseReader(unittest.TestCase):
    """Tests for the low-level dBASE III reader."""

    def test_read_simple_dbf(self):
        fields = [
            ("NAME", "C", 10),
            ("VALUE", "N", 5),
        ]
        records = [
            [_pad("Hello", 10), _pad("42", 5)],
            [_pad("World", 10), _pad("99", 5)],
        ]
        dbf_bytes = _make_dbf(fields, records)

        with tempfile.NamedTemporaryFile(suffix=".DBF", delete=False) as f:
            f.write(dbf_bytes)
            dbf_path = f.name

        try:
            reader = DBaseReader(dbf_path)
            self.assertEqual(reader.num_records, 2)
            self.assertEqual(len(reader.fields), 2)
            self.assertEqual(reader.fields[0].name, "NAME")

            rows = reader.read_records()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["NAME"].strip(), "Hello")
            self.assertEqual(rows[1]["VALUE"].strip(), "99")
        finally:
            os.unlink(dbf_path)

    def test_read_memo(self):
        block_size = 512
        test_data = b"\xFE\x0D\x7E\x67\x00\x12" * 10  # fake MC7 bytes
        dbt_bytes, offsets = _make_dbt(block_size, {1: test_data})
        mc5_ptr = str(offsets[1])

        with tempfile.NamedTemporaryFile(suffix=".DBT", delete=False) as f:
            f.write(dbt_bytes)
            dbt_path = f.name

        # Need a dummy DBF too
        fields = [("MC5CODE", "M", 10)]
        records = [[_pad(mc5_ptr, 10)]]  # memo pointer = physical block
        dbf_bytes = _make_dbf(fields, records)

        with tempfile.NamedTemporaryFile(suffix=".DBF", delete=False) as f:
            f.write(dbf_bytes)
            dbf_path = f.name

        try:
            reader = DBaseReader(dbf_path, dbt_path)
            memo_data = reader.read_memo(mc5_ptr.rjust(10))
            self.assertEqual(memo_data, test_data)

            # Empty/zero pointers return None
            self.assertIsNone(reader.read_memo(""))
            self.assertIsNone(reader.read_memo("         0"))
            self.assertIsNone(reader.read_memo("  "))
        finally:
            os.unlink(dbf_path)
            os.unlink(dbt_path)


class TestParseContainerBlocks(unittest.TestCase):
    """Tests for parse_container_blocks with synthetic container data."""

    def _create_test_container(self, tmpdir):
        """
        Create a synthetic container directory with BAUSTEIN + SUBBLK files.

        Creates one FB (type 14) block with number 100.
        """
        # BAUSTEIN.DBF -- block catalog
        bau_fields = [
            ("ID", "N", 11),
            ("TYP", "C", 5),
            ("NUMMER", "C", 5),
            ("ATTRIBS", "C", 40),
            ("LINKS", "N", 11),
            ("UDA", "M", 10),
            ("SUBBLOCKS", "M", 10),
        ]
        bau_records = [
            [
                _pad("1", 11),     # ID
                _pad("00014", 5),  # TYP = 14 = FB
                _pad("00100", 5),  # NUMMER
                _pad("", 40),      # ATTRIBS
                _pad("0", 11),     # LINKS
                _pad("0", 10),     # UDA memo ptr
                _pad("0", 10),     # SUBBLOCKS memo ptr
            ],
        ]
        bau_dbf = _make_dbf(bau_fields, bau_records)

        with open(os.path.join(tmpdir, "BAUSTEIN.DBF"), "wb") as f:
            f.write(bau_dbf)
        bau_dbt, _ = _make_dbt(512, {})
        with open(os.path.join(tmpdir, "BAUSTEIN.DBT"), "wb") as f:
            f.write(bau_dbt)

        # SUBBLK.DBF -- per-section data
        mc7_body = bytes(range(256)) * 2  # 512 bytes of fake MC7
        ssb_data = b"\x00\x01\x02\x03" * 8  # 32 bytes of fake SSB

        subblk_fields = [
            ("OBJECTID", "N", 11),
            ("BLKLANG", "C", 5),
            ("SUBBLKTYP", "C", 5),
            ("BLKNUMBER", "C", 5),
            ("ATTRIBUTE", "N", 3),
            ("AGRESERVED", "N", 3),
            ("BLKTOTLEN", "N", 11),
            ("MC5LEN", "N", 11),
            ("SSBLEN", "N", 11),
            ("ADDLEN", "N", 11),
            ("LOCDATALEN", "N", 5),
            ("TIMESTAMP1", "C", 6),
            ("TIMESTAMP2", "C", 6),
            ("PASSWORD", "N", 11),
            ("USERNAME", "C", 8),
            ("BLOCKFNAME", "C", 8),
            ("BLOCKNAME", "C", 8),
            ("VERSION", "N", 3),
            ("RESERVED1", "N", 3),
            ("CHECKSUM", "N", 5),
            ("CPUTYPE", "N", 11),
            ("RESERVED2", "N", 11),
            ("MC5CODE", "M", 10),
            ("SSBPART", "M", 10),
            ("ADDINFO", "M", 10),
        ]
        subblk_records = [
            [
                _pad("100", 11),       # OBJECTID
                _pad("00001", 5),      # BLKLANG = 1 (STL)
                _pad("00014", 5),      # SUBBLKTYP
                _pad("00100", 5),      # BLKNUMBER
                _pad("0", 3),          # ATTRIBUTE
                _pad("0", 3),          # AGRESERVED
                _pad("544", 11),       # BLKTOTLEN
                _pad("512", 11),       # MC5LEN
                _pad("32", 11),        # SSBLEN
                _pad("0", 11),         # ADDLEN
                _pad("20", 5),         # LOCDATALEN
                _pad("\x03\x26\x01\x15\x00\x00", 6),  # TIMESTAMP1
                _pad("\x03\x26\x01\x15\x00\x00", 6),  # TIMESTAMP2
                _pad("0", 11),         # PASSWORD
                _pad("", 8),           # USERNAME
                _pad("", 8),           # BLOCKFNAME
                _pad("", 8),           # BLOCKNAME
                _pad("0", 3),          # VERSION
                _pad("0", 3),          # RESERVED1
                _pad("0", 5),          # CHECKSUM
                _pad("0", 11),         # CPUTYPE
                _pad("0", 11),         # RESERVED2
                _pad("1", 10),         # MC5CODE memo ptr (patched below)
                _pad("2", 10),         # SSBPART memo ptr (patched below)
                _pad("0", 10),         # ADDINFO memo ptr
            ],
        ]
        subblk_dbt, offsets = _make_dbt(512, {1: mc7_body, 2: ssb_data})
        mc5_ptr = str(offsets[1])
        ssb_ptr = str(offsets[2])

        # Patch the memo pointers in the subblk record to use physical offsets
        subblk_records[0][-3] = _pad(mc5_ptr, 10)  # MC5CODE
        subblk_records[0][-2] = _pad(ssb_ptr, 10)  # SSBPART

        subblk_dbf = _make_dbf(subblk_fields, subblk_records)

        with open(os.path.join(tmpdir, "SUBBLK.DBF"), "wb") as f:
            f.write(subblk_dbf)
        with open(os.path.join(tmpdir, "SUBBLK.DBT"), "wb") as f:
            f.write(subblk_dbt)

        return mc7_body, ssb_data

    def test_parse_synthetic_container(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mc7_body, ssb_data = self._create_test_container(tmpdir)

            blocks = parse_container_blocks(tmpdir)
            self.assertEqual(len(blocks), 1)

            blk = blocks[0]
            self.assertEqual(blk.block_type, BlockType.FB)
            self.assertEqual(blk.block_number, 100)
            self.assertEqual(blk.body.raw, mc7_body)
            self.assertIsNotNone(blk.interface)
            self.assertEqual(blk.interface.raw, ssb_data)

    def test_round_trip_synthetic(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mc7_body, ssb_data = self._create_test_container(tmpdir)

            blocks = parse_container_blocks(tmpdir)
            blk = blocks[0]

            sections = serialize_subblk_sections(blk)
            self.assertEqual(sections["mc5code"], mc7_body)
            self.assertEqual(sections["ssbpart"], ssb_data)

    def test_empty_container(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create empty BAUSTEIN.DBF
            bau_fields = [
                ("ID", "N", 11),
                ("TYP", "C", 5),
                ("NUMMER", "C", 5),
                ("ATTRIBS", "C", 40),
                ("LINKS", "N", 11),
                ("UDA", "M", 10),
                ("SUBBLOCKS", "M", 10),
            ]
            bau_dbf = _make_dbf(bau_fields, [])
            with open(os.path.join(tmpdir, "BAUSTEIN.DBF"), "wb") as f:
                f.write(bau_dbf)

            blocks = parse_container_blocks(tmpdir)
            self.assertEqual(len(blocks), 0)

    def test_missing_directory(self):
        blocks = parse_container_blocks("/nonexistent/path")
        self.assertEqual(len(blocks), 0)


class TestLiveDbLoadMemoryDecode(unittest.TestCase):

    def test_decode_live_db_load_memory_returns_decoded_data_not_raw_tail(self):
        raw = _live_db_payload(data=b"\xa5\x5a")

        decoded = decode_live_db_load_memory(
            raw, expected_block_number=999,
            expected_load_memory_length=88, expected_data_length=2)

        self.assertEqual(decoded.db_number, 999)
        self.assertEqual(decoded.load_memory_length, 88)
        self.assertEqual(decoded.interface_length, 14)
        self.assertEqual(decoded.data_length, 2)
        self.assertEqual(decoded.interface_bytes, raw[36:50])
        self.assertEqual(decoded.data_bytes, b"\xa5\x5a")
        self.assertNotEqual(decoded.data_bytes, raw[0x32:])

    def test_decode_live_db_load_memory_accepts_retained_zero_data_db110(self):
        decoded = decode_live_db_load_memory(
            DB110_RETAINED_LOAD_MEMORY, expected_block_number=110,
            expected_load_memory_length=80, expected_data_length=0)

        self.assertEqual(decoded.db_number, 110)
        self.assertEqual(decoded.load_memory_length, 80)
        self.assertEqual(decoded.interface_length, 8)
        self.assertEqual(decoded.data_length, 0)
        self.assertEqual(
            decoded.interface_bytes,
            bytes.fromhex("0a0a000000000000"))
        self.assertEqual(decoded.data_bytes, b"")

    def test_decode_live_db_load_memory_rejects_shifted_body_boundary(self):
        raw = bytearray(_live_db_payload(data=b"\xa5\x5a"))
        raw[28:30] = struct.pack(">H", 8)

        with self.assertRaises(LiveDbLoadMemoryDecodeError):
            decode_live_db_load_memory(
                bytes(raw), expected_block_number=999,
                expected_load_memory_length=88, expected_data_length=2)

    def test_decode_live_db_load_memory_rejects_impossible_section_bounds(self):
        raw = bytearray(_live_db_payload(data=b"\xa5\x5a"))
        raw[28:30] = struct.pack(">H", 80)

        with self.assertRaises(LiveDbLoadMemoryDecodeError):
            decode_live_db_load_memory(
                bytes(raw), expected_block_number=999,
                expected_load_memory_length=88, expected_data_length=2)

    def test_decode_live_db_load_memory_rejects_large_inconsistent_bounds(self):
        raw = bytearray(_live_db_payload(load_memory_length=65534))
        raw[28:30] = struct.pack(">H", 65500)

        with self.assertRaises(LiveDbLoadMemoryDecodeError):
            decode_live_db_load_memory(
                bytes(raw), expected_block_number=999,
                expected_load_memory_length=65534, expected_data_length=2)

    def test_decode_live_db_load_memory_rejects_header_identity_mismatch(self):
        raw = bytearray(_live_db_payload(data=b"\xa5\x5a"))
        raw[5] = BlockType.FB

        with self.assertRaises(LiveDbLoadMemoryDecodeError):
            decode_live_db_load_memory(
                bytes(raw), expected_block_number=999,
                expected_load_memory_length=88, expected_data_length=2)


class TestLiveCodeLoadMemoryDecode(unittest.TestCase):

    def test_decode_live_code_load_memory_uses_front_mc7_boundary(self):
        mc7 = b"\x00\x00\x00\x35\x03\xa0\x79\x59"
        extra = b"META!!"
        interface = b"\x04\x01" * 6
        raw = _live_code_payload(mc7=mc7, interface=interface, extra=extra)

        decoded = decode_live_code_load_memory(
            raw, expected_block_type=BlockType.FB,
            expected_block_number=101, expected_load_memory_length=len(raw),
            expected_mc7_length=len(mc7))

        self.assertEqual(decoded.mc7_length, len(mc7))
        self.assertEqual(decoded.mc7_bytes, mc7)
        self.assertNotEqual(decoded.mc7_bytes, raw[-36 - len(mc7):-36])
        self.assertEqual(decoded.interface_bytes, interface)

    def test_decode_live_code_load_memory_trims_suffix_before_interface(self):
        interface = b"\x04\x01\x00\x11\x04\x01"
        extra = b"\x00\x04\x00\x06\x00\x00"
        mc7 = b"\x08\x2f\x41\x60\x10\x22"
        raw = _live_code_payload(mc7=mc7, interface=interface, extra=extra)

        decoded = decode_live_code_load_memory(
            raw, expected_block_type=BlockType.FB,
            expected_block_number=101, expected_load_memory_length=len(raw),
            expected_mc7_length=len(mc7))

        self.assertEqual(decoded.interface_length, len(interface))
        self.assertEqual(decoded.interface_bytes, interface)
        self.assertNotIn(extra, decoded.interface_bytes)
        self.assertEqual(decoded.mc7_bytes, mc7)

    def test_decode_live_code_load_memory_rejects_header_identity_mismatch(self):
        raw = bytearray(_live_code_payload())
        raw[5] = BlockType.FC

        with self.assertRaises(LiveCodeLoadMemoryDecodeError):
            decode_live_code_load_memory(
                bytes(raw), expected_block_type=BlockType.FB,
                expected_block_number=101,
                expected_load_memory_length=len(raw), expected_mc7_length=8)


if __name__ == "__main__":
    unittest.main()
