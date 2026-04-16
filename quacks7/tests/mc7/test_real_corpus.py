# -*- coding: utf-8 -*-
"""
Integration tests against the real ProLeiT Plant iT S7-400 corpus.

Skipped automatically when the corpus directory is not present
(e.g., in CI where the proprietary data is not available).

IMPORTANT: These tests MUST NOT embed or print any corpus content --
the data is Siemens IP and gitignored.  Tests only assert structural
properties (counts, non-empty bodies, byte-equality on round-trip).
"""

from __future__ import annotations

import os
import unittest

CORPUS_BASE = "/home/abe/QuackS7/docs/siemens"
PLC01_DIR = os.path.join(CORPUS_BASE, "PLC01")
PLC02_DIR = os.path.join(CORPUS_BASE, "PLC02")
PLC03_DIR = os.path.join(CORPUS_BASE, "PLC03")

HAS_PLC01 = os.path.isdir(PLC01_DIR)
HAS_PLC02 = os.path.isdir(PLC02_DIR)
HAS_PLC03 = os.path.isdir(PLC03_DIR)


@unittest.skipUnless(HAS_PLC01, "PLC01 corpus not available")
class TestPLC01(unittest.TestCase):
    """End-to-end parse of PLC01."""

    @classmethod
    def setUpClass(cls):
        from quacks7.mc7.container import parse_s7_project
        cls.project = parse_s7_project(PLC01_DIR)

    def test_containers_found(self):
        self.assertGreaterEqual(len(self.project.containers), 1)

    def test_has_ob(self):
        counts = self.project.block_counts
        self.assertIn("OB", counts)
        self.assertGreaterEqual(counts["OB"], 1)

    def test_has_fb(self):
        counts = self.project.block_counts
        self.assertIn("FB", counts)
        self.assertGreaterEqual(counts["FB"], 1)

    def test_has_fc(self):
        counts = self.project.block_counts
        self.assertIn("FC", counts)
        self.assertGreaterEqual(counts["FC"], 1)

    def test_has_db(self):
        counts = self.project.block_counts
        self.assertIn("DB", counts)
        self.assertGreaterEqual(counts["DB"], 1)

    def test_non_empty_mc7_bodies(self):
        """At least some blocks should have non-empty MC7 bodies."""
        blocks_with_body = [
            b for b in self.project.all_blocks if len(b.body) > 0
        ]
        self.assertGreater(len(blocks_with_body), 10)

    def test_symbol_tables_loaded(self):
        self.assertGreaterEqual(len(self.project.symbol_tables), 1)
        total_syms = sum(len(st.entries) for st in self.project.symbol_tables)
        self.assertGreater(total_syms, 100)

    def test_hw_config_located(self):
        self.assertGreater(len(self.project.hw_config_dirs), 0)

    def test_netpro_located(self):
        self.assertGreater(len(self.project.netpro_files), 0)

    def test_round_trip_one_block(self):
        """Parse one block, serialize back, verify byte-equal."""
        from quacks7.mc7.blockparse import (
            read_subblk_records,
            serialize_subblk_sections,
        )
        from quacks7.mc7.container import find_offline_containers

        containers = find_offline_containers(PLC01_DIR)
        self.assertGreater(len(containers), 0)

        # Find a container with blocks
        for cdir in containers:
            blocks = self.project.containers
            break

        # Pick a block with a non-empty body
        target = None
        for blk in self.project.all_blocks:
            if len(blk.body) > 100:  # want a substantive block
                target = blk
                break
        self.assertIsNotNone(target, "No block with >100B MC7 found")

        # Round-trip: the serialize function just returns the raw bytes
        sections = serialize_subblk_sections(target)
        self.assertEqual(sections["mc5code"], target.body.raw)
        if target.interface:
            self.assertEqual(sections["ssbpart"], target.interface.raw)


@unittest.skipUnless(HAS_PLC02, "PLC02 corpus not available")
class TestPLC02(unittest.TestCase):
    """End-to-end parse of PLC02."""

    @classmethod
    def setUpClass(cls):
        from quacks7.mc7.container import parse_s7_project
        cls.project = parse_s7_project(PLC02_DIR)

    def test_has_all_block_types(self):
        counts = self.project.block_counts
        for btype in ("OB", "FB", "FC", "DB"):
            self.assertIn(btype, counts, f"Missing {btype} in PLC02")
            self.assertGreaterEqual(counts[btype], 1)

    def test_non_empty_bodies(self):
        blocks_with_body = [
            b for b in self.project.all_blocks if len(b.body) > 0
        ]
        self.assertGreater(len(blocks_with_body), 10)

    def test_round_trip_fb(self):
        """Round-trip an FB block."""
        from quacks7.mc7.blockparse import serialize_subblk_sections
        from quacks7.mc7.model import BlockType

        for blk in self.project.all_blocks:
            if blk.block_type == BlockType.FB and len(blk.body) > 50:
                sections = serialize_subblk_sections(blk)
                self.assertEqual(sections["mc5code"], blk.body.raw)
                return
        self.fail("No FB with >50B MC7 found in PLC02")


@unittest.skipUnless(HAS_PLC03, "PLC03 corpus not available")
class TestPLC03(unittest.TestCase):
    """End-to-end parse of PLC03."""

    @classmethod
    def setUpClass(cls):
        from quacks7.mc7.container import parse_s7_project
        cls.project = parse_s7_project(PLC03_DIR)

    def test_has_all_block_types(self):
        counts = self.project.block_counts
        for btype in ("OB", "FB", "FC", "DB"):
            self.assertIn(btype, counts, f"Missing {btype} in PLC03")
            self.assertGreaterEqual(counts[btype], 1)

    def test_multiple_containers(self):
        self.assertGreaterEqual(len(self.project.containers), 2)

    def test_round_trip_fc(self):
        """Round-trip an FC block."""
        from quacks7.mc7.blockparse import serialize_subblk_sections
        from quacks7.mc7.model import BlockType

        for blk in self.project.all_blocks:
            if blk.block_type == BlockType.FC and len(blk.body) > 50:
                sections = serialize_subblk_sections(blk)
                self.assertEqual(sections["mc5code"], blk.body.raw)
                return
        self.fail("No FC with >50B MC7 found in PLC03")


if __name__ == "__main__":
    unittest.main()
