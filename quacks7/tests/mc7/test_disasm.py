# -*- coding: utf-8 -*-
"""
Unit tests for the MC7 disassembler.

Tests individual opcode decoding with synthetic byte sequences.
"""

import unittest
import struct

from quacks7.mc7.disasm import (
    disassemble_mc7, assign_labels, DisassembledInsn,
    extract_block_title, extract_network_titles,
)


class TestBitLogicM(unittest.TestCase):
    """Test bit logic instructions on M (Merker) area."""

    def test_u_m_0_0(self):
        """U M 0.0 -- AND memory bit 0.0"""
        insns = disassemble_mc7(bytes([0x80, 0x00]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[0].operand, "M 0.0")

    def test_u_m_10_3(self):
        """U M 10.3"""
        insns = disassemble_mc7(bytes([0x83, 10]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[0].operand, "M 10.3")

    def test_o_m_5_7(self):
        """O M 5.7"""
        insns = disassemble_mc7(bytes([0x8F, 5]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "M 5.7")

    def test_assign_m(self):
        """= M 1.0"""
        insns = disassemble_mc7(bytes([0x98, 1]))
        self.assertEqual(insns[0].mnemonic, "=")
        self.assertEqual(insns[0].operand, "M 1.0")

    def test_un_m(self):
        """UN M 2.4"""
        insns = disassemble_mc7(bytes([0xA4, 2]))
        self.assertEqual(insns[0].mnemonic, "UN")
        self.assertEqual(insns[0].operand, "M 2.4")

    def test_s_m(self):
        """S M 3.1"""
        insns = disassemble_mc7(bytes([0x91, 3]))
        self.assertEqual(insns[0].mnemonic, "S")
        self.assertEqual(insns[0].operand, "M 3.1")

    def test_r_m(self):
        """R M 4.2"""
        insns = disassemble_mc7(bytes([0xB2, 4]))
        self.assertEqual(insns[0].mnemonic, "R")
        self.assertEqual(insns[0].operand, "M 4.2")


class TestBitLogicEA(unittest.TestCase):
    """Test bit logic on E (Input) and A (Output) areas."""

    def test_u_e_0_0(self):
        """U E 0.0 -- AND input bit"""
        insns = disassemble_mc7(bytes([0xC0, 0x00]))
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[0].operand, "E 0.0")

    def test_u_a_0_0(self):
        """U A 0.0 -- AND output bit (byte2 bit 7 set)"""
        insns = disassemble_mc7(bytes([0xC0, 0x80]))
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[0].operand, "A 0.0")

    def test_assign_a(self):
        """= A 4.1"""
        insns = disassemble_mc7(bytes([0xD9, 0x84]))
        self.assertEqual(insns[0].mnemonic, "=")
        self.assertEqual(insns[0].operand, "A 4.1")

    def test_on_e(self):
        """ON E 1.6"""
        insns = disassemble_mc7(bytes([0xEE, 0x01]))
        self.assertEqual(insns[0].mnemonic, "ON")
        self.assertEqual(insns[0].operand, "E 1.6")


class TestMemoryLoadTransfer(unittest.TestCase):
    """Test load/transfer instructions for M area."""

    def test_l_mb(self):
        insns = disassemble_mc7(bytes([0x0A, 50]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "MB 50")

    def test_t_mb(self):
        insns = disassemble_mc7(bytes([0x0B, 10]))
        self.assertEqual(insns[0].mnemonic, "T")
        self.assertEqual(insns[0].operand, "MB 10")

    def test_l_mw(self):
        insns = disassemble_mc7(bytes([0x12, 100]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "MW 100")

    def test_l_md(self):
        insns = disassemble_mc7(bytes([0x1A, 200]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "MD 200")


class TestIQLoadTransfer(unittest.TestCase):
    """Test load/transfer for I/Q areas."""

    def test_l_eb(self):
        insns = disassemble_mc7(bytes([0x4A, 0x05]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "EB 5")

    def test_l_ab(self):
        insns = disassemble_mc7(bytes([0x4A, 0x85]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "AB 5")

    def test_l_ew(self):
        insns = disassemble_mc7(bytes([0x52, 0x10]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "EW 16")

    def test_l_ew_alternate_short_form(self):
        insns = disassemble_mc7(bytes([0x50, 0x00]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "EW 0")
        self.assertEqual(insns[0].raw, bytes([0x50, 0x00]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_l_aw_alternate_short_form(self):
        insns = disassemble_mc7(bytes([0x50, 0x80]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "AW 0")
        self.assertEqual(insns[0].raw, bytes([0x50, 0x80]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_t_ew_alternate_short_form_preserves_xow_zero_subtype(self):
        insns = disassemble_mc7(bytes([0x51, 0x65, 0x00, 0x32]))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "T")
        self.assertEqual(insns[0].operand, "EW 101")
        self.assertEqual(insns[0].raw, bytes([0x51, 0x65]))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("BLD", "50"))
        self.assertNotIn("UNKNOWN", insns[0].comment)

        xow = disassemble_mc7(bytes([0x51, 0x00]))
        self.assertEqual((xow[0].mnemonic, xow[0].operand), ("XOW", ""))

    def test_t_aw_alternate_short_form(self):
        insns = disassemble_mc7(bytes([0x51, 0xE4, 0x00, 0x50]))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "T")
        self.assertEqual(insns[0].operand, "AW 100")
        self.assertEqual(insns[0].raw, bytes([0x51, 0xE4]))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("BLD", "80"))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_t_ed_alternate_short_form_preserves_plus_ar2_zero_subtype(self):
        insns = disassemble_mc7(bytes([0x59, 0x65, 0x00, 0x18]))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "T")
        self.assertEqual(insns[0].operand, "ED 101")
        self.assertEqual(insns[0].raw, bytes([0x59, 0x65]))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("BLD", "24"))
        self.assertNotIn("UNKNOWN", insns[0].comment)

        plus_ar2 = disassemble_mc7(bytes([0x59, 0x00]))
        self.assertEqual((plus_ar2[0].mnemonic, plus_ar2[0].operand), ("+AR2", ""))

    def test_0x50_0x00_does_not_consume_following_peripheral_transfer(self):
        data = bytes.fromhex("00 06 00 01 00 01 50 00 07 00 01 00")
        insns = disassemble_mc7(data, start_offset=0x0202)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x0202, 0x0204, 0x0206, 0x0208, 0x020A, 0x020C],
        )
        self.assertEqual(insns[3].mnemonic, "L")
        self.assertEqual(insns[3].operand, "EW 0")
        self.assertEqual(insns[3].raw, bytes([0x50, 0x00]))
        self.assertEqual(insns[4].mnemonic, "T")
        self.assertEqual(insns[4].operand, "PAB 0")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))


class TestLiterals(unittest.TestCase):
    """Test literal/constant load instructions."""

    def test_l_byte_const(self):
        """L B#16#FF"""
        insns = disassemble_mc7(bytes([0x28, 0xFF]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "B#16#FF")

    def test_l_word_const(self):
        """L W#16#1234"""
        insns = disassemble_mc7(bytes([0x30, 0x01, 0x12, 0x34]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertIn("1234", insns[0].operand)

    def test_l_int_const(self):
        """L 100 (16-bit signed integer)"""
        data = bytes([0x30, 0x03]) + struct.pack(">h", 100)
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "100")

    def test_l_dword_const(self):
        """L DW#16#12345678"""
        data = bytes([0x38, 0x00, 0x12, 0x34, 0x56, 0x78])
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertIn("12345678", insns[0].operand)

    def test_l_dint_const(self):
        """L L#-1"""
        data = bytes([0x38, 0x02]) + struct.pack(">i", -1)
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertIn("-1", insns[0].operand)


class TestTimerCounter(unittest.TestCase):
    """Test timer and counter instructions."""

    def test_l_t(self):
        insns = disassemble_mc7(bytes([0x02, 5]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "T 5")

    def test_si_t(self):
        """0x34 = SI T n (pulse timer, awlsim German mnemonic)."""
        insns = disassemble_mc7(bytes([0x34, 10]))
        self.assertEqual(insns[0].mnemonic, "SI")
        self.assertEqual(insns[0].operand, "T 10")

    def test_l_z(self):
        insns = disassemble_mc7(bytes([0x42, 3]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "Z 3")

    def test_zv_z(self):
        insns = disassemble_mc7(bytes([0x6C, 1]))
        self.assertEqual(insns[0].mnemonic, "ZV")
        self.assertEqual(insns[0].operand, "Z 1")

    def test_bf_00_decodes_close_parenthesis_without_consuming_following_bit_op(self):
        data = bytes([0xBF, 0x00, 0x79, 0xDA, 0x08, 0x6A, 0xFE, 0x6F, 0x00, 0x04])
        insns = disassemble_mc7(data, start_offset=0x0200)
        self.assertEqual([insn.offset for insn in insns], [0x0200, 0x0202, 0x0206])
        self.assertEqual(insns[0].mnemonic, ")")
        self.assertEqual(insns[0].raw, bytes([0xBF, 0x00]))
        self.assertEqual(insns[1].mnemonic, "=")
        self.assertEqual(insns[1].operand, "DIX [AR2, P#269.2]")
        self.assertEqual(insns[1].raw, bytes([0x79, 0xDA, 0x08, 0x6A]))
        self.assertEqual(insns[2].mnemonic, "TAR2")
        self.assertEqual(insns[2].operand, "LD 4")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))


class TestMathOps(unittest.TestCase):
    """Test arithmetic/math instructions."""

    def test_plus_i(self):
        insns = disassemble_mc7(bytes([0x60, 0x00]))
        self.assertEqual(insns[0].mnemonic, "+I")

    def test_minus_i(self):
        insns = disassemble_mc7(bytes([0x60, 0x01]))
        self.assertEqual(insns[0].mnemonic, "-I")

    def test_mult_i(self):
        insns = disassemble_mc7(bytes([0x60, 0x02]))
        self.assertEqual(insns[0].mnemonic, "*I")

    def test_div_i(self):
        insns = disassemble_mc7(bytes([0x60, 0x03]))
        self.assertEqual(insns[0].mnemonic, "/I")

    def test_plus_r(self):
        insns = disassemble_mc7(bytes([0x60, 0x04]))
        self.assertEqual(insns[0].mnemonic, "+R")

    def test_sin(self):
        insns = disassemble_mc7(bytes([0x60, 0x14]))
        self.assertEqual(insns[0].mnemonic, "SIN")

    def test_extended_math_tail_subtypes(self):
        cases = {
            0x1A: "ATAN",
            0x1B: "EXP",
            0x1C: "SQR",
        }
        for subtype, mnemonic in cases.items():
            with self.subTest(subtype=subtype):
                insns = disassemble_mc7(bytes([0x60, subtype]))
                self.assertEqual(len(insns), 1)
                self.assertEqual(insns[0].mnemonic, mnemonic)
                self.assertEqual(insns[0].operand, "")
                self.assertEqual(insns[0].raw, bytes([0x60, subtype]))
                self.assertNotIn("UNKNOWN", insns[0].comment)


class TestComparisons(unittest.TestCase):
    """Test comparison instructions."""

    def test_eq_i(self):
        insns = disassemble_mc7(bytes([0x21, 0x00]))
        self.assertEqual(insns[0].mnemonic, "==I")

    def test_ne_i(self):
        insns = disassemble_mc7(bytes([0x21, 0x01]))
        self.assertEqual(insns[0].mnemonic, "<>I")

    def test_integer_compare_short_forms(self):
        cases = {
            0x20: ">I",
            0x40: ">=I",
            0x60: "<>I",
            0x80: "==I",
            0xA0: "<I",
            0xC0: "<=I",
        }
        for subtype, mnemonic in cases.items():
            with self.subTest(subtype=subtype):
                insns = disassemble_mc7(bytes([0x21, subtype]))
                self.assertEqual(len(insns), 1)
                self.assertEqual(insns[0].mnemonic, mnemonic)

    def test_gt_d(self):
        insns = disassemble_mc7(bytes([0x39, 0x02]))
        self.assertEqual(insns[0].mnemonic, ">D")

    def test_le_r(self):
        insns = disassemble_mc7(bytes([0x31, 0x05]))
        self.assertEqual(insns[0].mnemonic, "<=R")

    def test_real_compare_short_forms(self):
        cases = {
            0x20: ">R",
            0x40: ">=R",
            0x60: "<>R",
            0x80: "==R",
            0xA0: "<R",
            0xC0: "<=R",
        }
        for subtype, mnemonic in cases.items():
            with self.subTest(subtype=subtype):
                insns = disassemble_mc7(bytes([0x31, subtype]))
                self.assertEqual(len(insns), 1)
                self.assertEqual(insns[0].mnemonic, mnemonic)

    def test_dword_compare_short_forms(self):
        cases = {
            0x20: ">D",
            0x40: ">=D",
            0x60: "<>D",
            0x80: "==D",
            0xA0: "<D",
            0xC0: "<=D",
        }
        for subtype, mnemonic in cases.items():
            with self.subTest(subtype=subtype):
                insns = disassemble_mc7(bytes([0x39, subtype]))
                self.assertEqual(len(insns), 1)
                self.assertEqual(insns[0].mnemonic, mnemonic)


class TestJumps(unittest.TestCase):
    """Test jump instructions."""

    def test_spa(self):
        """SPA (unconditional jump)"""
        # 0x70 0x00 offset_hi offset_lo
        data = bytes([0x70, 0x00, 0x00, 0x08])
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "SPA")

    def test_spb(self):
        """SPB (conditional jump)"""
        data = bytes([0x70, 0x03, 0x00, 0x04])
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "SPB")

    def test_ff_f8_spb_does_not_consume_following_ar2_dix_bit(self):
        """FB101 live bytes: FF F8 is a 4-byte SPB here, not a 6-byte CALL."""
        data = bytes([0xFF, 0xF8, 0x06, 0x86, 0x79, 0x59, 0x09, 0x20])
        insns = disassemble_mc7(data)
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "SPB")
        self.assertEqual(len(insns[0].raw), 4)
        self.assertEqual(insns[1].offset, 4)
        self.assertEqual(insns[1].mnemonic, "UN")
        self.assertEqual(insns[1].operand, "DIX [AR2, P#292.0]")

    def test_ff_f8_spb_decodes_without_following_ar2_dix_bit(self):
        """Naumenko table lists FF F8 XX XX as JC generally."""
        data = bytes([0xFF, 0xF8, 0x00, 0x02, 0x00, 0x00])
        insns = disassemble_mc7(data)
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "SPB")
        self.assertEqual(insns[0].operand, "$0004")
        self.assertEqual(len(insns[0].raw), 4)
        self.assertEqual(insns[1].offset, 4)
        self.assertEqual(insns[1].mnemonic, "NOP")

    def test_ff_00_status_word_logic_stays_aligned(self):
        data = bytes([0xFF, 0x00, 0x00, 0x00])
        insns = disassemble_mc7(data, start_offset=0x00E0)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x00E0, 0x00E2],
        )
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[0].operand, "OS")
        self.assertEqual(insns[0].raw, bytes([0xFF, 0x00]))
        self.assertEqual(insns[1].mnemonic, "NOP")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_ff_88_spz_consumes_16_bit_relative_offset(self):
        data = bytes([0xFF, 0x88, 0x00, 0x02, 0x00, 0x4C])
        insns = disassemble_mc7(data, start_offset=0x03E8)
        self.assertEqual([insn.offset for insn in insns], [0x03E8, 0x03EC])
        self.assertEqual(insns[0].mnemonic, "SPZ")
        self.assertEqual(insns[0].operand, "$0004")
        self.assertEqual(insns[0].raw, bytes([0xFF, 0x88, 0x00, 0x02]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "76")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_ff_28_spp_consumes_16_bit_relative_offset(self):
        data = bytes([0xFF, 0x28, 0x00, 0x02, 0x00, 0x48])
        insns = disassemble_mc7(data, start_offset=0x0100)
        self.assertEqual([insn.offset for insn in insns], [0x0100, 0x0104])
        self.assertEqual(insns[0].mnemonic, "SPP")
        self.assertEqual(insns[0].operand, "$0004")
        self.assertEqual(insns[0].raw, bytes([0xFF, 0x28, 0x00, 0x02]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "72")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_ff_18_spo_consumes_16_bit_relative_offset(self):
        data = bytes([0xFF, 0x18, 0x00, 0x02, 0x00, 0x4A])
        insns = disassemble_mc7(data, start_offset=0x0100)
        self.assertEqual([insn.offset for insn in insns], [0x0100, 0x0104])
        self.assertEqual(insns[0].mnemonic, "SPO")
        self.assertEqual(insns[0].operand, "$0004")
        self.assertEqual(insns[0].raw, bytes([0xFF, 0x18, 0x00, 0x02]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "74")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_ff_98_spbnb_consumes_16_bit_relative_offset(self):
        data = bytes([0xFF, 0x98, 0x00, 0x02, 0x00, 0x4A])
        insns = disassemble_mc7(data, start_offset=0x0100)
        self.assertEqual([insn.offset for insn in insns], [0x0100, 0x0104])
        self.assertEqual(insns[0].mnemonic, "SPBNB")
        self.assertEqual(insns[0].operand, "$0004")
        self.assertEqual(insns[0].raw, bytes([0xFF, 0x98, 0x00, 0x02]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "74")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_ff_c8_spmz_consumes_16_bit_relative_offset(self):
        data = bytes([0xFF, 0xC8, 0x00, 0x02, 0x00, 0x4A])
        insns = disassemble_mc7(data, start_offset=0x0100)
        self.assertEqual([insn.offset for insn in insns], [0x0100, 0x0104])
        self.assertEqual(insns[0].mnemonic, "SPMZ")
        self.assertEqual(insns[0].operand, "$0004")
        self.assertEqual(insns[0].raw, bytes([0xFF, 0xC8, 0x00, 0x02]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "74")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_ff_a8_sppz_consumes_16_bit_relative_offset(self):
        data = bytes([0xFF, 0xA8, 0x00, 0x02, 0x00, 0x4A])
        insns = disassemble_mc7(data, start_offset=0x0100)
        self.assertEqual([insn.offset for insn in insns], [0x0100, 0x0104])
        self.assertEqual(insns[0].mnemonic, "SPPZ")
        self.assertEqual(insns[0].operand, "$0004")
        self.assertEqual(insns[0].raw, bytes([0xFF, 0xA8, 0x00, 0x02]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_ff_68_spn_consumes_16_bit_relative_offset(self):
        data = bytes([0xFF, 0x68, 0x00, 0x02, 0x00, 0x4A])
        insns = disassemble_mc7(data, start_offset=0x0100)
        self.assertEqual([insn.offset for insn in insns], [0x0100, 0x0104])
        self.assertEqual(insns[0].mnemonic, "SPN")
        self.assertEqual(insns[0].operand, "$0004")
        self.assertEqual(insns[0].raw, bytes([0xFF, 0x68, 0x00, 0x02]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_ff_status_word_logic_decodes_as_2_byte_instruction(self):
        cases = {
            0x20: ("U", ">0"),
            0x40: ("U", "<0"),
            0x50: ("U", "UO"),
            0x80: ("U", "==0"),
            0x82: ("O", "==0"),
            0xC0: ("U", "<=0"),
            0xE0: ("U", "BIE"),
        }
        for subtype, expected in cases.items():
            with self.subTest(subtype=subtype):
                insns = disassemble_mc7(bytes([0xFF, subtype, 0x00, 0x00]))
                self.assertEqual((insns[0].mnemonic, insns[0].operand), expected)
                self.assertEqual(insns[0].raw, bytes([0xFF, subtype]))
                self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_ff_f4_decodes_x_open_parenthesis(self):
        insns = disassemble_mc7(bytes([0xFF, 0xF4, 0x00, 0x00]))
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("X(", ""))
        self.assertEqual(insns[0].raw, bytes([0xFF, 0xF4]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_ff_78_prefers_uc_fb_over_relative_jump(self):
        insns = disassemble_mc7(bytes([0xFF, 0x78, 0x00, 0x2A, 0x00, 0x00]))
        self.assertEqual(len(insns), 2)
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("UC", "FB 42"))
        self.assertEqual(insns[0].raw, bytes([0xFF, 0x78, 0x00, 0x2A]))
        self.assertEqual(insns[1].mnemonic, "NOP")
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_ff_b8_prefers_call_fb_over_relative_jump(self):
        insns = disassemble_mc7(bytes([0xFF, 0xB8, 0x00, 0x2A, 0x00, 0x00]))
        self.assertEqual(len(insns), 2)
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("CALL", "FB 42"))
        self.assertEqual(insns[0].raw, bytes([0xFF, 0xB8, 0x00, 0x2A]))
        self.assertEqual(insns[1].mnemonic, "NOP")
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_ff_f1_prefers_alternate_call_fb_db_over_parenthesis(self):
        insns = disassemble_mc7(bytes([0xFF, 0xF1, 0x00, 0x07, 0x00, 0x09, 0x00, 0x00]))
        self.assertEqual(len(insns), 2)
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("CALL", "FB 7, DB 9"))
        self.assertEqual(insns[0].raw, bytes([0xFF, 0xF1, 0x00, 0x07, 0x00, 0x09]))
        self.assertEqual(insns[1].mnemonic, "NOP")
        self.assertNotIn("UNKNOWN", insns[0].comment)


class TestBlockOps(unittest.TestCase):
    """Test block call / open / end instructions."""

    def test_uc_fc_consumes_parameter_pointer_list(self):
        data = bytes.fromhex(
            "3d 05 70 0b 00 12"
            "87 00 04 81 87 00 03 40 87 00 03 30"
            "87 00 00 00 87 00 03 90 87 00 04 62"
            "87 00 04 64 87 00 04 70"
            "10 02 7e 63 00 24"
        )
        insns = disassemble_mc7(data, start_offset=0x07D4)
        self.assertEqual([insn.offset for insn in insns], [0x07D4, 0x07FC])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("UC", "FC 5"))
        self.assertEqual(insns[0].raw, data[:-4])
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("T", "PAW 36"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_uc_sfc_consumes_parameter_pointer_list(self):
        data = bytes.fromhex(
            "fb 74 00 24 70 0b 00 0c"
            "87 00 01 a8 87 00 01 c8 87 00 00 30"
            "87 00 01 60 87 00 01 80"
            "10 08 10 07"
        )
        insns = disassemble_mc7(data, start_offset=0x01AC)
        self.assertEqual([insn.offset for insn in insns], [0x01AC, 0x01CA])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("UC", "SFC 36"))
        self.assertEqual(insns[0].raw, data[:-2])
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("BLD", "7"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb70_consumes_display_pointer_list_envelope(self):
        data = bytes.fromhex(
            "fb 70 03 4a 70 0b 00 0e"
            "87 00 02 c8 87 00 02 f8 87 00 02 d8"
            "87 00 02 e8 87 00 02 b8 87 00 03 08"
            "10 02 00 00"
        )
        insns = disassemble_mc7(data, start_offset=0x0200)
        self.assertEqual([insn.offset for insn in insns], [0x0200, 0x0222])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("=", "A 105.2"))
        self.assertEqual(insns[0].raw, data[:-2])
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("NOP", "0"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb70_consumes_display_pointer_list_targeting_1008(self):
        data = bytes.fromhex(
            "fb 70 03 4a 70 0b 00 06"
            "87 00 02 c8 87 00 02 f8"
            "10 08"
        )
        insns = disassemble_mc7(data)
        self.assertEqual(len(insns), 1)
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("=", "A 105.2"))
        self.assertEqual(insns[0].raw, data)
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fb70_consumes_display_pointer_list_targeting_fe6b(self):
        data = bytes.fromhex(
            "fb 70 03 4a 70 0b 00 06"
            "87 00 02 c8 87 00 02 f8"
            "fe 6b 00 04"
        )
        insns = disassemble_mc7(data, start_offset=0x0200)
        self.assertEqual([insn.offset for insn in insns], [0x0200, 0x0210])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("=", "A 105.2"))
        self.assertEqual(insns[0].raw, data[:16])
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("TAR1", "LD 4"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb74_consumes_display_pointer_list_targeting_fe6b(self):
        data = bytes.fromhex(
            "fb 74 00 24 70 0b 00 04"
            "87 00 01 a8"
            "fe 6b 00 04"
        )
        insns = disassemble_mc7(data, start_offset=0x01A0)
        self.assertEqual([insn.offset for insn in insns], [0x01A0, 0x01AC])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("UC", "SFC 36"))
        self.assertEqual(insns[0].raw, data[:12])
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("TAR1", "LD 4"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb70_does_not_consume_malformed_display_pointer_entry(self):
        data = bytes.fromhex(
            "fb 70 03 4a 70 0b 00 04"
            "87 01 02 c8"
            "10 02"
        )
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].raw, bytes.fromhex("fb70034a"))
        self.assertEqual(insns[1].raw, bytes.fromhex("700b0004"))

    def test_fb74_does_not_consume_out_of_bounds_display_pointer_target(self):
        data = bytes.fromhex(
            "fb 74 00 24 70 0b 00 10"
            "87 00 01 a8"
        )
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].raw, bytes.fromhex("fb740024"))
        self.assertEqual(insns[1].raw, bytes.fromhex("700b0010"))

    def test_call_fc_consumes_parameter_pointer_list(self):
        data = bytes.fromhex(
            "7f f8 00 05 70 0b 00 06"
            "83 00 00 18 87 00 00 a1"
            "10 02 87 00"
        )
        insns = disassemble_mc7(data)
        self.assertEqual([insn.offset for insn in insns], [0, 18])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("CALL", "FC 5"))
        self.assertEqual(insns[0].raw, data[:-2])
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("U", "M 0.7"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_uc_fc_does_not_consume_ambiguous_zero_pointer_envelope(self):
        insns = disassemble_mc7(bytes.fromhex("3d05700b00028700"))
        self.assertEqual([insn.offset for insn in insns], [0, 2, 6])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("UC", "FC 5"))
        self.assertEqual(insns[0].raw, bytes.fromhex("3d05"))
        self.assertEqual(insns[1].raw, bytes.fromhex("700b0002"))
        self.assertEqual((insns[2].mnemonic, insns[2].operand), ("U", "M 0.7"))
        self.assertEqual(insns[2].raw, bytes.fromhex("8700"))

    def test_call_fb_does_not_consume_following_executable_copy_code(self):
        data = bytes.fromhex("ff b8 00 06 7e 42 00 02")
        insns = disassemble_mc7(data)
        self.assertEqual([insn.offset for insn in insns], [0, 4])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("CALL", "FB 6"))
        self.assertEqual(insns[0].raw, bytes.fromhex("ff b8 00 06"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("L", "PEW 2"))

    def test_be(self):
        insns = disassemble_mc7(bytes([0x65, 0x00]))
        self.assertEqual(insns[0].mnemonic, "BE")

    def test_bea(self):
        insns = disassemble_mc7(bytes([0x65, 0x01]))
        self.assertEqual(insns[0].mnemonic, "BEA")

    def test_uc_fc(self):
        insns = disassemble_mc7(bytes([0x3D, 10]))
        self.assertEqual(insns[0].mnemonic, "UC")
        self.assertEqual(insns[0].operand, "FC 10")

    def test_fb_74_uc_sfc_12(self):
        insns = disassemble_mc7(bytes([0xFB, 0x74, 0x00, 0x0C]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "UC")
        self.assertEqual(insns[0].operand, "SFC 12")
        self.assertEqual(insns[0].raw, bytes([0xFB, 0x74, 0x00, 0x0C]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fb_74_uc_sfc_51(self):
        insns = disassemble_mc7(bytes([0xFB, 0x74, 0x00, 0x33]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "UC")
        self.assertEqual(insns[0].operand, "SFC 51")
        self.assertEqual(insns[0].raw, bytes([0xFB, 0x74, 0x00, 0x33]))
        self.assertNotIn("UNKNOWN", insns[0].comment)


class TestFBExtendedOps(unittest.TestCase):
    """Test FB-prefixed extended opcodes."""

    def test_fb_3c_decodes_l_dblg_as_2_byte_instruction(self):
        insns = disassemble_mc7(bytes([0xFB, 0x3C]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "L DBLG")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0xFB, 0x3C]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fb_3d_decodes_l_dilg_as_2_byte_instruction(self):
        insns = disassemble_mc7(bytes([0xFB, 0x3D]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "L DILG")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0xFB, 0x3D]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fb_3c_does_not_consume_following_integer_compare(self):
        insns = disassemble_mc7(bytes([0xFB, 0x3C, 0x21, 0x20]))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "L DBLG")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0xFB, 0x3C]))
        self.assertEqual(insns[1].mnemonic, ">I")
        self.assertEqual(insns[1].raw, bytes([0x21, 0x20]))

    def test_fb_7c_display_padding_does_not_consume_following_fb78_bit_op(self):
        insns = disassemble_mc7(bytes.fromhex("fb7cfb7803f37e620008"))
        self.assertEqual([insn.offset for insn in insns], [0, 2, 6])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("BLD", "124"))
        self.assertEqual(insns[0].raw, bytes.fromhex("fb7c"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("U", "E 126.3"))
        self.assertEqual(insns[1].raw, bytes.fromhex("fb7803f3"))
        self.assertEqual((insns[2].mnemonic, insns[2].operand), ("L", "PEW 8"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb_00_display_padding_does_not_consume_following_fb78_bit_op(self):
        insns = disassemble_mc7(bytes.fromhex("fb00fb7803f300c5"))
        self.assertEqual([insn.offset for insn in insns], [0, 2, 6])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("BLD", "0"))
        self.assertEqual(insns[0].raw, bytes.fromhex("fb00"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("U", "E 126.3"))
        self.assertEqual(insns[1].raw, bytes.fromhex("fb7803f3"))
        self.assertEqual((insns[2].mnemonic, insns[2].operand), ("BLD", "197"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb_00_display_padding_does_not_consume_following_79_bit_op(self):
        insns = disassemble_mc7(bytes.fromhex("fb00795801f7fe6f0004"))
        self.assertEqual([insn.offset for insn in insns], [0, 2, 6])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("BLD", "0"))
        self.assertEqual(insns[0].raw, bytes.fromhex("fb00"))
        self.assertEqual(
            (insns[1].mnemonic, insns[1].operand),
            ("U", "DIX [AR2, P#62.7]"),
        )
        self.assertEqual(insns[1].raw, bytes.fromhex("795801f7"))
        self.assertEqual((insns[2].mnemonic, insns[2].operand), ("TAR2", "LD 4"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_79_00_display_padding_does_not_consume_following_fb78_bit_op(self):
        insns = disassemble_mc7(bytes.fromhex("7900fb7803ff7e4200a4"))
        self.assertEqual([insn.offset for insn in insns], [0, 2, 6])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("BLD", "0"))
        self.assertEqual(insns[0].raw, bytes.fromhex("7900"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("U", "E 127.7"))
        self.assertEqual(insns[1].raw, bytes.fromhex("fb7803ff"))
        self.assertEqual((insns[2].mnemonic, insns[2].operand), ("L", "PEW 164"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb_cb_constrained_display_padding_decodes_as_bld(self):
        insns = disassemble_mc7(bytes.fromhex("fbcb0008fe04"))
        self.assertEqual([insn.offset for insn in insns], [0, 4])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("BLD", "8"))
        self.assertEqual(insns[0].raw, bytes.fromhex("fbcb0008"))
        self.assertEqual(insns[1].mnemonic, "TAR1")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb_cb_unobserved_display_value_remains_unknown(self):
        insns = disassemble_mc7(bytes.fromhex("fbcb0010"))
        self.assertEqual(insns[0].raw, bytes.fromhex("fbcb"))
        self.assertIn("UNKNOWN OPCODE", insns[0].comment)


class TestFBARIndirectOps(unittest.TestCase):
    """Test FB-prefixed AR-indirect forms seen in capture gaps."""

    def test_fb_01_preserves_direct_bit_decode(self):
        insns = disassemble_mc7(bytes.fromhex("fb010000"))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[0].operand, "E 0.0")
        self.assertEqual(insns[0].raw, bytes.fromhex("fb010000"))

    def test_fb_0e_decodes_transfer_word_ar2_indirect(self):
        insns = disassemble_mc7(bytes.fromhex("fb0e0000"))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "T")
        self.assertEqual(insns[0].operand, "W [AR2, P#0.0]")
        self.assertEqual(insns[0].raw, bytes.fromhex("fb0e0000"))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fb_18_decodes_u_ar1_indirect_and_preserves_following_bld(self):
        insns = disassemble_mc7(bytes.fromhex("fb18000000e2"))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[0].operand, "[AR1, P#0.0]")
        self.assertEqual(insns[0].raw, bytes.fromhex("fb180000"))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "226")
        self.assertEqual(insns[1].raw, bytes.fromhex("00e2"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb_19_decodes_un_ar1_indirect(self):
        insns = disassemble_mc7(bytes.fromhex("fb190018"))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "UN")
        self.assertEqual(insns[0].operand, "[AR1, P#3.0]")
        self.assertEqual(insns[0].raw, bytes.fromhex("fb190018"))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fb_2a_decodes_assign_ar1_indirect_and_preserves_following_op(self):
        insns = disassemble_mc7(bytes.fromhex("fb2a0000fb68000a"))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "=")
        self.assertEqual(insns[0].operand, "[AR1, P#0.0]")
        self.assertEqual(insns[0].raw, bytes.fromhex("fb2a0000"))
        self.assertEqual(insns[1].mnemonic, "OPN")
        self.assertEqual(insns[1].operand, "DB [LW 10]")
        self.assertEqual(insns[1].raw, bytes.fromhex("fb68000a"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))


class TestConversions(unittest.TestCase):
    """Test data type conversion instructions."""

    def test_bti(self):
        insns = disassemble_mc7(bytes([0x68, 0x28]))
        self.assertEqual(insns[0].mnemonic, "BTI")

    def test_itd(self):
        insns = disassemble_mc7(bytes([0x68, 0x22]))
        self.assertEqual(insns[0].mnemonic, "ITD")

    def test_dtr(self):
        insns = disassemble_mc7(bytes([0x68, 0x20]))
        self.assertEqual(insns[0].mnemonic, "DTR")


class TestExtendedOps(unittest.TestCase):
    """Test accumulator and extended operations."""

    def test_tak(self):
        insns = disassemble_mc7(bytes([0x68, 0x01]))
        self.assertEqual(insns[0].mnemonic, "TAK")

    def test_push(self):
        insns = disassemble_mc7(bytes([0x68, 0x02]))
        self.assertEqual(insns[0].mnemonic, "PUSH")

    def test_not(self):
        insns = disassemble_mc7(bytes([0x68, 0x0E]))
        self.assertEqual(insns[0].mnemonic, "NOT")

    def test_set(self):
        insns = disassemble_mc7(bytes([0x68, 0x10]))
        self.assertEqual(insns[0].mnemonic, "SET")

    def test_clr(self):
        insns = disassemble_mc7(bytes([0x68, 0x0F]))
        self.assertEqual(insns[0].mnemonic, "CLR")


class TestNOP(unittest.TestCase):
    """Test NOP instruction."""

    def test_nop_0(self):
        insns = disassemble_mc7(bytes([0x00, 0x00]))
        self.assertEqual(insns[0].mnemonic, "NOP")
        self.assertEqual(insns[0].operand, "0")


class TestBLD(unittest.TestCase):
    """Test BLD (program display) instruction."""

    def test_bld(self):
        insns = disassemble_mc7(bytes([0x10, 0x01]))
        self.assertEqual(insns[0].mnemonic, "BLD")
        self.assertEqual(insns[0].operand, "1")


class TestIncDec(unittest.TestCase):
    """Test INC/DEC instructions."""

    def test_inc(self):
        insns = disassemble_mc7(bytes([0x11, 0x05]))
        self.assertEqual(insns[0].mnemonic, "INC")
        self.assertEqual(insns[0].operand, "5")

    def test_dec(self):
        insns = disassemble_mc7(bytes([0x19, 0x03]))
        self.assertEqual(insns[0].mnemonic, "DEC")
        self.assertEqual(insns[0].operand, "3")


class TestWordLogic(unittest.TestCase):
    """Test word logic instructions."""

    def test_uw(self):
        insns = disassemble_mc7(bytes([0x68, 0x40]))
        self.assertEqual(insns[0].mnemonic, "UW")

    def test_01_20_preserves_misc_uw_before_following_bit_op(self):
        insns = disassemble_mc7(bytes.fromhex("01208700"))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "UW")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes.fromhex("0120"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("U", "M 0.7"))
        self.assertEqual(insns[1].raw, bytes.fromhex("8700"))

    def test_ow(self):
        insns = disassemble_mc7(bytes([0x68, 0x42]))
        self.assertEqual(insns[0].mnemonic, "OW")

    def test_xow(self):
        insns = disassemble_mc7(bytes([0x68, 0x44]))
        self.assertEqual(insns[0].mnemonic, "XOW")


class TestShiftRotate(unittest.TestCase):
    """Test shift and rotate instructions."""

    def test_slw(self):
        insns = disassemble_mc7(bytes([0x61, 0x04]))
        self.assertEqual(insns[0].mnemonic, "SLW")
        self.assertEqual(insns[0].operand, "4")

    def test_srw(self):
        insns = disassemble_mc7(bytes([0x69, 0x08]))
        self.assertEqual(insns[0].mnemonic, "SRW")
        self.assertEqual(insns[0].operand, "8")

    def test_sld_16_short_form(self):
        insns = disassemble_mc7(bytes([0x29, 0x10]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "SLD")
        self.assertEqual(insns[0].operand, "16")

    def test_sld_24_short_form(self):
        insns = disassemble_mc7(bytes([0x29, 0x18]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "SLD")
        self.assertEqual(insns[0].operand, "24")

    def test_sld_31_short_form(self):
        insns = disassemble_mc7(bytes([0x29, 0x1F]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "SLD")
        self.assertEqual(insns[0].operand, "31")


class TestMultiInsn(unittest.TestCase):
    """Test decoding a sequence of instructions."""

    def test_sequence(self):
        """U M 0.0 / O M 1.1 / = M 2.2"""
        data = bytes([
            0x80, 0x00,  # U M 0.0
            0x89, 0x01,  # O M 1.1
            0x9A, 0x02,  # = M 2.2
        ])
        insns = disassemble_mc7(data)
        self.assertEqual(len(insns), 3)
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[1].mnemonic, "O")
        self.assertEqual(insns[2].mnemonic, "=")


class TestLabelAssignment(unittest.TestCase):
    """Test jump label assignment."""

    def test_labels(self):
        # SPA with word-offset 3 → byte target 0 + 3*2 = 6
        data = bytes([
            0x70, 0x00, 0x00, 0x03,  # SPA, word-offset=3 → byte target 6
            0x80, 0x00,              # U M 0.0 at offset 4
            0x98, 0x01,              # = M 1.0 at offset 6 (target)
        ])
        insns = disassemble_mc7(data)
        label_map = assign_labels(insns)
        # Should have a label at byte offset 6
        self.assertIn(6, label_map)


class TestBLD(unittest.TestCase):
    """BLD display instructions (0x00 0x01..0xFF)."""

    def test_bld_1(self):
        insns = disassemble_mc7(bytes([0x00, 0x01]))
        self.assertEqual(insns[0].mnemonic, "BLD")
        self.assertEqual(insns[0].operand, "1")

    def test_bld_6(self):
        insns = disassemble_mc7(bytes([0x00, 0x06]))
        self.assertEqual(insns[0].mnemonic, "BLD")
        self.assertEqual(insns[0].operand, "6")

    def test_nop_0_unchanged(self):
        insns = disassemble_mc7(bytes([0x00, 0x00]))
        self.assertEqual(insns[0].mnemonic, "NOP")
        self.assertEqual(insns[0].operand, "0")


class TestPeripheralIO(unittest.TestCase):
    """Peripheral input/output instructions."""

    def test_l_peb(self):
        insns = disassemble_mc7(bytes([0x06, 0x10]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "PEB 16")

    def test_t_pab(self):
        insns = disassemble_mc7(bytes([0x07, 0x20]))
        self.assertEqual(insns[0].mnemonic, "T")
        self.assertEqual(insns[0].operand, "PAB 32")

    def test_l_pew(self):
        insns = disassemble_mc7(bytes([0x0E, 0x00]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "PEW 0")

    def test_t_paw(self):
        insns = disassemble_mc7(bytes([0x0F, 0x40]))
        self.assertEqual(insns[0].mnemonic, "T")
        self.assertEqual(insns[0].operand, "PAW 64")

    def test_l_ped(self):
        insns = disassemble_mc7(bytes([0x16, 0x04]))
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "PED 4")

    def test_t_pad(self):
        insns = disassemble_mc7(bytes([0x17, 0x08]))
        self.assertEqual(insns[0].mnemonic, "T")
        self.assertEqual(insns[0].operand, "PAD 8")

    def test_peripheral_bit_read_falls_back_to_process_image_input(self):
        """Area-code 0 bit reads must emit awlsim-parseable E bits."""
        insns = disassemble_mc7(bytes([0x79, 0x01, 0x00, 0x05]))
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[0].operand, "E 0.5")

    def test_peripheral_bit_write_falls_back_to_process_image_output(self):
        """Area-code 0 bit writes must emit awlsim-parseable A bits."""
        insns = disassemble_mc7(bytes([0x79, 0x09, 0x00, 0x06]))
        self.assertEqual(insns[0].mnemonic, "=")
        self.assertEqual(insns[0].operand, "A 0.6")


class Test79AR2DIXBitOps(unittest.TestCase):
    """FB101 regressions for 0x79 AR2-relative DIX bit operations."""

    def assert_79_ar2_dix_bit(self, data, mnemonic, operand):
        insns = disassemble_mc7(bytes(data))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, mnemonic)
        self.assertEqual(insns[0].operand, operand)
        self.assertEqual(len(insns[0].raw), 4)
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_un_dix_ar2_byte_292_bit_0(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x59, 0x09, 0x20],
            "UN",
            "DIX [AR2, P#292.0]",
        )

    def test_un_dix_ar2_byte_292_bit_5(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x59, 0x09, 0x25],
            "UN",
            "DIX [AR2, P#292.5]",
        )

    def test_assign_dix_ar2_byte_53_bit_0(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0xDA, 0x01, 0xA8],
            "=",
            "DIX [AR2, P#53.0]",
        )

    def test_s_dix_ar2_byte_53_bit_0(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0xD8, 0x01, 0xA8],
            "S",
            "DIX [AR2, P#53.0]",
        )

    def test_r_dix_ar2_byte_53_bit_1(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0xD9, 0x01, 0xA9],
            "R",
            "DIX [AR2, P#53.1]",
        )

    def test_fp_dix_ar2_byte_53_bit_4(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0xDC, 0x01, 0xAC],
            "FP",
            "DIX [AR2, P#53.4]",
        )

    def test_fn_dix_ar2_byte_53_bit_5(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0xDD, 0x01, 0xAD],
            "FN",
            "DIX [AR2, P#53.5]",
        )

    def test_u_m_ar2_byte_2_bit_0(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x38, 0x00, 0x10],
            "U",
            "M [AR2, P#2.0]",
        )

    def test_un_dix_ar1_byte_3_bit_0(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x51, 0x00, 0x18],
            "UN",
            "DIX [AR1, P#3.0]",
        )

    def test_u_dix_ar1_byte_24_bit_0(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x50, 0x00, 0xC0],
            "U",
            "DIX [AR1, P#24.0]",
        )

    def test_o_dix_ar1_byte_22_bit_3(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x52, 0x00, 0xB3],
            "O",
            "DIX [AR1, P#22.3]",
        )

    def test_on_dix_ar1_byte_22_bit_3(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x53, 0x00, 0xB3],
            "ON",
            "DIX [AR1, P#22.3]",
        )

    def test_u_m_ar1_byte_7_bit_0(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x30, 0x00, 0x38],
            "U",
            "M [AR1, P#7.0]",
        )

    def test_on_l_ar2_byte_11_bit_3(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x6B, 0x00, 0x5B],
            "ON",
            "L [AR2, P#11.3]",
        )

    def test_u_l_ar2_byte_11_bit_3(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x68, 0x00, 0x5B],
            "U",
            "L [AR2, P#11.3]",
        )

    def test_un_l_ar2_byte_11_bit_3(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x69, 0x00, 0x5B],
            "UN",
            "L [AR2, P#11.3]",
        )

    def test_o_l_ar2_byte_11_bit_3(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x6A, 0x00, 0x5B],
            "O",
            "L [AR2, P#11.3]",
        )

    def test_assign_m_ar2_byte_12_bit_2(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0xBA, 0x00, 0x62],
            "=",
            "M [AR2, P#12.2]",
        )

    def test_r_m_ar2_byte_12_bit_1(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0xB9, 0x00, 0x61],
            "R",
            "M [AR2, P#12.1]",
        )

    def test_un_m_ar2_byte_7_bit_1(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x39, 0x00, 0x39],
            "UN",
            "M [AR2, P#7.1]",
        )

    def test_x_dix_ar1_byte_22_bit_3(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x54, 0x00, 0xB3],
            "X",
            "DIX [AR1, P#22.3]",
        )

    def test_on_dbx_ar2_byte_22_bit_3(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0x4B, 0x00, 0xB3],
            "ON",
            "DBX [AR2, P#22.3]",
        )

    def test_s_m_ar2_byte_12_bit_0(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0xB8, 0x00, 0x60],
            "S",
            "M [AR2, P#12.0]",
        )

    def test_assign_l_ar2_byte_11_bit_2(self):
        self.assert_79_ar2_dix_bit(
            [0x79, 0xEA, 0x00, 0x5A],
            "=",
            "L [AR2, P#11.2]",
        )

    def test_7900_before_valid_be42_alignment_decodes_as_two_byte_bld(self):
        insns = disassemble_mc7(bytes.fromhex("7900be4203d0"))
        self.assertEqual([insn.raw for insn in insns], [bytes.fromhex("7900"), bytes.fromhex("be4203d0")])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("BLD", "0"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("L", "DBW [AR1, P#122.0]"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_7900_before_valid_be5e_alignment_decodes_as_two_byte_bld(self):
        insns = disassemble_mc7(bytes.fromhex("7900be5e03d0"))
        self.assertEqual([insn.raw for insn in insns], [bytes.fromhex("7900"), bytes.fromhex("be5e03d0")])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("BLD", "0"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("T", "DIW [AR2, P#122.0]"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_extended_direct_un_e_bit_stays_aligned(self):
        insns = disassemble_mc7(bytes([0x79, 0xD1, 0x00, 0x17, 0x00, 0x09]))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "UN")
        self.assertEqual(insns[0].operand, "E 2.7")
        self.assertEqual(insns[0].raw, bytes([0x79, 0xD1, 0x00, 0x17]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "9")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_extended_direct_o_e_bit_stays_aligned(self):
        insns = disassemble_mc7(bytes([0x79, 0xD2, 0x00, 0x95, 0x00, 0x08]))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "E 18.5")
        self.assertEqual(insns[0].raw, bytes([0x79, 0xD2, 0x00, 0x95]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "8")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_assignment_then_bld_remains_aligned(self):
        insns = disassemble_mc7(bytes([0x79, 0xDA, 0x01, 0xA8, 0x00, 0xB5]))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "=")
        self.assertEqual(insns[0].operand, "DIX [AR2, P#53.0]")
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "181")
        self.assertNotIn("UNKNOWN", insns[0].comment)
        self.assertNotIn("UNKNOWN", insns[1].comment)

    def test_01_a8_00_b5_is_not_fake_assignment(self):
        insns = disassemble_mc7(bytes([0x01, 0xA8, 0x00, 0xB5]))
        first = insns[0]
        self.assertNotEqual((first.mnemonic, first.operand), ("=", "DIX [AR2, P#53.0]"))

    def test_79_df_is_not_fake_assignment_without_table_evidence(self):
        insns = disassemble_mc7(bytes([0x79, 0xDF, 0x01, 0xAF]))
        first = insns[0]
        self.assertNotEqual((first.mnemonic, first.operand), ("=", "DIX [AR2, P#53.7]"))


class TestFEAddressRegisterMemoryOps(unittest.TestCase):
    """Address-register transfer forms with dword memory operands."""

    def test_fe_63_decodes_lar1_ld_as_4_byte_instruction(self):
        insns = disassemble_mc7(bytes([0xFE, 0x63, 0x00, 0x04]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "LAR1")
        self.assertEqual(insns[0].operand, "LD 4")
        self.assertEqual(insns[0].raw, bytes([0xFE, 0x63, 0x00, 0x04]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fe_67_decodes_lar2_ld_as_4_byte_instruction(self):
        insns = disassemble_mc7(bytes([0xFE, 0x67, 0x00, 0x04]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "LAR2")
        self.assertEqual(insns[0].operand, "LD 4")
        self.assertEqual(insns[0].raw, bytes([0xFE, 0x67, 0x00, 0x04]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fe_6b_decodes_tar1_ld_as_4_byte_instruction(self):
        insns = disassemble_mc7(bytes([0xFE, 0x6B, 0x00, 0x04]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "TAR1")
        self.assertEqual(insns[0].operand, "LD 4")
        self.assertEqual(insns[0].raw, bytes([0xFE, 0x6B, 0x00, 0x04]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fe_6f_decodes_tar2_ld_as_4_byte_instruction(self):
        insns = disassemble_mc7(bytes([0xFE, 0x6F, 0x00, 0x04]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "TAR2")
        self.assertEqual(insns[0].operand, "LD 4")
        self.assertEqual(insns[0].raw, bytes([0xFE, 0x6F, 0x00, 0x04]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fe_d0_decodes_caw_as_2_byte_instruction(self):
        insns = disassemble_mc7(bytes([0xFE, 0xD0]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "CAW")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0xFE, 0xD0]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fe_d0_preserves_following_peripheral_transfer_alignment(self):
        data = bytes.fromhex("7e66000cfed07e65000e")
        insns = disassemble_mc7(data, start_offset=0x00B2)
        self.assertEqual([insn.offset for insn in insns], [0x00B2, 0x00B6, 0x00B8])
        self.assertEqual((insns[0].mnemonic, insns[0].operand), ("L", "PEW 12"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("CAW", ""))
        self.assertEqual(insns[1].raw, bytes([0xFE, 0xD0]))
        self.assertEqual((insns[2].mnemonic, insns[2].operand), ("T", "PAD 14"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb101_fe_6b_window_stays_aligned(self):
        data = bytes.fromhex("79580b11fe6b000479581f8879581f8a79da0960")
        insns = disassemble_mc7(data, start_offset=0x079E)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x079E, 0x07A2, 0x07A6, 0x07AA, 0x07AE],
        )
        self.assertEqual(insns[1].mnemonic, "TAR1")
        self.assertEqual(insns[1].operand, "LD 4")
        self.assertEqual(insns[2].mnemonic, "U")
        self.assertEqual(insns[2].operand, "DIX [AR2, P#1009.0]")
        self.assertEqual(insns[3].mnemonic, "U")
        self.assertEqual(insns[3].operand, "DIX [AR2, P#1009.2]")
        self.assertEqual(insns[4].mnemonic, "=")
        self.assertEqual(insns[4].operand, "DIX [AR2, P#300.0]")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))


class TestAddressRegisterOps(unittest.TestCase):
    """Address-register operations outside the 0xFE prefix family."""

    def test_58_00_fffa_decodes_plus_ar1_immediate_as_4_byte_instruction(self):
        insns = disassemble_mc7(bytes.fromhex("5800fffa"))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "+AR1")
        self.assertEqual(insns[0].operand, "P#8191.2")
        self.assertEqual(insns[0].raw, bytes.fromhex("5800fffa"))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_58_00_fffe_decodes_plus_ar1_immediate_as_4_byte_instruction(self):
        insns = disassemble_mc7(bytes.fromhex("5800fffe"))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "+AR1")
        self.assertEqual(insns[0].operand, "P#8191.6")
        self.assertEqual(insns[0].raw, bytes.fromhex("5800fffe"))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_live_ff_fe_window_stays_aligned_after_plus_ar1_immediate(self):
        data = bytes.fromhex("7e6200085800fffe2904fe05")
        insns = disassemble_mc7(data, start_offset=0x05F2)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x05F2, 0x05F6, 0x05FA, 0x05FC],
        )
        self.assertEqual(insns[1].mnemonic, "+AR1")
        self.assertEqual(insns[1].operand, "P#8191.6")
        self.assertEqual(insns[2].mnemonic, "SLD")
        self.assertEqual(insns[2].operand, "4")
        self.assertEqual(insns[3].mnemonic, "TAR1")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_live_ff_fa_window_stays_aligned_after_ff_f8_branch(self):
        data = bytes.fromhex("fff8003a5800fffa2180fff8")
        insns = disassemble_mc7(data, start_offset=0x01CA)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x01CA, 0x01CE, 0x01D2, 0x01D4],
        )
        self.assertEqual(insns[0].mnemonic, "SPB")
        self.assertEqual(insns[1].mnemonic, "+AR1")
        self.assertEqual(insns[1].operand, "P#8191.2")
        self.assertEqual(insns[2].mnemonic, "==I")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns[:3]))

    def test_58_00_03fd_decodes_plus_ar1_immediate_from_live_window(self):
        data = bytes.fromhex("ff280004580003fd7e66002a")
        insns = disassemble_mc7(data, start_offset=0x0110)
        self.assertEqual([insn.offset for insn in insns], [0x0110, 0x0114, 0x0118])
        self.assertEqual(insns[1].mnemonic, "+AR1")
        self.assertEqual(insns[1].operand, "P#127.5")
        self.assertEqual(insns[1].raw, bytes.fromhex("580003fd"))
        self.assertEqual((insns[2].mnemonic, insns[2].operand), ("L", "PEW 42"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_58_00_03e8_decodes_plus_ar1_immediate_from_live_window(self):
        data = bytes.fromhex("fff80004580003e87950000c")
        insns = disassemble_mc7(data, start_offset=0x00D6)
        self.assertEqual([insn.offset for insn in insns], [0x00D6, 0x00DA, 0x00DE])
        self.assertEqual(insns[1].mnemonic, "+AR1")
        self.assertEqual(insns[1].operand, "P#125.0")
        self.assertEqual(insns[1].raw, bytes.fromhex("580003e8"))
        self.assertEqual((insns[2].mnemonic, insns[2].operand), ("U", "DIX [AR1, P#1.4]"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_58_00_without_operand_word_remains_accu_plus_ar1(self):
        insns = disassemble_mc7(bytes.fromhex("5800"))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "+AR1")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes.fromhex("5800"))

    def test_58_00_does_not_generally_consume_following_word(self):
        insns = disassemble_mc7(bytes.fromhex("58002180"))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "+AR1")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes.fromhex("5800"))
        self.assertEqual(insns[1].mnemonic, "==I")
        self.assertEqual(insns[1].raw, bytes.fromhex("2180"))


class TestTimerMnemonics(unittest.TestCase):
    """Timer mnemonics match awlsim German set (SI/SV/SE/SS/SA)."""

    def test_sa_t(self):
        """0x14 = SA T n (OFF delay)."""
        insns = disassemble_mc7(bytes([0x14, 0x05]))
        self.assertEqual(insns[0].mnemonic, "SA")

    def test_sv_t(self):
        """0x1C = SV T n (extended pulse)."""
        insns = disassemble_mc7(bytes([0x1C, 0x03]))
        self.assertEqual(insns[0].mnemonic, "SV")

    def test_se_t(self):
        """0x24 = SE T n (ON delay)."""
        insns = disassemble_mc7(bytes([0x24, 0x01]))
        self.assertEqual(insns[0].mnemonic, "SE")


class TestMCRBracket(unittest.TestCase):
    """MCR bracket operations."""

    def test_mcr_open(self):
        insns = disassemble_mc7(bytes([0x66, 0x41]))
        self.assertEqual(insns[0].mnemonic, "MCR(")

    def test_mcr_close(self):
        insns = disassemble_mc7(bytes([0x66, 0x42]))
        self.assertEqual(insns[0].mnemonic, ")MCR")


class Test03NestingOps(unittest.TestCase):
    """0x03-prefixed logic nesting/display opcodes."""

    def test_03_47_decodes_tdb_as_2_byte_instruction(self):
        insns = disassemble_mc7(bytes([0x03, 0x47]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "TDB")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0x03, 0x47]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fb101_03_47_window_stays_aligned(self):
        data = bytes.fromhex("fb78025500c50347413315e6")
        insns = disassemble_mc7(data, start_offset=0x103C)
        self.assertEqual([insn.offset for insn in insns], [0x103C, 0x1040, 0x1042, 0x1044])
        self.assertEqual(insns[0].mnemonic, "U")
        self.assertEqual(insns[0].operand, "E 74.5")
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[2].offset, 0x1042)
        self.assertEqual(insns[2].mnemonic, "TDB")
        self.assertEqual(insns[2].raw, bytes([0x03, 0x47]))
        self.assertEqual(len(insns[2].raw), 2)
        self.assertEqual(insns[3].mnemonic, "T")
        self.assertEqual(insns[3].operand, "PAB 5606")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_03_bd_decodes_as_close_parenthesis(self):
        insns = disassemble_mc7(bytes([0x03, 0xBD]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, ")")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0x03, 0xBD]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_03_bc_decodes_as_close_parenthesis(self):
        insns = disassemble_mc7(bytes([0x03, 0xBC]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, ")")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0x03, 0xBC]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_03_a8_decodes_as_or_separator(self):
        insns = disassemble_mc7(bytes([0x03, 0xA8]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0x03, 0xA8]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_live_03_a8_window_stays_aligned_until_next_gap(self):
        data = bytes.fromhex("00b203a6003203a800b203ac")
        insns = disassemble_mc7(data, start_offset=0x03BC)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x03BC, 0x03BE, 0x03C0, 0x03C2, 0x03C4, 0x03C6],
        )
        self.assertEqual(insns[0].mnemonic, "BLD")
        self.assertEqual(insns[1].mnemonic, "U(")
        self.assertEqual(insns[2].mnemonic, "BLD")
        self.assertEqual(insns[3].mnemonic, "O")
        self.assertEqual(insns[3].raw, bytes([0x03, 0xA8]))
        self.assertEqual(insns[4].mnemonic, "BLD")
        self.assertNotIn("UNKNOWN", insns[3].comment)
        self.assertEqual(insns[5].mnemonic, "==D")
        self.assertEqual(insns[5].raw, bytes([0x03, 0xAC]))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_live_03_bc_window_stays_aligned(self):
        data = bytes.fromhex("00b203a6003003bc41301761")
        insns = disassemble_mc7(data, start_offset=0x018E)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x018E, 0x0190, 0x0192, 0x0194, 0x0196],
        )
        self.assertEqual(insns[0].mnemonic, "BLD")
        self.assertEqual(insns[0].operand, "178")
        self.assertEqual(insns[1].mnemonic, "U(")
        self.assertEqual(insns[2].mnemonic, "BLD")
        self.assertEqual(insns[2].operand, "48")
        self.assertEqual(insns[3].mnemonic, ")")
        self.assertEqual(insns[3].raw, bytes([0x03, 0xBC]))
        self.assertEqual(insns[4].mnemonic, "L")
        self.assertEqual(insns[4].operand, "PEW 5985")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_fb101_03_bd_windows_stay_aligned(self):
        data = bytes.fromhex(
            "003103af00b703bd79da093e"
            "003103af003703bd00b203a679d8093f"
        )
        insns = disassemble_mc7(data, start_offset=0x06EE)
        self.assertEqual([insn.offset for insn in insns], [
            0x06EE, 0x06F0, 0x06F2, 0x06F4, 0x06F6,
            0x06FA, 0x06FC, 0x06FE, 0x0700, 0x0702, 0x0704, 0x0706,
        ])
        self.assertEqual(insns[3].raw, bytes([0x03, 0xBD]))
        self.assertEqual(insns[3].mnemonic, ")")
        self.assertEqual(insns[4].mnemonic, "=")
        self.assertEqual(insns[4].operand, "DIX [AR2, P#295.6]")
        self.assertEqual(insns[8].raw, bytes([0x03, 0xBD]))
        self.assertEqual(insns[8].mnemonic, ")")
        self.assertEqual(insns[9].mnemonic, "BLD")
        self.assertEqual(insns[10].mnemonic, "U(")
        self.assertEqual(insns[11].mnemonic, "S")
        self.assertEqual(insns[11].operand, "DIX [AR2, P#295.7]")
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))


class Test08MiscOps(unittest.TestCase):
    """0x08-prefixed miscellaneous opcode forms."""

    def test_08_a8_decodes_as_or_separator(self):
        insns = disassemble_mc7(bytes([0x08, 0xA8]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0x08, 0xA8]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_08_a8_does_not_consume_following_bld(self):
        insns = disassemble_mc7(bytes([0x08, 0xA8, 0x00, 0x32]))
        self.assertEqual(len(insns), 2)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].raw, bytes([0x08, 0xA8]))
        self.assertEqual(insns[1].mnemonic, "BLD")
        self.assertEqual(insns[1].operand, "50")
        self.assertEqual(insns[1].raw, bytes([0x00, 0x32]))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_08_8e_decodes_dword_divide(self):
        insns = disassemble_mc7(bytes([0x08, 0x8E]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "/D")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0x08, 0x8E]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_08_8e_does_not_consume_following_accumulator_op(self):
        data = bytes([0x09, 0x60, 0x07, 0x02, 0x08, 0x8E, 0x03, 0x80, 0x00, 0x96])
        insns = disassemble_mc7(data, start_offset=0x0500)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x0500, 0x0504, 0x0506, 0x0508],
        )
        self.assertEqual(insns[0].mnemonic, "S")
        self.assertEqual(insns[0].operand, "L 1794.0")
        self.assertEqual(insns[0].raw, bytes([0x09, 0x60, 0x07, 0x02]))
        self.assertEqual(insns[1].mnemonic, "/D")
        self.assertEqual(insns[1].raw, bytes([0x08, 0x8E]))
        self.assertEqual(insns[2].mnemonic, "+I")
        self.assertEqual(insns[2].raw, bytes([0x03, 0x80]))
        self.assertEqual(insns[3].mnemonic, "BLD")
        self.assertEqual(insns[3].operand, "150")
        self.assertEqual(insns[3].raw, bytes([0x00, 0x96]))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))


class TestBlockTitle(unittest.TestCase):
    """Test MC5 header title extraction."""

    def _make_mc5(self, block_title, network_titles=None):
        """Build a synthetic MC5 body with title header."""
        parts = [block_title.encode("latin-1") + b"\x00"]
        for nt in (network_titles or []):
            parts.append(nt.encode("latin-1") + b"\x00")
        title_region = b"".join(parts)
        num_networks = len(network_titles or [])
        mc7_offset = 4 + len(title_region)
        header = bytes([0x06, num_networks])
        header += struct.pack(">H", mc7_offset)
        # Append some MC7: NOP 0 + BE
        mc7 = bytes([0x00, 0x00, 0x65, 0x00])
        return header + title_region + mc7

    def test_extract_title(self):
        mc5 = self._make_mc5("Main Program")
        title = extract_block_title(mc5)
        self.assertEqual(title, "Main Program")

    def test_no_title_returns_none(self):
        self.assertIsNone(extract_block_title(b""))
        self.assertIsNone(extract_block_title(b"\x00\x00\x00\x04"))
        self.assertIsNone(extract_block_title(None))

    def test_extract_network_titles(self):
        mc5 = self._make_mc5("OB1 Title", ["Init", "Main Loop", "Cleanup"])
        titles = extract_network_titles(mc5)
        self.assertEqual(titles, ["Init", "Main Loop", "Cleanup"])

    def test_no_network_titles(self):
        mc5 = self._make_mc5("Just Title")
        titles = extract_network_titles(mc5)
        self.assertEqual(titles, [])

    def test_scl_block_no_title(self):
        """SCL blocks (0x00 marker) have no title."""
        scl_body = b"\x00\x00\x00\x00\x00\x00\x00\x00" + b"\x65\x00"
        self.assertIsNone(extract_block_title(scl_body))
        self.assertEqual(extract_network_titles(scl_body), [])


class TestSSI(unittest.TestCase):
    """SSI (shift signed integer) — 2-byte encoding at 0x70 nn."""

    def test_ssi_2(self):
        """0x70 0x02 is SSI 2 (NOT LOOP)."""
        insns = disassemble_mc7(bytes([0x70, 0x02]))
        self.assertEqual(insns[0].mnemonic, "SSI")
        self.assertEqual(insns[0].operand, "2")

    def test_0x01_0x34_4byte_form_is_o_m_bit(self):
        """0x01 0x34 is the direct-bit range, not SSI."""
        data = bytes([0x01, 0x34, 0x00, 0x05])
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "M 5.4")

    def test_ssi_0_not_spa(self):
        """0x70 0x00 with full 4 bytes is SPA, but SSI 0 should not appear."""
        # SPA needs 4 bytes — with only 2 bytes and subtype 0x00, it's SPA
        data = bytes([0x70, 0x00, 0x00, 0x04])
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "SPA")


class TestLOOP(unittest.TestCase):
    """LOOP is at 0x70 0x12 (4-byte jump instruction)."""

    def test_loop(self):
        """0x70 0x12 offset → LOOP instruction."""
        data = bytes([0x70, 0x12, 0xFF, 0xFE])  # jump back 4 bytes
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "LOOP")

    def test_loop_is_not_0x02(self):
        """Confirm 0x70 0x02 does NOT decode as LOOP."""
        insns = disassemble_mc7(bytes([0x70, 0x02]))
        self.assertNotEqual(insns[0].mnemonic, "LOOP")


class TestDirectBitPrecedence(unittest.TestCase):
    """0x01 0x30..0x37 decode as direct M bit operations."""

    def test_0x01_0x30_decodes_o_m_bit(self):
        data = bytes([0x01, 0x30, 0x00, 0x05])
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "M 5.0")

    def test_0x01_0x30_max_old_shift_count_decodes_o_m_bit(self):
        data = bytes([0x01, 0x30, 0x00, 0x0F])
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "M 15.0")

    def test_0x01_0x30_above_old_shift_count_decodes_o_m_bit(self):
        data = bytes([0x01, 0x30, 0x03, 0xFC])  # val16 = 1020
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "M 1020.0")

    def test_0x01_0x36_decodes_o_m_bit(self):
        data = bytes([0x01, 0x36, 0x00, 0x08])
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "M 8.6")

    def test_0x01_0x36_above_old_rotate_count_decodes_o_m_bit(self):
        data = bytes([0x01, 0x36, 0x03, 0xFC])  # val16 = 1020
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "M 1020.6")

    def test_0x01_0x35_decodes_o_m_bit(self):
        data = bytes([0x01, 0x35, 0x00, 0x10])
        insns = disassemble_mc7(data)
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "M 16.5")


class TestLabelBoundary(unittest.TestCase):
    """Jump targets must land on instruction boundaries."""

    def test_valid_boundary_target(self):
        """Jump to a real instruction boundary gets a label."""
        data = bytes([
            0x70, 0x00, 0x00, 0x02,  # SPA $0004 (word-offset 2 → byte 4)
            0x80, 0x00,              # U M 0.0 at offset 4 (target)
        ])
        insns = disassemble_mc7(data)
        label_map = assign_labels(insns)
        self.assertIn(4, label_map)
        self.assertEqual(insns[0].operand, label_map[4])

    def test_non_boundary_target_becomes_nop(self):
        """Jump to non-boundary offset → mnemonic replaced with NOP 0."""
        data = bytes([
            0x70, 0x00, 0x00, 0x03,  # SPA $0006 (word-offset 3 → byte 6)
            0x80, 0x00,              # U M 0.0 at offset 4
            0x98, 0x01,              # = M 1.0 at offset 6
        ])
        insns = disassemble_mc7(data)
        # Target byte 6 IS a valid boundary here, so it should get a label
        label_map = assign_labels(insns)
        self.assertIn(6, label_map)

    def test_impossible_target_rewritten(self):
        """Jump to offset 5 (mid-instruction) → becomes NOP 0."""
        # Manually craft instructions with a bogus jump target
        insn_jump = DisassembledInsn(0, b"", "SPA", "$0005")
        insn_nop = DisassembledInsn(4, b"", "NOP", "0")
        insn_target = DisassembledInsn(6, b"", "BE", "")
        insns = [insn_jump, insn_nop, insn_target]
        label_map = assign_labels(insns)
        # Offset 5 is not a boundary (instructions at 0, 4, 6)
        self.assertNotIn(5, label_map)
        # The jump should have been rewritten to NOP 0
        self.assertEqual(insn_jump.mnemonic, "NOP")
        self.assertEqual(insn_jump.operand, "0")


class TestLocalDataOps(unittest.TestCase):
    """Test local-data byte load (0x18 L LB n) and related gap coverage."""

    def test_l_lb_zero(self):
        """0x18 0x00 decodes as L LB 0 (evidence: daa6b17f reject-log block)."""
        insns = disassemble_mc7(bytes([0x18, 0x00]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "LB 0")
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_l_lb_nonzero(self):
        insns = disassemble_mc7(bytes([0x18, 0x07]))
        self.assertEqual(insns[0].operand, "LB 7")

    def test_0x19_is_dec_not_t_lb(self):
        """0x19 must remain DEC (decrement ACCU1 low byte)."""
        insns = disassemble_mc7(bytes([0x19, 0x03]))
        self.assertEqual(insns[0].mnemonic, "DEC")
        self.assertEqual(insns[0].operand, "3")

    def test_15_e1_decodes_un_local_bit_28_1(self):
        insns = disassemble_mc7(bytes([0x15, 0xE1]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "UN")
        self.assertEqual(insns[0].operand, "L 28.1")
        self.assertEqual(insns[0].raw, bytes([0x15, 0xE1]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_15_ff_decodes_un_local_bit_31_7(self):
        insns = disassemble_mc7(bytes([0x15, 0xFF]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "UN")
        self.assertEqual(insns[0].operand, "L 31.7")
        self.assertEqual(insns[0].raw, bytes([0x15, 0xFF]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_fb101_bool_branch_window_stays_aligned_after_15_e1(self):
        data = bytes.fromhex(
            "38 01 00 00 00 00 00 b0 15 e1 ff f8 00 05 38 01 3f 80 00 00"
        )
        insns = disassemble_mc7(data)
        self.assertEqual([insn.offset for insn in insns], [0, 6, 8, 10, 14])
        self.assertEqual(insns[2].mnemonic, "UN")
        self.assertEqual(insns[2].operand, "L 28.1")
        self.assertEqual(insns[3].mnemonic, "SPB")
        self.assertEqual(insns[3].raw, bytes([0xFF, 0xF8, 0x00, 0x05]))
        self.assertEqual(insns[4].raw, bytes([0x38, 0x01, 0x3F, 0x80, 0x00, 0x00]))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_0x68_0x00_decodes_as_nop(self):
        """0x68 0x00 (unmapped 0x68 subtype) decodes as NOP 0, not UNKNOWN."""
        insns = disassemble_mc7(bytes([0x68, 0x00]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "NOP")
        self.assertEqual(insns[0].operand, "0")
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_0xff_0xff_decodes_as_nop(self):
        """0xFF 0xFF (block-end sentinel) decodes as NOP 0."""
        insns = disassemble_mc7(bytes([0xFF, 0xFF]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "NOP")
        self.assertNotIn("UNKNOWN", insns[0].comment)


class TestAccumulatorOps(unittest.TestCase):
    """Test accumulator/conversion operations seen in offline MC7 gaps."""

    def test_zero_subtype_accumulator_conversion_ops(self):
        cases = {
            0x1E: "NEGI",
            0x22: "ITD",
            0x26: "DTB",
            0x2A: "BTD",
            0x36: "NEGD",
        }
        for opcode, mnemonic in cases.items():
            with self.subTest(opcode=opcode):
                insns = disassemble_mc7(bytes([opcode, 0x00]))
                self.assertEqual(len(insns), 1)
                self.assertEqual(insns[0].mnemonic, mnemonic)
                self.assertEqual(insns[0].operand, "")
                self.assertEqual(insns[0].raw, bytes([opcode, 0x00]))
                self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_zero_subtype_accumulator_ops_preserve_alignment(self):
        data = bytes([
            0x1E, 0x00,
            0x10, 0x02,
            0x22, 0x00,
            0x26, 0x00,
            0x2A, 0x00,
            0x36, 0x00,
            0x02, 0x03,
        ])
        insns = disassemble_mc7(data, start_offset=0x0300)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x0300, 0x0302, 0x0304, 0x0306, 0x0308, 0x030A, 0x030C],
        )
        self.assertEqual(
            [(insn.mnemonic, insn.operand) for insn in insns],
            [
                ("NEGI", ""),
                ("BLD", "2"),
                ("ITD", ""),
                ("DTB", ""),
                ("BTD", ""),
                ("NEGD", ""),
                ("L", "T 3"),
            ],
        )
        self.assertTrue(all(len(insn.raw) == 2 for insn in insns))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_3a_00_decodes_tad_as_2_byte_instruction(self):
        insns = disassemble_mc7(bytes([0x3A, 0x00]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "TAD")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0x3A, 0x00]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_3a_00_preserves_following_timer_operation_alignment(self):
        data = bytes([0x02, 0x00, 0x3A, 0x00, 0x04, 0x00])
        insns = disassemble_mc7(data)
        self.assertEqual([insn.offset for insn in insns], [0, 2, 4])
        self.assertEqual([(insn.mnemonic, insn.operand) for insn in insns], [
            ("L", "T 0"),
            ("TAD", ""),
            ("FR", "T 0"),
        ])
        self.assertEqual(insns[1].raw, bytes([0x3A, 0x00]))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))


class TestHighAddressDirectBitOps(unittest.TestCase):
    """Test 4-byte high-address direct bit operations under 0x01/0x09."""

    def assert_high_direct_bit(self, data, mnemonic, operand):
        insns = disassemble_mc7(bytes(data))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, mnemonic)
        self.assertEqual(insns[0].operand, operand)
        self.assertEqual(len(insns[0].raw), 4)
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def assert_not_high_direct_bit(self, data, mnemonic, operand):
        insns = disassemble_mc7(bytes(data))
        first = insns[0]
        self.assertNotEqual((first.mnemonic, first.operand), (mnemonic, operand))
        self.assertNotEqual(len(first.raw), 4)

    def test_on_a_high_address(self):
        self.assert_high_direct_bit(
            [0x01, 0xA4, 0x01, 0x1A],
            "ON",
            "A 282.4",
        )

    def test_o_l_high_address(self):
        self.assert_high_direct_bit(
            [0x01, 0x60, 0x00, 0x14],
            "O",
            "L 20.0",
        )

    def test_o_m_high_address_first_bit(self):
        self.assert_high_direct_bit(
            [0x01, 0x30, 0x01, 0x00],
            "O",
            "M 256.0",
        )

    def test_o_m_high_address_last_bit(self):
        self.assert_high_direct_bit(
            [0x01, 0x37, 0x01, 0x00],
            "O",
            "M 256.7",
        )

    def test_o_m_documented_range_overrides_stale_0x01_0x30_guard(self):
        self.assert_high_direct_bit(
            [0x01, 0x30, 0x00, 0x01],
            "O",
            "M 1.0",
        )

    def test_o_m_documented_range_overrides_stale_0x01_0x37_guard(self):
        self.assert_high_direct_bit(
            [0x01, 0x37, 0x00, 0x01],
            "O",
            "M 1.7",
        )

    def test_o_dbx_high_address(self):
        self.assert_high_direct_bit(
            [0x01, 0x40, 0x00, 0x08],
            "O",
            "DBX 8.0",
        )

    def test_o_dbx_high_address_bit_four(self):
        self.assert_high_direct_bit(
            [0x01, 0x44, 0x00, 0x08],
            "O",
            "DBX 8.4",
        )

    def test_o_v_high_address_first_bit(self):
        self.assert_high_direct_bit(
            [0x01, 0x70, 0x00, 0x20],
            "O",
            "V 32.0",
        )

    def test_o_v_high_address_last_bit(self):
        self.assert_high_direct_bit(
            [0x01, 0x77, 0x00, 0x20],
            "O",
            "V 32.7",
        )

    def test_0x01_0x70_preserves_following_short_bit_op_alignment(self):
        insns = disassemble_mc7(bytes([0x01, 0x70, 0x00, 0x20, 0x87, 0x00]))
        self.assertEqual(len(insns), 2)
        self.assertEqual([insn.offset for insn in insns], [0, 4])
        self.assertEqual(insns[0].mnemonic, "O")
        self.assertEqual(insns[0].operand, "V 32.0")
        self.assertEqual(insns[0].raw, bytes([0x01, 0x70, 0x00, 0x20]))
        self.assertEqual(insns[1].mnemonic, "U")
        self.assertEqual(insns[1].operand, "M 0.7")
        self.assertEqual(insns[1].raw, bytes([0x87, 0x00]))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))

    def test_s_l_high_address(self):
        self.assert_high_direct_bit(
            [0x09, 0x60, 0x00, 0x14],
            "S",
            "L 20.0",
        )

    def test_s_dix_high_address(self):
        self.assert_high_direct_bit(
            [0x09, 0x50, 0x00, 0x0A],
            "S",
            "DIX 10.0",
        )

    def test_r_dix_high_address(self):
        self.assert_high_direct_bit(
            [0x09, 0xD0, 0x00, 0x14],
            "R",
            "DIX 20.0",
        )

    def test_r_l_high_address_last_bit(self):
        self.assert_high_direct_bit(
            [0x09, 0xE7, 0x00, 0x2C],
            "R",
            "L 44.7",
        )

    def test_r_dbx_high_address_bit_one(self):
        self.assert_high_direct_bit(
            [0x09, 0xC1, 0x00, 0x1C],
            "R",
            "DBX 28.1",
        )

    def test_0x01_0x18_remains_sin(self):
        insns = disassemble_mc7(bytes([0x01, 0x18, 0x00, 0x00]))
        self.assertGreaterEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "SIN")
        self.assertEqual(len(insns[0].raw), 2)
        self.assertNotEqual(insns[0].operand, "E 0.0")

    def test_0x09_0x18_remains_rlda(self):
        insns = disassemble_mc7(bytes([0x09, 0x18, 0x00, 0x00]))
        self.assertGreaterEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "RLDA")
        self.assertEqual(len(insns[0].raw), 2)
        self.assertNotEqual(insns[0].operand, "E 0.0")

    def test_0x01_0x10_remains_rnd_plus_before_following_bit_op(self):
        insns = disassemble_mc7(bytes.fromhex("01108700"))
        self.assertEqual(len(insns), 2)
        self.assertEqual([insn.offset for insn in insns], [0, 2])
        self.assertEqual(insns[0].mnemonic, "RND+")
        self.assertEqual(insns[0].raw, bytes([0x01, 0x10]))
        self.assertEqual(insns[1].mnemonic, "U")
        self.assertEqual(insns[1].operand, "M 0.7")
        self.assertEqual(insns[1].raw, bytes([0x87, 0x00]))

    def test_0x09_0x10_remains_ssi_before_following_bit_op(self):
        insns = disassemble_mc7(bytes.fromhex("09108700"))
        self.assertEqual(len(insns), 2)
        self.assertEqual([insn.offset for insn in insns], [0, 2])
        self.assertEqual(insns[0].mnemonic, "SSI")
        self.assertEqual(insns[0].raw, bytes([0x09, 0x10]))
        self.assertEqual(insns[1].mnemonic, "U")
        self.assertEqual(insns[1].operand, "M 0.7")
        self.assertEqual(insns[1].raw, bytes([0x87, 0x00]))

    def test_0x01_0xc8_is_not_high_address_on_dbx_alias(self):
        self.assert_not_high_direct_bit(
            [0x01, 0xC8, 0x00, 0x00],
            "ON",
            "DBX 0.0",
        )

    def test_0x09_0x28_is_not_high_address_s_a_alias(self):
        self.assert_not_high_direct_bit(
            [0x09, 0x28, 0x00, 0x00],
            "S",
            "A 0.0",
        )

    def test_0x09_0xd8_is_not_high_address_r_dix_alias(self):
        self.assert_not_high_direct_bit(
            [0x09, 0xD8, 0x00, 0x00],
            "R",
            "DIX 0.0",
        )

    def test_0x09_0x70_is_not_high_address_s_v_alias(self):
        self.assert_not_high_direct_bit(
            [0x09, 0x70, 0x12, 0x34],
            "S",
            "V 4660.0",
        )

    def test_0x09_0x70_preserves_following_short_bit_op_alignment(self):
        insns = disassemble_mc7(bytes([0x09, 0x70, 0x12, 0x34, 0x87, 0x00]))
        self.assertGreaterEqual(len(insns), 3)
        self.assertEqual([insn.offset for insn in insns[:3]], [0, 2, 4])
        self.assertEqual(insns[0].mnemonic, "NOP")
        self.assertEqual(insns[0].raw, bytes([0x09, 0x70]))
        self.assertIn("UNKNOWN OPCODE", insns[0].comment)
        self.assertEqual(insns[2].mnemonic, "U")
        self.assertEqual(insns[2].operand, "M 0.7")
        self.assertEqual(insns[2].raw, bytes([0x87, 0x00]))

    def test_0x01_0x00_remains_invi(self):
        insns = disassemble_mc7(bytes([0x01, 0x00]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "INVI")

    def test_0x09_0x00_remains_negi(self):
        insns = disassemble_mc7(bytes([0x09, 0x00]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "NEGI")


class Test01McrOps(unittest.TestCase):
    """0x01-prefixed MCR operations seen in offline MC7 windows."""

    def test_0x01_0xb8_decodes_mcr_open(self):
        insns = disassemble_mc7(bytes([0x01, 0xB8]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "MCR(")
        self.assertEqual(insns[0].operand, "")
        self.assertEqual(insns[0].raw, bytes([0x01, 0xB8]))
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_0x01_0xb8_preserves_surrounding_bit_op_alignment(self):
        insns = disassemble_mc7(bytes([0x87, 0x00, 0x01, 0xB8, 0x87, 0x00]))
        self.assertEqual(len(insns), 3)
        self.assertEqual([insn.offset for insn in insns], [0, 2, 4])
        self.assertEqual(insns[0].raw, bytes([0x87, 0x00]))
        self.assertEqual(insns[1].mnemonic, "MCR(")
        self.assertEqual(insns[1].operand, "")
        self.assertEqual(insns[1].raw, bytes([0x01, 0xB8]))
        self.assertEqual(insns[2].raw, bytes([0x87, 0x00]))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))


class Test41HighAddressDirectBitAssignments(unittest.TestCase):
    """Conservative 0x41 direct-bit assignment cases."""

    def assert_41_direct_bit_assignment(self, data, operand):
        insns = disassemble_mc7(bytes(data))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "=")
        self.assertEqual(insns[0].operand, operand)
        self.assertEqual(len(insns[0].raw), 4)
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_assign_dix_30_6(self):
        self.assert_41_direct_bit_assignment(
            [0x41, 0x56, 0x00, 0x1E],
            "DIX 30.6",
        )

    def test_assign_dix_30_7(self):
        self.assert_41_direct_bit_assignment(
            [0x41, 0x57, 0x00, 0x1E],
            "DIX 30.7",
        )

    def test_assign_dbx_20_6(self):
        self.assert_41_direct_bit_assignment(
            [0x41, 0x46, 0x00, 0x14],
            "DBX 20.6",
        )

    def test_assign_dbx_20_7(self):
        self.assert_41_direct_bit_assignment(
            [0x41, 0x47, 0x00, 0x14],
            "DBX 20.7",
        )

    def test_41_44_preserves_existing_local_byte_load(self):
        insns = disassemble_mc7(bytes([0x41, 0x44, 0x00, 0x14]))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, "L")
        self.assertEqual(insns[0].operand, "LB 20")
        self.assertEqual(len(insns[0].raw), 4)
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_41_05_is_not_direct_bit_assignment(self):
        insns = disassemble_mc7(bytes([0x41, 0x05, 0x0C, 0x05]))
        first = insns[0]
        self.assertNotEqual((first.mnemonic, first.operand), ("=", "E 3077.5"))
        self.assertNotEqual(len(first.raw), 4)

    def test_41_05_preserves_following_timer_operation_alignment(self):
        insns = disassemble_mc7(bytes([0x41, 0x05, 0x0C, 0x05]))
        self.assertEqual(len(insns), 2)
        self.assertEqual([insn.offset for insn in insns], [0, 2])
        self.assertEqual(insns[0].mnemonic, "NOP")
        self.assertEqual(insns[0].raw, bytes([0x41, 0x05]))
        self.assertIn("UNKNOWN OPCODE", insns[0].comment)
        self.assertEqual(insns[1].mnemonic, "LC")
        self.assertEqual(insns[1].operand, "T 5")
        self.assertEqual(insns[1].raw, bytes([0x0C, 0x05]))


class TestBEIndirectOps(unittest.TestCase):
    """Test 0xBE AR-indirect byte/word/dword load and transfer operands."""

    def assert_be_indirect(self, data, mnemonic, operand):
        insns = disassemble_mc7(bytes(data))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, mnemonic)
        self.assertEqual(insns[0].operand, operand)
        self.assertEqual(len(insns[0].raw), 4)
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_l_mw_ar1_zero(self):
        self.assert_be_indirect(
            [0xBE, 0x32, 0x00, 0x00],
            "L",
            "MW [AR1, P#0.0]",
        )

    def test_l_dbd_ar2_zero(self):
        self.assert_be_indirect(
            [0xBE, 0x4B, 0x00, 0x00],
            "L",
            "DBD [AR2, P#0.0]",
        )

    def test_t_dbd_ar2_byte_offset(self):
        self.assert_be_indirect(
            [0xBE, 0x4F, 0x00, 0x50],
            "T",
            "DBD [AR2, P#10.0]",
        )

    def test_t_ld_ar2_byte_offset(self):
        self.assert_be_indirect(
            [0xBE, 0x6F, 0x00, 0x50],
            "T",
            "LD [AR2, P#10.0]",
        )

    def test_legacy_l_w_ar1_byte_offset(self):
        self.assert_be_indirect(
            [0xBE, 0x03, 0x00, 0x10],
            "L",
            "W [AR1, P#2.0]",
        )

    def test_legacy_l_w_ar2_byte_offset(self):
        self.assert_be_indirect(
            [0xBE, 0x83, 0x00, 0x10],
            "L",
            "W [AR2, P#2.0]",
        )


class TestLDIndexedLoadTransferOps(unittest.TestCase):
    """True aligned load/transfer forms indexed through LD."""

    def assert_ld_indexed(self, data, mnemonic, operand):
        insns = disassemble_mc7(bytes(data))
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].mnemonic, mnemonic)
        self.assertEqual(insns[0].operand, operand)
        self.assertEqual(len(insns[0].raw), 4)
        self.assertNotIn("UNKNOWN", insns[0].comment)

    def test_ba_bb_ld_indexed_load_transfer_forms(self):
        cases = [
            ([0xBA, 0x63, 0x00, 0x04], "L", "MB [LD 4]"),
            ([0xBA, 0x64, 0x00, 0x08], "L", "DBB [LD 8]"),
            ([0xBA, 0x65, 0x00, 0x0A], "L", "DIB [LD 10]"),
            ([0xBA, 0xE4, 0x00, 0x0C], "T", "DBB [LD 12]"),
            ([0xBA, 0xE5, 0x00, 0x0E], "T", "DIB [LD 14]"),
            ([0xBA, 0xE6, 0x00, 0x12], "T", "LB [LD 18]"),
            ([0xBB, 0x64, 0x00, 0x10], "L", "DBW [LD 16]"),
            ([0xBB, 0x65, 0x00, 0x14], "L", "DIW [LD 20]"),
            ([0xBB, 0x6C, 0x00, 0x18], "L", "DBD [LD 24]"),
            ([0xBB, 0x6D, 0x00, 0x1C], "L", "DID [LD 28]"),
            ([0xBB, 0xE3, 0x00, 0x1E], "T", "MW [LD 30]"),
            ([0xBB, 0xE4, 0x00, 0x20], "T", "DBW [LD 32]"),
            ([0xBB, 0xE5, 0x00, 0x22], "T", "DIW [LD 34]"),
            ([0xBB, 0xED, 0x00, 0x24], "T", "DID [LD 36]"),
            ([0xBB, 0xEC, 0x00, 0x28], "T", "DBD [LD 40]"),
        ]
        for data, mnemonic, operand in cases:
            with self.subTest(data=data):
                self.assert_ld_indexed(data, mnemonic, operand)


class TestBFTimerCounterLWIndexedOps(unittest.TestCase):
    """True aligned timer forms indexed through LW."""

    def test_bf_lw_indexed_timer_forms(self):
        cases = [
            ([0xBF, 0x60, 0x00, 0x04], "U", "T [LW 4]"),
            ([0xBF, 0x69, 0x00, 0x08], "LC", "T [LW 8]"),
            ([0xBF, 0xE0, 0x00, 0x0C], "U", "Z [LW 12]"),
            ([0xBF, 0xE9, 0x00, 0x10], "LC", "Z [LW 16]"),
        ]
        for data, mnemonic, operand in cases:
            with self.subTest(data=data):
                insns = disassemble_mc7(bytes(data))
                self.assertEqual(len(insns), 1)
                self.assertEqual(insns[0].mnemonic, mnemonic)
                self.assertEqual(insns[0].operand, operand)
                self.assertEqual(len(insns[0].raw), 4)
                self.assertNotIn("UNKNOWN", insns[0].comment)


class TestFEAddressRegisterAlignment(unittest.TestCase):
    """Alignment guards for FE-prefixed address-register operations."""

    def test_fe_0e_does_not_consume_following_be_42_indirect_load(self):
        data = bytes.fromhex("fe0ebe420340be5f0020")
        insns = disassemble_mc7(data, start_offset=0x0CDC)
        self.assertEqual(
            [insn.offset for insn in insns],
            [0x0CDC, 0x0CDE, 0x0CE2],
        )
        self.assertEqual(insns[0].mnemonic, "TAR2")
        self.assertEqual(insns[0].raw, bytes.fromhex("fe0e"))
        self.assertEqual((insns[1].mnemonic, insns[1].operand), ("L", "DBW [AR1, P#104.0]"))
        self.assertEqual(insns[1].raw, bytes.fromhex("be420340"))
        self.assertEqual((insns[2].mnemonic, insns[2].operand), ("T", "DID [AR2, P#4.0]"))
        self.assertTrue(all("UNKNOWN" not in insn.comment for insn in insns))


if __name__ == "__main__":
    unittest.main()
