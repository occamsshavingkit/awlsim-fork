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


class TestComparisons(unittest.TestCase):
    """Test comparison instructions."""

    def test_eq_i(self):
        insns = disassemble_mc7(bytes([0x21, 0x00]))
        self.assertEqual(insns[0].mnemonic, "==I")

    def test_ne_i(self):
        insns = disassemble_mc7(bytes([0x21, 0x01]))
        self.assertEqual(insns[0].mnemonic, "<>I")

    def test_gt_d(self):
        insns = disassemble_mc7(bytes([0x39, 0x02]))
        self.assertEqual(insns[0].mnemonic, ">D")

    def test_le_r(self):
        insns = disassemble_mc7(bytes([0x31, 0x05]))
        self.assertEqual(insns[0].mnemonic, "<=R")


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


class TestBlockOps(unittest.TestCase):
    """Test block call / open / end instructions."""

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
        # SPA to offset 6 (4 bytes ahead)
        data = bytes([
            0x70, 0x00, 0x00, 0x06,  # SPA M006
            0x80, 0x00,              # U M 0.0 at offset 4
            0x98, 0x01,              # = M 1.0 at offset 6 (target)
        ])
        insns = disassemble_mc7(data)
        label_map = assign_labels(insns)
        # Should have a label at offset 6
        self.assertIn(6, label_map)


class TestNOP1(unittest.TestCase):
    """NOP 1 instruction."""

    def test_nop_1(self):
        insns = disassemble_mc7(bytes([0x00, 0x01]))
        self.assertEqual(insns[0].mnemonic, "NOP")
        self.assertEqual(insns[0].operand, "1")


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


if __name__ == "__main__":
    unittest.main()
