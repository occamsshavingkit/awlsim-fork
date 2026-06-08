# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for COTP (ISO 8073 Class 0) codec
#

import unittest

from quacks7.s7comm.cotp import (
    COTP_PDU_CC,
    COTP_PDU_CR,
    COTP_PDU_DT,
    CotpConnect,
    COTPError,
    decode_connect,
    decode_dt,
    encode_connect,
    encode_dt,
    make_cc_from_cr,
    pdu_type,
)


# Canonical CR from 06_S7COMM_PROTOCOL_V1.md §"minimal Setup-Comm exchange":
#   11 e0 00 00 00 01 00 c0 01 0a c1 02 01 00 c2 02 01 02
# LI=17, type=CR, dst=0000, src=0001, class/opt=00,
# TPDU size code=0x0A, src TSAP=0100, dst TSAP=0102.
REF_CR_BYTES = bytes.fromhex("11e000000001" "00"
                             "c0010a"
                             "c1020100"
                             "c2020102")


class CotpEncodeConnectTest(unittest.TestCase):

    def test_encode_matches_reference(self):
        cr = CotpConnect(
            pdu_type=COTP_PDU_CR,
            dst_ref=0x0000, src_ref=0x0001,
            class_options=0x00,
            tpdu_size_code=0x0A,
            src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
        self.assertEqual(encode_connect(cr), REF_CR_BYTES)

    def test_encode_decode_roundtrip(self):
        cr = CotpConnect(
            pdu_type=COTP_PDU_CR,
            dst_ref=0, src_ref=0xBEEF,
            tpdu_size_code=0x0B,
            src_tsap=b"\x03\x14", dst_tsap=b"\x03\x42")
        wire = encode_connect(cr)
        parsed = decode_connect(wire)
        self.assertEqual(parsed.pdu_type, COTP_PDU_CR)
        self.assertEqual(parsed.dst_ref, 0)
        self.assertEqual(parsed.src_ref, 0xBEEF)
        self.assertEqual(parsed.tpdu_size_code, 0x0B)
        self.assertEqual(parsed.src_tsap, b"\x03\x14")
        self.assertEqual(parsed.dst_tsap, b"\x03\x42")

    def test_encode_without_tsap(self):
        cr = CotpConnect(
            pdu_type=COTP_PDU_CR,
            dst_ref=0, src_ref=1,
            src_tsap=b"", dst_tsap=b"")
        wire = encode_connect(cr)
        # LI = 6 fixed + 3 for tpdu_size param = 9
        self.assertEqual(wire[0], 9)

    def test_encode_decode_cc_reference_boundaries(self):
        cc = CotpConnect(
            pdu_type=COTP_PDU_CC,
            dst_ref=0xFFFF, src_ref=0x0000,
            class_options=0x00,
            tpdu_size_code=0x0D,
            src_tsap=b"\x03\x00", dst_tsap=b"\x03\x03")
        parsed = decode_connect(encode_connect(cc))
        self.assertEqual(parsed.pdu_type, COTP_PDU_CC)
        self.assertEqual(parsed.dst_ref, 0xFFFF)
        self.assertEqual(parsed.src_ref, 0x0000)
        self.assertEqual(parsed.tpdu_size_code, 0x0D)
        self.assertEqual(parsed.src_tsap, b"\x03\x00")
        self.assertEqual(parsed.dst_tsap, b"\x03\x03")

    def test_encode_rejects_non_cr_cc_pdu_type(self):
        bad = CotpConnect(
            pdu_type=COTP_PDU_DT,
            dst_ref=0, src_ref=1,
            src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
        with self.assertRaises(COTPError):
            encode_connect(bad)

    def test_encode_rejects_tpdu_size_outside_s7_range(self):
        for tpdu_size_code in (0x06, 0x0E):
            cr = CotpConnect(
                pdu_type=COTP_PDU_CR,
                dst_ref=0, src_ref=1,
                tpdu_size_code=tpdu_size_code,
                src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
            with self.subTest(tpdu_size_code=tpdu_size_code):
                with self.assertRaises(COTPError):
                    encode_connect(cr)


class CotpDecodeConnectTest(unittest.TestCase):

    def test_decode_reference_cr(self):
        parsed = decode_connect(REF_CR_BYTES)
        self.assertEqual(parsed.pdu_type, COTP_PDU_CR)
        self.assertEqual(parsed.dst_ref, 0x0000)
        self.assertEqual(parsed.src_ref, 0x0001)
        self.assertEqual(parsed.class_options, 0x00)
        self.assertEqual(parsed.tpdu_size_code, 0x0A)
        self.assertEqual(parsed.src_tsap, b"\x01\x00")
        self.assertEqual(parsed.dst_tsap, b"\x01\x02")

    def test_decode_li_mismatch_raises(self):
        bad = bytearray(REF_CR_BYTES)
        bad[0] = 5  # claim LI=5 but PDU is longer
        with self.assertRaises(COTPError):
            decode_connect(bytes(bad))

    def test_decode_rejects_non_cr_cc(self):
        bad = bytearray(REF_CR_BYTES)
        bad[1] = COTP_PDU_DT
        with self.assertRaises(COTPError):
            decode_connect(bytes(bad))

    def test_decode_truncated_param_raises(self):
        # Build a CR that claims a TSAP param of length 4 but only
        # supplies 2 bytes before the buffer ends.
        truncated = bytes.fromhex("0ae000000001" "00" "c1040100")
        with self.assertRaises(COTPError):
            decode_connect(truncated)

    def test_decode_ignores_unknown_params(self):
        # Add a vendor param 0xC3 (length 2, value 0x55 0x66) after the
        # TSAPs. Our decoder should ignore it and parse the rest.
        with_vendor = REF_CR_BYTES + b"\xc3\x02\x55\x66"
        fixed_li = bytearray(with_vendor)
        fixed_li[0] = len(with_vendor) - 1  # LI = bytes following LI
        parsed = decode_connect(bytes(fixed_li))
        self.assertEqual(parsed.tpdu_size_code, 0x0A)

    def test_decode_cr_requires_src_tsap(self):
        missing_src_tsap = bytes.fromhex(
            "0de000000001" "00"
            "c0010a"
            "c2020102")
        with self.assertRaises(COTPError):
            decode_connect(missing_src_tsap)

    def test_decode_cr_requires_dst_tsap(self):
        missing_dst_tsap = bytes.fromhex(
            "0de000000001" "00"
            "c0010a"
            "c1020100")
        with self.assertRaises(COTPError):
            decode_connect(missing_dst_tsap)

    def test_decode_cc_requires_tsaps(self):
        missing_tsaps = bytes.fromhex("09d000010002" "00" "c0010a")
        with self.assertRaises(COTPError):
            decode_connect(missing_tsaps)

    def test_decode_cr_rejects_unsupported_class_options(self):
        bad = bytearray(REF_CR_BYTES)
        bad[6] = 0x01
        with self.assertRaises(COTPError):
            decode_connect(bytes(bad))

    def test_decode_cr_rejects_tpdu_size_outside_s7_range(self):
        for tpdu_size_code in (0x06, 0x0E):
            bad = bytearray(REF_CR_BYTES)
            bad[9] = tpdu_size_code
            with self.subTest(tpdu_size_code=tpdu_size_code):
                with self.assertRaises(COTPError):
                    decode_connect(bytes(bad))


class CotpMakeCCTest(unittest.TestCase):

    def test_make_cc_mirrors_cr(self):
        cr = decode_connect(REF_CR_BYTES)
        cc = make_cc_from_cr(cr, server_src_ref=0xFACE)
        self.assertEqual(cc.pdu_type, COTP_PDU_CC)
        self.assertEqual(cc.dst_ref, cr.src_ref)
        self.assertEqual(cc.src_ref, 0xFACE)
        self.assertEqual(cc.class_options, cr.class_options)
        self.assertEqual(cc.tpdu_size_code, cr.tpdu_size_code)
        self.assertEqual(cc.src_tsap, cr.src_tsap)
        self.assertEqual(cc.dst_tsap, cr.dst_tsap)

    def test_make_cc_rejects_non_cr_input(self):
        cc_input = CotpConnect(
            pdu_type=COTP_PDU_CC, dst_ref=1, src_ref=2)
        with self.assertRaises(COTPError):
            make_cc_from_cr(cc_input, server_src_ref=3)

    def test_cc_roundtrips_through_wire(self):
        cr = decode_connect(REF_CR_BYTES)
        cc = make_cc_from_cr(cr, server_src_ref=0x1234)
        wire = encode_connect(cc)
        parsed = decode_connect(wire)
        self.assertEqual(parsed.pdu_type, COTP_PDU_CC)
        self.assertEqual(parsed.dst_ref, cr.src_ref)
        self.assertEqual(parsed.src_ref, 0x1234)


class CotpDTTest(unittest.TestCase):

    def test_encode_dt_last_data_unit(self):
        payload = b"\x32\x01\x00\x00"
        wire = encode_dt(payload, last_data_unit=True)
        self.assertEqual(wire, b"\x02\xf0\x80" + payload)

    def test_encode_dt_not_last(self):
        wire = encode_dt(b"\x00", last_data_unit=False)
        self.assertEqual(wire[:3], b"\x02\xf0\x00")

    def test_decode_dt_roundtrip(self):
        payload = b"hello-s7"
        wire = encode_dt(payload)
        got, last = decode_dt(wire)
        self.assertEqual(got, payload)
        self.assertTrue(last)

    def test_decode_dt_rejects_cr_pdu(self):
        with self.assertRaises(COTPError):
            decode_dt(REF_CR_BYTES)

    def test_decode_dt_bad_li_raises(self):
        with self.assertRaises(COTPError):
            decode_dt(b"\x03\xf0\x80\x00")

    def test_decode_dt_preserves_not_last_boundary(self):
        payload = b"\x32\x01"
        got, last = decode_dt(b"\x02\xf0\x00" + payload)
        self.assertEqual(got, payload)
        self.assertFalse(last)

    def test_decode_dt_rejects_empty_s7_payload(self):
        with self.assertRaises(COTPError):
            decode_dt(b"\x02\xf0\x80")

    def test_decode_dt_rejects_reserved_tpdu_number_bits(self):
        with self.assertRaises(COTPError):
            decode_dt(b"\x02\xf0\x01\x32")


class CotpPDUTypeTest(unittest.TestCase):

    def test_pdu_type_cr(self):
        self.assertEqual(pdu_type(REF_CR_BYTES), COTP_PDU_CR)

    def test_pdu_type_dt(self):
        self.assertEqual(pdu_type(b"\x02\xf0\x80"), COTP_PDU_DT)

    def test_pdu_type_too_short(self):
        with self.assertRaises(COTPError):
            pdu_type(b"\x02")


if __name__ == "__main__":
    unittest.main()
