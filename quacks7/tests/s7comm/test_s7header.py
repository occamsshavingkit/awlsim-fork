# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for S7 protocol header codec
#

import unittest

from quacks7.s7comm import s7header
from quacks7.s7comm.s7header import (
    ACK_DATA_HEADER_SIZE,
    JOB_HEADER_SIZE,
    S7HeaderError,
    S7_PROTOCOL_ID,
    S7_TYPE_ACK,
    S7_TYPE_ACK_DATA,
    S7_TYPE_JOB,
    S7_TYPE_USERDATA,
    decode,
    encode_ack_data,
    encode_job,
    split,
)


# From 06_S7COMM_PROTOCOL_V1.md §"minimal Setup-Comm exchange" —
# the Setup-Comm Job header (10 bytes):
#   32 01 00 00 00 00 00 08 00 00
REF_SETUP_JOB_HEADER = bytes.fromhex("32010000000000080000")

# And the corresponding Ack-Data header (12 bytes):
#   32 03 00 00 00 00 00 08 00 00 00 00
REF_SETUP_ACK_HEADER = bytes.fromhex("320300000000000800000000")

# A 10-byte ACK header without ACK_DATA payload.
REF_ACK_HEADER = bytes.fromhex("32020000012300000000")


class S7HeaderEncodeTest(unittest.TestCase):

    def test_encode_job_matches_reference(self):
        header = encode_job(pdu_ref=0, param_length=8, data_length=0)
        self.assertEqual(header, REF_SETUP_JOB_HEADER)

    def test_encode_job_is_ten_bytes(self):
        header = encode_job(pdu_ref=0xBEEF, param_length=100, data_length=200)
        self.assertEqual(len(header), JOB_HEADER_SIZE)
        self.assertEqual(header[0], S7_PROTOCOL_ID)
        self.assertEqual(header[1], S7_TYPE_JOB)

    def test_encode_userdata_header(self):
        header = encode_job(
            pdu_ref=0x0042, param_length=8, data_length=8,
            msg_type=S7_TYPE_USERDATA)
        self.assertEqual(header[1], S7_TYPE_USERDATA)
        self.assertEqual(len(header), JOB_HEADER_SIZE)

    def test_encode_job_rejects_non_job_type(self):
        with self.assertRaises(S7HeaderError):
            encode_job(0, 0, 0, msg_type=S7_TYPE_ACK_DATA)

    def test_encode_ack_data_matches_reference(self):
        header = encode_ack_data(pdu_ref=0, param_length=8, data_length=0)
        self.assertEqual(header, REF_SETUP_ACK_HEADER)

    def test_encode_ack_data_is_twelve_bytes(self):
        header = encode_ack_data(
            pdu_ref=1, param_length=8, data_length=0,
            error_class=0x81, error_code=0x04)
        self.assertEqual(len(header), ACK_DATA_HEADER_SIZE)
        self.assertEqual(header[10], 0x81)
        self.assertEqual(header[11], 0x04)

    def test_encode_ack_data_preserves_plc_error_fields(self):
        header = encode_ack_data(
            pdu_ref=0x1234, param_length=0, data_length=0,
            error_class=0x85, error_code=0x0A)
        decoded = decode(header)
        self.assertEqual(decoded.error_class, 0x85)
        self.assertEqual(decoded.error_code, 0x0A)


class S7HeaderDecodeTest(unittest.TestCase):

    def test_decode_job(self):
        h = decode(REF_SETUP_JOB_HEADER)
        self.assertEqual(h.msg_type, S7_TYPE_JOB)
        self.assertEqual(h.pdu_ref, 0)
        self.assertEqual(h.param_length, 8)
        self.assertEqual(h.data_length, 0)
        self.assertEqual(h.header_size, JOB_HEADER_SIZE)

    def test_decode_ack_data(self):
        h = decode(REF_SETUP_ACK_HEADER)
        self.assertEqual(h.msg_type, S7_TYPE_ACK_DATA)
        self.assertEqual(h.error_class, 0)
        self.assertEqual(h.error_code, 0)
        self.assertEqual(h.header_size, ACK_DATA_HEADER_SIZE)

    def test_decode_ack_reports_zero_error_fields(self):
        h = decode(REF_ACK_HEADER)
        self.assertEqual(h.msg_type, S7_TYPE_ACK)
        self.assertEqual(h.error_class, 0)
        self.assertEqual(h.error_code, 0)
        self.assertIn("err=00/00", repr(h))

    def test_decode_ack_data_preserves_and_reports_error_fields(self):
        h = decode(encode_ack_data(
            pdu_ref=0x2222, param_length=0, data_length=0,
            error_class=0x81, error_code=0x04))
        self.assertEqual(h.error_class, 0x81)
        self.assertEqual(h.error_code, 0x04)
        self.assertIn("err=81/04", repr(h))

    def test_decode_rejects_short_buffer(self):
        with self.assertRaises(S7HeaderError):
            decode(b"\x32\x01\x00")

    def test_decode_rejects_wrong_protocol_id(self):
        bad = b"\x33" + REF_SETUP_JOB_HEADER[1:]
        with self.assertRaises(S7HeaderError):
            decode(bad)

    def test_decode_ack_data_truncated(self):
        # 10 bytes of ack-data header are not enough (needs 12).
        truncated = REF_SETUP_ACK_HEADER[:10]
        with self.assertRaises(S7HeaderError):
            decode(truncated)


class S7HeaderSplitTest(unittest.TestCase):

    def test_split_valid_job(self):
        param = b"\xf0\x00\x00\x01\x00\x01\x00\xf0"
        pdu = REF_SETUP_JOB_HEADER + param
        header, p, d = split(pdu)
        self.assertEqual(header.msg_type, S7_TYPE_JOB)
        self.assertEqual(p, param)
        self.assertEqual(d, b"")

    def test_split_valid_ack_data(self):
        param = b"\xf0\x00\x00\x01\x00\x01\x00\xf0"
        pdu = REF_SETUP_ACK_HEADER + param
        header, p, d = split(pdu)
        self.assertEqual(header.msg_type, S7_TYPE_ACK_DATA)
        self.assertEqual(p, param)
        self.assertEqual(d, b"")

    def test_split_rejects_length_mismatch(self):
        # Header declares 8-byte param but buffer only has 4 after header.
        pdu = REF_SETUP_JOB_HEADER + b"\xf0\x00\x00\x01"
        with self.assertRaises(S7HeaderError):
            split(pdu)

    def test_split_with_data_section(self):
        # Job with 4-byte param and 6-byte data section.
        hdr = encode_job(pdu_ref=42, param_length=4, data_length=6)
        pdu = hdr + b"\x00\x11\x22\x33" + b"\xaa\xbb\xcc\xdd\xee\xff"
        header, p, d = split(pdu)
        self.assertEqual(header.pdu_ref, 42)
        self.assertEqual(p, b"\x00\x11\x22\x33")
        self.assertEqual(d, b"\xaa\xbb\xcc\xdd\xee\xff")


class S7HeaderPduLengthValidationTest(unittest.TestCase):

    def test_validate_pdu_length_accepts_boundary_length(self):
        negotiated_pdu_length = JOB_HEADER_SIZE + 8
        pdu = (
            encode_job(pdu_ref=7, param_length=8, data_length=0) +
            b"\x00" * 8)
        s7header.validate_pdu_length(pdu, negotiated_pdu_length)

    def test_validate_pdu_length_rejects_pdu_over_negotiated_length(self):
        pdu = encode_job(pdu_ref=8, param_length=8, data_length=1)
        pdu += b"\x00" * 9
        with self.assertRaises(S7HeaderError) as cm:
            s7header.validate_pdu_length(
                pdu, negotiated_pdu_length=len(pdu) - 1)
        self.assertIn("PDU", str(cm.exception))
        self.assertIn("negotiated", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
