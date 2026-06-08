# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for TPKT (RFC 1006) codec
#

import io
import unittest

from quacks7.s7comm.tpkt import (
    TPKT_HEADER_SIZE,
    TPKT_MAX_LENGTH,
    TPKTError,
    decode,
    encode,
    parse_header,
    read_frame,
)


# Reference frame: TPKT header + a short COTP-like payload. This is the
# Setup Communication CR frame opening bytes from
# 06_S7COMM_PROTOCOL_V1.md §"minimal Setup-Comm exchange":
#   03 00 00 16 ...  — version 3, length 22 bytes.
REF_SETUP_CR_HEADER = bytes.fromhex("03 00 00 16".replace(" ", ""))


class TPKTEncodeTest(unittest.TestCase):

    def test_encode_wraps_payload_with_correct_length(self):
        payload = b"\x11\xe0\x00\x00\x00\x01\x00"  # 7 bytes
        frame = encode(payload)
        self.assertEqual(len(frame), TPKT_HEADER_SIZE + len(payload))
        self.assertEqual(frame[0], 3)          # version
        self.assertEqual(frame[1], 0)          # reserved
        self.assertEqual(frame[2:4], b"\x00\x0b")  # length 11, big-endian
        self.assertEqual(frame[TPKT_HEADER_SIZE:], payload)

    def test_encode_empty_payload(self):
        frame = encode(b"")
        self.assertEqual(frame, b"\x03\x00\x00\x04")

    def test_encode_reference_setup_cr_length(self):
        # 22 bytes total = 4 TPKT + 18 COTP CR
        cotp = bytes(18)
        frame = encode(cotp)
        self.assertEqual(frame[:4], REF_SETUP_CR_HEADER)

    def test_encode_rejects_oversize_frame(self):
        with self.assertRaises(TPKTError):
            encode(b"\x00" * 0x10000)

    def test_encode_accepts_maximum_legal_frame(self):
        payload = b"\x00" * (TPKT_MAX_LENGTH - TPKT_HEADER_SIZE)
        frame = encode(payload)
        self.assertEqual(len(frame), TPKT_MAX_LENGTH)
        self.assertEqual(frame[:4], b"\x03\x00\xff\xff")

    def test_encode_rejects_one_byte_oversized_frame(self):
        payload = b"\x00" * (TPKT_MAX_LENGTH - TPKT_HEADER_SIZE + 1)
        with self.assertRaises(TPKTError):
            encode(payload)


class TPKTDecodeTest(unittest.TestCase):

    def test_decode_roundtrip(self):
        payload = b"\x02\xf0\x80" + b"\x32\x01\x00\x00"
        frame = encode(payload)
        self.assertEqual(decode(frame), payload)

    def test_decode_truncated_header_raises(self):
        with self.assertRaises(TPKTError):
            decode(b"\x03\x00")

    def test_decode_bad_version_raises(self):
        with self.assertRaises(TPKTError) as cm:
            decode(b"\x04\x00\x00\x04")
        self.assertIn("version", str(cm.exception).lower())

    def test_decode_reserved_byte_nonzero_is_malformed(self):
        with self.assertRaises(TPKTError) as cm:
            decode(b"\x03\x7f\x00\x04")
        self.assertIn("reserved", str(cm.exception).lower())

    def test_decode_length_mismatch_raises(self):
        # Header says 10 bytes but buffer is 8.
        with self.assertRaises(TPKTError):
            decode(b"\x03\x00\x00\x0a" + b"\x00\x00\x00\x00")

    def test_decode_declared_lengths_truncated_at_frame_boundaries(self):
        for frame in (
            b"\x03\x00\x00\x05",
            b"\x03\x00\x00\x06\xaa",
            b"\x03\x00\x00\x08\xaa\xbb\xcc",
        ):
            with self.subTest(frame=frame):
                with self.assertRaises(TPKTError):
                    decode(frame)

    def test_decode_length_less_than_header_raises(self):
        with self.assertRaises(TPKTError):
            decode(b"\x03\x00\x00\x02\xff\xff")

    def test_decode_rejects_oversized_buffer(self):
        frame = b"\x03\x00\xff\xff" + (
            b"\x00" * (TPKT_MAX_LENGTH - TPKT_HEADER_SIZE + 1))
        with self.assertRaises(TPKTError) as cm:
            decode(frame)
        self.assertIn("large", str(cm.exception).lower())


class TPKTParseHeaderTest(unittest.TestCase):

    def test_parse_header_returns_total_length(self):
        self.assertEqual(parse_header(REF_SETUP_CR_HEADER), 22)

    def test_parse_header_rejects_wrong_size(self):
        with self.assertRaises(TPKTError):
            parse_header(b"\x03\x00\x00")

    def test_parse_header_rejects_nonzero_reserved_byte(self):
        with self.assertRaises(TPKTError) as cm:
            parse_header(b"\x03\x01\x00\x04")
        self.assertIn("reserved", str(cm.exception).lower())


class TPKTReadFrameTest(unittest.TestCase):
    """Verify stream-assembling behavior when socket splits recv() calls."""

    def test_read_frame_single_recv(self):
        payload = b"\xab\xcd\xef"
        frame = encode(payload)
        buf = io.BytesIO(frame)
        self.assertEqual(read_frame(buf.read), payload)

    def test_read_frame_split_across_recv(self):
        payload = b"hello world"
        frame = encode(payload)
        # Simulate recv() returning 1 byte at a time.
        pos = [0]
        def split_recv(n):
            start = pos[0]
            end = min(start + 1, len(frame))
            pos[0] = end
            return frame[start:end]
        self.assertEqual(read_frame(split_recv), payload)

    def test_read_frame_connection_closed_mid_header(self):
        buf = io.BytesIO(b"\x03\x00")  # only 2 of 4 header bytes
        with self.assertRaises(ConnectionError):
            read_frame(buf.read)

    def test_read_frame_connection_closed_mid_body(self):
        payload = b"\xaa" * 20
        frame = encode(payload)
        buf = io.BytesIO(frame[:10])  # header + part of body
        with self.assertRaises(ConnectionError):
            read_frame(buf.read)


if __name__ == "__main__":
    unittest.main()
