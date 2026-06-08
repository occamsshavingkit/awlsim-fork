# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for Userdata sub-header codec
#

import unittest

from quacks7.s7comm import userdata
from quacks7.s7comm.userdata import (
    FG_CPU_FUNCTIONS,
    LAST_DATA_UNIT_END,
    METHOD_REQUEST,
    METHOD_RESPONSE,
    MTYPE_REQUEST,
    MTYPE_RESPONSE,
    SUBFUNC_READ_SZL,
    USERDATA_PARAM_MARKER,
    USERDATA_PARAM_SHORT,
    USERDATA_SUBHEADER_SIZE,
    UserdataError,
    UserdataSubHeader,
    build_request_subheader,
    build_response_subheader,
    decode,
    encode,
)


# Wireshark-style reference: Read-SZL request sub-header.
#   00 01 12 08 11 44 01 00 00 00 00 00
#   marker   plen meth mt|fg sub seq dur ldu err_h err_l
# method 0x11 (request), method-type 0x40 | fg 0x04, subfunction 0x01,
# sequence 0, last_data_unit 0x00 (end-flag semantics: 0x00 is actually
# "more" per the spec; here we set it END in our builder — see below).
REF_READ_SZL_REQ_SUB = bytes.fromhex("000112081144010000000000")

# Response sub-header used by a successful Read-SZL reply.
#   00 01 12 08 12 84 01 00 00 00 00 00
REF_READ_SZL_RESP_SUB = bytes.fromhex("000112081284010000000000")


class UserdataEncodeTest(unittest.TestCase):

    def test_encode_request_layout(self):
        sub = build_request_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL,
            sequence=0)
        out = encode(sub)
        self.assertEqual(len(out), USERDATA_SUBHEADER_SIZE)
        self.assertEqual(out[:3], USERDATA_PARAM_MARKER)
        self.assertEqual(out[3], 0x08)  # param length long-form
        self.assertEqual(out[4], METHOD_REQUEST)
        self.assertEqual(out[5], MTYPE_REQUEST | FG_CPU_FUNCTIONS)
        self.assertEqual(out[6], SUBFUNC_READ_SZL)
        self.assertEqual(out[7], 0)  # sequence

    def test_encode_request_matches_reference(self):
        sub = build_request_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL,
            sequence=0)
        sub.last_data_unit = 0x00  # match the typical wire pattern
        out = encode(sub)
        self.assertEqual(out, REF_READ_SZL_REQ_SUB)

    def test_encode_response_matches_reference(self):
        sub = build_response_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL,
            sequence=0)
        sub.last_data_unit = 0x00
        out = encode(sub)
        self.assertEqual(out, REF_READ_SZL_RESP_SUB)

    def test_encode_response_layout(self):
        sub = build_response_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL,
            sequence=3,
            error_code=0xD401)
        out = encode(sub)
        self.assertEqual(out[4], METHOD_RESPONSE)
        self.assertEqual(out[5], MTYPE_RESPONSE | FG_CPU_FUNCTIONS)
        self.assertEqual(out[7], 3)  # sequence
        self.assertEqual(out[10:12], b"\xD4\x01")  # error_code big-endian

    def test_encode_packs_method_type_and_fg_nibbles(self):
        sub = UserdataSubHeader(
            method=METHOD_REQUEST,
            method_type=0x40,
            function_group=0x07,
            subfunction=0x02)
        out = encode(sub)
        # Upper nibble 0x40 | lower nibble 0x07 => 0x47
        self.assertEqual(out[5], 0x47)


class UserdataDecodeTest(unittest.TestCase):

    def test_decode_round_trip_request(self):
        sub = build_request_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL,
            sequence=7)
        out = encode(sub)
        parsed = decode(out)
        self.assertEqual(parsed.method, METHOD_REQUEST)
        self.assertEqual(parsed.method_type, MTYPE_REQUEST)
        self.assertEqual(parsed.function_group, FG_CPU_FUNCTIONS)
        self.assertEqual(parsed.subfunction, SUBFUNC_READ_SZL)
        self.assertEqual(parsed.sequence, 7)
        self.assertEqual(parsed.error_code, 0)

    def test_decode_round_trip_response_with_error(self):
        sub = build_response_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL,
            sequence=2,
            error_code=0xD401)
        out = encode(sub)
        parsed = decode(out)
        self.assertEqual(parsed.method, METHOD_RESPONSE)
        self.assertEqual(parsed.method_type, MTYPE_RESPONSE)
        self.assertEqual(parsed.error_code, 0xD401)

    def test_decode_reference_request(self):
        parsed = decode(REF_READ_SZL_REQ_SUB)
        self.assertEqual(parsed.method, METHOD_REQUEST)
        self.assertEqual(parsed.function_group, FG_CPU_FUNCTIONS)
        self.assertEqual(parsed.subfunction, SUBFUNC_READ_SZL)

    def test_decode_too_short(self):
        with self.assertRaises(UserdataError):
            decode(b"\x00\x01\x12\x08\x11")

    def test_decode_wrong_marker(self):
        bad = bytearray(encode(build_request_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL)))
        bad[0] = 0xFF
        with self.assertRaises(UserdataError):
            decode(bytes(bad))

    def test_decode_short_form_step7(self):
        # STEP 7 / SIMATIC Manager sends plen=0x04 (short form, 8 bytes).
        # Captured from real STEP 7: param = 0001120411440100
        step7_param = bytes.fromhex("0001120411440100")
        sub = decode(step7_param)
        self.assertEqual(sub.method, METHOD_REQUEST)
        self.assertEqual(sub.method_type, MTYPE_REQUEST)
        self.assertEqual(sub.function_group, FG_CPU_FUNCTIONS)
        self.assertEqual(sub.subfunction, SUBFUNC_READ_SZL)
        self.assertEqual(sub.sequence, 0)
        self.assertEqual(sub.error_code, 0)

    def test_decode_short_form_too_short(self):
        # Short-form marker + plen but truncated payload.
        with self.assertRaises(UserdataError):
            decode(bytes([0x00, 0x01, 0x12, USERDATA_PARAM_SHORT, 0x11]))

    def test_decode_unsupported_param_length(self):
        # A plen that is neither 0x04 nor 0x08 must raise.
        bad = bytearray(encode(build_request_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL)))
        bad[3] = 0x06  # not a known form
        with self.assertRaises(UserdataError):
            decode(bytes(bad))


class UserdataBuilderTest(unittest.TestCase):

    def test_build_request_defaults(self):
        sub = build_request_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL)
        self.assertEqual(sub.method, METHOD_REQUEST)
        self.assertEqual(sub.method_type, MTYPE_REQUEST)
        self.assertEqual(sub.last_data_unit, LAST_DATA_UNIT_END)
        self.assertEqual(sub.error_code, 0)

    def test_build_response_defaults(self):
        sub = build_response_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL)
        self.assertEqual(sub.method, METHOD_RESPONSE)
        self.assertEqual(sub.method_type, MTYPE_RESPONSE)
        self.assertEqual(sub.error_code, 0)

    def test_build_response_carries_error_code(self):
        sub = build_response_subheader(
            function_group=FG_CPU_FUNCTIONS,
            subfunction=SUBFUNC_READ_SZL,
            error_code=0x1234)
        self.assertEqual(sub.error_code, 0x1234)


if __name__ == "__main__":
    unittest.main()
