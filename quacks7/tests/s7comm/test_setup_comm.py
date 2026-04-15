# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for Setup Communication (S7 0xF0)
#

import unittest

from quacks7.s7comm.functions.setup_comm import (
    MIN_PDU_LENGTH,
    SETUP_COMM_FUNCTION,
    SETUP_COMM_PARAM_SIZE,
    SetupCommError,
    SetupCommParam,
    decode_param,
    default_server_limits,
    encode_param,
    encode_request,
    encode_response,
    handle,
    negotiate,
)
from quacks7.s7comm import s7header
from quacks7.s7comm.session import S7Session


# From 06_S7COMM_PROTOCOL_V1.md §"minimal Setup-Comm exchange":
# Setup Communication request = header + param:
#   32 01 00 00 00 00 00 08 00 00 | f0 00 00 01 00 01 00 f0
REF_SETUP_REQ = bytes.fromhex(
    "32010000000000080000" "f0000001000100f0".replace(" ", ""))

# Response (Ack-Data):
#   32 03 00 00 00 00 00 08 00 00 00 00 | f0 00 00 01 00 01 00 f0
REF_SETUP_RESP = bytes.fromhex(
    "320300000000000800000000" "f0000001000100f0".replace(" ", ""))


class SetupCommParamTest(unittest.TestCase):

    def test_encode_param_structure(self):
        p = encode_param(
            max_amq_calling=1, max_amq_called=1, pdu_length=240)
        self.assertEqual(len(p), SETUP_COMM_PARAM_SIZE)
        self.assertEqual(p[0], SETUP_COMM_FUNCTION)
        self.assertEqual(p[1], 0x00)
        self.assertEqual(p, b"\xf0\x00\x00\x01\x00\x01\x00\xf0")

    def test_decode_param_roundtrip(self):
        p = encode_param(3, 7, 480)
        parsed = decode_param(p)
        self.assertEqual(parsed.max_amq_calling, 3)
        self.assertEqual(parsed.max_amq_called, 7)
        self.assertEqual(parsed.pdu_length, 480)

    def test_decode_param_wrong_size(self):
        with self.assertRaises(SetupCommError):
            decode_param(b"\xf0\x00\x00\x01\x00\x01\x00")  # 7 bytes

    def test_decode_param_wrong_function(self):
        with self.assertRaises(SetupCommError):
            decode_param(b"\xf1\x00\x00\x01\x00\x01\x00\xf0")


class SetupCommEncodeRequestTest(unittest.TestCase):

    def test_encode_request_matches_reference(self):
        pdu = encode_request(
            pdu_ref=0,
            max_amq_calling=1, max_amq_called=1, pdu_length=240)
        self.assertEqual(pdu, REF_SETUP_REQ)

    def test_encode_response_matches_reference(self):
        pdu = encode_response(
            pdu_ref=0,
            max_amq_calling=1, max_amq_called=1, pdu_length=240)
        self.assertEqual(pdu, REF_SETUP_RESP)


class SetupCommNegotiateTest(unittest.TestCase):

    def test_negotiate_downgrades_to_server_ceiling(self):
        limits = default_server_limits()  # 1/1/240
        client = SetupCommParam(
            max_amq_calling=5, max_amq_called=5, pdu_length=480)
        out = negotiate(limits, client)
        self.assertEqual(out.max_amq_calling, 1)
        self.assertEqual(out.max_amq_called, 1)
        self.assertEqual(out.pdu_length, 240)

    def test_negotiate_keeps_client_when_lower(self):
        limits = SetupCommParam(
            max_amq_calling=10, max_amq_called=10, pdu_length=480)
        client = SetupCommParam(
            max_amq_calling=2, max_amq_called=2, pdu_length=240)
        out = negotiate(limits, client)
        self.assertEqual(out.max_amq_calling, 2)
        self.assertEqual(out.max_amq_called, 2)
        self.assertEqual(out.pdu_length, 240)

    def test_negotiate_rejects_too_small_pdu(self):
        limits = default_server_limits()
        client = SetupCommParam(
            max_amq_calling=1, max_amq_called=1,
            pdu_length=MIN_PDU_LENGTH - 1)
        with self.assertRaises(SetupCommError):
            negotiate(limits, client)


class SetupCommHandleTest(unittest.TestCase):

    def test_handle_updates_session_and_returns_response(self):
        sess = S7Session(peer_address=("127.0.0.1", 40000))
        resp = handle(sess, REF_SETUP_REQ)
        self.assertEqual(resp, REF_SETUP_RESP)
        self.assertTrue(sess.s7_state == "ready")
        self.assertEqual(sess.negotiated_pdu_size, 240)
        self.assertEqual(sess.max_amq_calling, 1)
        self.assertEqual(sess.max_amq_called, 1)

    def test_handle_echoes_pdu_reference(self):
        sess = S7Session()
        req = encode_request(
            pdu_ref=0xBEEF, max_amq_calling=1, max_amq_called=1,
            pdu_length=240)
        resp = handle(sess, req)
        header = s7header.decode(resp)
        self.assertEqual(header.pdu_ref, 0xBEEF)

    def test_handle_downgrades_client_pdu(self):
        sess = S7Session()
        req = encode_request(
            pdu_ref=1, max_amq_calling=5, max_amq_called=5,
            pdu_length=960)
        resp = handle(sess, req)
        header, param, _ = s7header.split(resp)
        parsed = decode_param(param)
        self.assertEqual(parsed.pdu_length, 240)
        self.assertEqual(parsed.max_amq_calling, 1)
        self.assertEqual(parsed.max_amq_called, 1)

    def test_handle_rejects_non_job_request(self):
        sess = S7Session()
        bad = encode_response(
            pdu_ref=0, max_amq_calling=1, max_amq_called=1,
            pdu_length=240)
        with self.assertRaises(SetupCommError):
            handle(sess, bad)

    def test_handle_rejects_too_small_pdu(self):
        sess = S7Session()
        req = encode_request(
            pdu_ref=0, max_amq_calling=1, max_amq_called=1,
            pdu_length=MIN_PDU_LENGTH - 1)
        with self.assertRaises(SetupCommError):
            handle(sess, req)


if __name__ == "__main__":
    unittest.main()
