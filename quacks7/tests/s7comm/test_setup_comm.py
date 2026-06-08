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


# Setup Communication frames used in tests.
# REF_SETUP_REQ:  STEP 7 proposes PDU=240  (used for downgrade / low-PDU tests)
# REF_SETUP_RESP: server grants PDU=240    (min(480, 240)=240)
# REF_SETUP_REQ_480:  STEP 7 proposes PDU=480  (PLCSIM real scenario)
# REF_SETUP_RESP_480: server grants PDU=480    (min(480, 480)=480, PLCSIM ground truth)
REF_SETUP_REQ = bytes.fromhex(
    "32010000000000080000" "f0000001000100f0".replace(" ", ""))
REF_SETUP_RESP = bytes.fromhex(
    "320300000000000800000000" "f0000001000100f0".replace(" ", ""))
REF_SETUP_REQ_480 = bytes.fromhex(
    "32010000000000080000" "f000000100010" + "1e0")
# PLCSIM response: 0300001b02f080320300000200000800000000f0000001000101e0
# S7 portion (skipping TPKT+COTP): 320300000200000800000000f0000001000101e0
REF_SETUP_RESP_480 = bytes.fromhex(
    "320300000000000800000000" "f000000100010" + "1e0")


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
        # Server ceiling is now 480 (PLCSIM/S7-400 PDU size).
        limits = default_server_limits()  # 1/1/480
        client = SetupCommParam(
            max_amq_calling=5, max_amq_called=5, pdu_length=960)
        out = negotiate(limits, client)
        self.assertEqual(out.max_amq_calling, 1)
        self.assertEqual(out.max_amq_called, 1)
        self.assertEqual(out.pdu_length, 480)

    def test_negotiate_keeps_client_when_lower(self):
        limits = SetupCommParam(
            max_amq_calling=10, max_amq_called=10, pdu_length=480)
        client = SetupCommParam(
            max_amq_calling=2, max_amq_called=2, pdu_length=240)
        out = negotiate(limits, client)
        self.assertEqual(out.max_amq_calling, 2)
        self.assertEqual(out.max_amq_called, 2)
        self.assertEqual(out.pdu_length, 240)

    def test_negotiate_uses_independent_server_client_minimums(self):
        limits = SetupCommParam(
            max_amq_calling=3, max_amq_called=8, pdu_length=300)
        client = SetupCommParam(
            max_amq_calling=4, max_amq_called=2, pdu_length=480)
        out = negotiate(limits, client)
        self.assertEqual(out.max_amq_calling, 3)
        self.assertEqual(out.max_amq_called, 2)
        self.assertEqual(out.pdu_length, 300)

    def test_negotiate_accepts_minimum_legal_limits(self):
        limits = SetupCommParam(
            max_amq_calling=8, max_amq_called=8, pdu_length=480)
        client = SetupCommParam(
            max_amq_calling=1, max_amq_called=1,
            pdu_length=MIN_PDU_LENGTH)
        out = negotiate(limits, client)
        self.assertEqual(out.max_amq_calling, 1)
        self.assertEqual(out.max_amq_called, 1)
        self.assertEqual(out.pdu_length, MIN_PDU_LENGTH)

    def test_negotiate_rejects_zero_amq_limits(self):
        limits = default_server_limits()
        for field in ("max_amq_calling", "max_amq_called"):
            values = {
                "max_amq_calling": 1,
                "max_amq_called": 1,
                "pdu_length": MIN_PDU_LENGTH,
            }
            values[field] = 0
            with self.subTest(field=field):
                with self.assertRaises(SetupCommError):
                    negotiate(limits, SetupCommParam(**values))

    def test_negotiate_rejects_too_small_pdu(self):
        limits = default_server_limits()
        client = SetupCommParam(
            max_amq_calling=1, max_amq_called=1,
            pdu_length=MIN_PDU_LENGTH - 1)
        with self.assertRaises(SetupCommError):
            negotiate(limits, client)


class SetupCommHandleTest(unittest.TestCase):

    def test_handle_updates_session_and_returns_response(self):
        # Client proposes 240; server grants min(480, 240)=240.
        sess = S7Session(peer_address=("127.0.0.1", 40000))
        resp = handle(sess, REF_SETUP_REQ)
        self.assertEqual(resp, REF_SETUP_RESP)
        self.assertTrue(sess.s7_state == "ready")
        self.assertEqual(sess.negotiated_pdu_size, 240)
        self.assertEqual(sess.max_amq_calling, 1)
        self.assertEqual(sess.max_amq_called, 1)

    def test_handle_grants_480_when_step7_proposes_480(self):
        # STEP 7 proposes 480; server ceiling is 480; grants 480.
        # Matches PLCSIM ground truth (proxy log b4fsw5v9x.output line 7).
        sess = S7Session(peer_address=("127.0.0.1", 40000))
        resp = handle(sess, REF_SETUP_REQ_480)
        self.assertEqual(resp, REF_SETUP_RESP_480)
        self.assertEqual(sess.negotiated_pdu_size, 480)

    def test_handle_echoes_pdu_reference(self):
        sess = S7Session()
        req = encode_request(
            pdu_ref=0xBEEF, max_amq_calling=1, max_amq_called=1,
            pdu_length=240)
        resp = handle(sess, req)
        header = s7header.decode(resp)
        self.assertEqual(header.pdu_ref, 0xBEEF)

    def test_handle_preserves_reference_and_records_negotiated_limits(self):
        sess = S7Session()
        server_limits = SetupCommParam(
            max_amq_calling=3, max_amq_called=8, pdu_length=300)
        req = encode_request(
            pdu_ref=0x1234, max_amq_calling=4, max_amq_called=2,
            pdu_length=480)
        resp = handle(sess, req, server_limits=server_limits)
        header, param, _ = s7header.split(resp)
        parsed = decode_param(param)
        self.assertEqual(header.pdu_ref, 0x1234)
        self.assertEqual(parsed.max_amq_calling, 3)
        self.assertEqual(parsed.max_amq_called, 2)
        self.assertEqual(parsed.pdu_length, 300)
        self.assertEqual(sess.s7_state, "ready")
        self.assertEqual(sess.max_amq_calling, 3)
        self.assertEqual(sess.max_amq_called, 2)
        self.assertEqual(sess.negotiated_pdu_size, 300)

    def test_handle_rejects_zero_amq_and_leaves_session_unready(self):
        for field in ("max_amq_calling", "max_amq_called"):
            sess = S7Session()
            values = {
                "max_amq_calling": 1,
                "max_amq_called": 1,
                "pdu_length": MIN_PDU_LENGTH,
            }
            values[field] = 0
            req = encode_request(pdu_ref=0x2000, **values)
            with self.subTest(field=field):
                with self.assertRaises(SetupCommError):
                    handle(sess, req)
                self.assertEqual(sess.s7_state, "unauthenticated")
                self.assertIsNone(sess.negotiated_pdu_size)
                self.assertIsNone(sess.max_amq_calling)
                self.assertIsNone(sess.max_amq_called)

    def test_handle_downgrades_client_pdu(self):
        # Client proposes 960; server ceiling is 480; grants 480.
        sess = S7Session()
        req = encode_request(
            pdu_ref=1, max_amq_calling=5, max_amq_called=5,
            pdu_length=960)
        resp = handle(sess, req)
        header, param, _ = s7header.split(resp)
        parsed = decode_param(param)
        self.assertEqual(parsed.pdu_length, 480)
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
