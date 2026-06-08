# -*- coding: utf-8 -*-
#
# QuackS7 — Full-session replay test (criterion 13).
#
# Replays a realistic client-to-server session through our codecs:
#
#     client                                server
#       |  CR  (COTP connect request)         |
#       |------------------------------------>|
#       |  CC  (COTP connect confirm)         |
#       |<------------------------------------|
#       |  DT + Setup-Comm Job 0xF0           |
#       |------------------------------------>|
#       |  DT + Setup-Comm Ack-Data           |
#       |<------------------------------------|
#       |  DT + Read-SZL 0x0011 Userdata      |
#       |------------------------------------>|
#       |  DT + Read-SZL 0x0011 Ack-Data      |
#       |<------------------------------------|
#
# Each frame is TPKT(COTP(payload)). Wireshark dissects the whole stack.
# We can't invoke Wireshark from pytest, but what we can verify is every
# invariant Wireshark's dissector would check:
#
#   - TPKT version = 3; TPKT total-length matches buffer length
#   - COTP LI = (PDU length) - 1; PDU type in {CR, CC, DT}
#   - S7 protocol_id = 0x32; param_length + data_length + header_size
#     equals S7 buffer length
#   - Userdata sub-header marker = 00 01 12; param_length = 8
#   - Every PDU round-trips cleanly through encode + decode
#
# A failure on any of these would cause Wireshark to mark the frame
# "Malformed Packet".
#

import struct
import unittest

from quacks7.s7comm import cotp, s7header, tpkt, userdata
from quacks7.s7comm.functions import read_szl, setup_comm
from quacks7.s7comm.session import S7Session
from quacks7.s7comm.szl.catalog import default_catalog
from quacks7.s7comm.szl.identification import (
    MLFB_SIZE, SZL_0011_RECORD_SIZE, SZL_ID_MODULE_IDENT)


CLIENT_SRC_REF = 0x0001
SERVER_SRC_REF = 0x0100
# TIA Portal-style TSAPs: ISO-on-TCP (0x01) + rack/slot (0x00 0x02).
CLIENT_TSAP = bytes.fromhex("0100")
SERVER_TSAP = bytes.fromhex("0102")


class FakeCpuConfig(object):
    def __init__(self, order_number=None, firmware_version=None):
        self.order_number = order_number
        self.firmware_version = firmware_version


def _assert_tpkt_valid(testcase, frame):
    """Wireshark would flag any of these as Malformed."""
    testcase.assertGreaterEqual(len(frame), tpkt.TPKT_HEADER_SIZE,
                                "TPKT frame shorter than header")
    version, reserved, total = struct.unpack(">BBH", frame[:4])
    testcase.assertEqual(version, tpkt.TPKT_VERSION, "TPKT version")
    testcase.assertEqual(total, len(frame), "TPKT declared length")


def _assert_cotp_connect_valid(testcase, cotp_bytes, expected_pdu_type):
    """LI must match the byte count, PDU type must be CR or CC."""
    testcase.assertGreaterEqual(len(cotp_bytes), 7, "COTP too short")
    li = cotp_bytes[0]
    testcase.assertEqual(1 + li, len(cotp_bytes), "COTP LI mismatch")
    testcase.assertEqual(cotp_bytes[1], expected_pdu_type, "COTP PDU type")


def _assert_cotp_dt_valid(testcase, cotp_bytes):
    testcase.assertGreaterEqual(len(cotp_bytes), 3)
    testcase.assertEqual(cotp_bytes[0], 0x02, "COTP DT LI")
    testcase.assertEqual(cotp_bytes[1], cotp.COTP_PDU_DT, "COTP DT type")


def _assert_s7_valid(testcase, s7_bytes, expected_msg_type):
    """Validate S7 header field consistency."""
    testcase.assertEqual(s7_bytes[0], s7header.S7_PROTOCOL_ID, "S7 protocol id")
    header = s7header.decode(s7_bytes)
    testcase.assertEqual(header.msg_type, expected_msg_type, "S7 msg_type")
    expected_total = (header.header_size
                      + header.param_length + header.data_length)
    testcase.assertEqual(expected_total, len(s7_bytes),
                         "S7 header/payload length mismatch")


def _build_client_cr(pdu_ref=None):
    """Client sends a COTP CR."""
    cr = cotp.CotpConnect(
        pdu_type=cotp.COTP_PDU_CR,
        dst_ref=0x0000, src_ref=CLIENT_SRC_REF,
        class_options=0x00,
        tpdu_size_code=cotp.DEFAULT_TPDU_SIZE_CODE,
        src_tsap=CLIENT_TSAP,
        dst_tsap=SERVER_TSAP)
    return tpkt.encode(cotp.encode_connect(cr))


def _server_reply_cc(session, cr_frame):
    """Server parses CR, marks the session COTP-connected, builds CC."""
    cr = cotp.decode_connect(tpkt.decode(cr_frame))
    cc = cotp.make_cc_from_cr(cr, server_src_ref=SERVER_SRC_REF)
    session.on_cotp_connected(
        local_ref=SERVER_SRC_REF, remote_ref=cr.src_ref,
        local_tsap=cr.dst_tsap, remote_tsap=cr.src_tsap)
    return tpkt.encode(cotp.encode_connect(cc))


def _build_client_setup(pdu_ref=1):
    s7_pdu = setup_comm.encode_request(
        pdu_ref=pdu_ref,
        max_amq_calling=8, max_amq_called=8, pdu_length=480)
    return tpkt.encode(cotp.encode_dt(s7_pdu, last_data_unit=True))


def _server_reply_setup(session, setup_frame):
    s7_request, _ = cotp.decode_dt(tpkt.decode(setup_frame))
    s7_response = setup_comm.handle(session, s7_request)
    return tpkt.encode(cotp.encode_dt(s7_response, last_data_unit=True))


def _build_client_read_szl(pdu_ref=2, szl_id=0x0011, szl_index=0x0001):
    s7_pdu = read_szl.encode_request(
        pdu_ref=pdu_ref, szl_id=szl_id, szl_index=szl_index)
    return tpkt.encode(cotp.encode_dt(s7_pdu, last_data_unit=True))


def _server_reply_read_szl(session, szl_frame, cpu_config):
    cat = default_catalog()
    s7_request, _ = cotp.decode_dt(tpkt.decode(szl_frame))
    s7_response = read_szl.handle(session, s7_request, cat, cpu_config)
    return tpkt.encode(cotp.encode_dt(s7_response, last_data_unit=True))


def _new_session():
    return S7Session(peer_address=("127.0.0.1", 40000))


class CrCcRoundTripTest(unittest.TestCase):

    def test_cr_and_cc_are_wireshark_clean(self):
        session = _new_session()
        cr_frame = _build_client_cr()
        _assert_tpkt_valid(self, cr_frame)
        cr_cotp = tpkt.decode(cr_frame)
        _assert_cotp_connect_valid(self, cr_cotp, cotp.COTP_PDU_CR)

        cc_frame = _server_reply_cc(session, cr_frame)
        _assert_tpkt_valid(self, cc_frame)
        cc_cotp = tpkt.decode(cc_frame)
        _assert_cotp_connect_valid(self, cc_cotp, cotp.COTP_PDU_CC)

    def test_cc_echoes_tsaps(self):
        session = _new_session()
        cr_frame = _build_client_cr()
        cc_frame = _server_reply_cc(session, cr_frame)
        cc = cotp.decode_connect(tpkt.decode(cc_frame))
        self.assertEqual(cc.src_tsap, CLIENT_TSAP)
        self.assertEqual(cc.dst_tsap, SERVER_TSAP)
        self.assertEqual(cc.dst_ref, CLIENT_SRC_REF)
        self.assertEqual(cc.src_ref, SERVER_SRC_REF)


class SetupCommRoundTripTest(unittest.TestCase):

    def test_setup_comm_frame_is_wireshark_clean(self):
        session = _new_session()
        _server_reply_cc(session, _build_client_cr())

        req_frame = _build_client_setup(pdu_ref=0xABCD)
        _assert_tpkt_valid(self, req_frame)
        cotp_bytes = tpkt.decode(req_frame)
        _assert_cotp_dt_valid(self, cotp_bytes)
        s7_bytes, last = cotp.decode_dt(cotp_bytes)
        self.assertTrue(last)
        _assert_s7_valid(self, s7_bytes, s7header.S7_TYPE_JOB)

        resp_frame = _server_reply_setup(session, req_frame)
        _assert_tpkt_valid(self, resp_frame)
        cotp_bytes = tpkt.decode(resp_frame)
        _assert_cotp_dt_valid(self, cotp_bytes)
        s7_bytes, last = cotp.decode_dt(cotp_bytes)
        self.assertTrue(last)
        _assert_s7_valid(self, s7_bytes, s7header.S7_TYPE_ACK_DATA)

        self.assertTrue(session.is_ready)

    def test_setup_comm_pdu_ref_round_trip(self):
        session = _new_session()
        _server_reply_cc(session, _build_client_cr())
        req_frame = _build_client_setup(pdu_ref=0xABCD)
        resp_frame = _server_reply_setup(session, req_frame)
        s7_bytes, _ = cotp.decode_dt(tpkt.decode(resp_frame))
        header = s7header.decode(s7_bytes)
        self.assertEqual(header.pdu_ref, 0xABCD)


class ReadSzlRoundTripTest(unittest.TestCase):

    def _session(self):
        # Prime session with CR/CC then Setup-Comm.
        session = _new_session()
        _server_reply_cc(session, _build_client_cr())
        _server_reply_setup(session, _build_client_setup())
        return session

    def test_read_szl_frame_is_wireshark_clean(self):
        session = self._session()
        cpu_config = FakeCpuConfig(order_number="6ES7 416-3ER05-0AB0",
                                   firmware_version="V6.0.3")

        req_frame = _build_client_read_szl(pdu_ref=0x4242, szl_id=0x0011,
                                           szl_index=0x0001)
        _assert_tpkt_valid(self, req_frame)
        cotp_bytes = tpkt.decode(req_frame)
        _assert_cotp_dt_valid(self, cotp_bytes)
        s7_bytes, _ = cotp.decode_dt(cotp_bytes)
        _assert_s7_valid(self, s7_bytes, s7header.S7_TYPE_USERDATA)

        # Sub-header marker check (Wireshark's userdata dissector).
        _, param, _ = s7header.split(s7_bytes)
        self.assertEqual(param[:3], userdata.USERDATA_PARAM_MARKER)
        self.assertEqual(param[3], userdata.USERDATA_PARAM_LONG)

        resp_frame = _server_reply_read_szl(session, req_frame, cpu_config)
        _assert_tpkt_valid(self, resp_frame)
        cotp_bytes = tpkt.decode(resp_frame)
        _assert_cotp_dt_valid(self, cotp_bytes)
        s7_bytes, _ = cotp.decode_dt(cotp_bytes)
        _assert_s7_valid(self, s7_bytes, s7header.S7_TYPE_ACK_DATA)
        _, param, _ = s7header.split(s7_bytes)
        self.assertEqual(param[:3], userdata.USERDATA_PARAM_MARKER)
        self.assertEqual(param[3], userdata.USERDATA_PARAM_LONG)

    def test_read_szl_returns_plcsim_mlfb(self):
        # Identity is static; config order_number is ignored.
        # PLCSIM MLFB = "6ES7 841-0CC05-0YA5 "
        session = self._session()
        cpu_config = FakeCpuConfig(order_number="6ES7 416-3ER05-0AB0",
                                   firmware_version="V6.0.3")
        req_frame = _build_client_read_szl(pdu_ref=0x4242, szl_id=0x0011,
                                           szl_index=0x0001)
        resp_frame = _server_reply_read_szl(session, req_frame, cpu_config)
        s7_bytes, _ = cotp.decode_dt(tpkt.decode(resp_frame))
        _, _, data = s7header.split(s7_bytes)
        payload = data[4:]
        _, _, _, n_dr = struct.unpack(">HHHH", payload[:8])
        self.assertEqual(n_dr, 1)
        record = payload[8:8 + SZL_0011_RECORD_SIZE]
        mlfb = record[2:2 + MLFB_SIZE]
        self.assertTrue(mlfb.startswith(b"6ES7 841-0CC05-0YA5"))


class FullSessionReplayTest(unittest.TestCase):
    """The whole conversation, end to end. Every frame is verified
    Wireshark-clean and every response round-trips back through the
    decoder stack.
    """

    def test_full_session(self):
        session = _new_session()
        frames = []  # record all wire bytes for diagnostics

        # --- 1. Client CR -------------------------------------------
        cr_frame = _build_client_cr()
        frames.append(("C->S", "CR", cr_frame))
        _assert_tpkt_valid(self, cr_frame)
        _assert_cotp_connect_valid(self,
                                   tpkt.decode(cr_frame), cotp.COTP_PDU_CR)

        # --- 2. Server CC -------------------------------------------
        cc_frame = _server_reply_cc(session, cr_frame)
        frames.append(("S->C", "CC", cc_frame))
        _assert_tpkt_valid(self, cc_frame)
        _assert_cotp_connect_valid(self,
                                   tpkt.decode(cc_frame), cotp.COTP_PDU_CC)

        # --- 3. Client Setup-Comm Job -------------------------------
        setup_req = _build_client_setup(pdu_ref=0x0001)
        frames.append(("C->S", "Setup Job", setup_req))
        _assert_tpkt_valid(self, setup_req)
        _assert_cotp_dt_valid(self, tpkt.decode(setup_req))
        _assert_s7_valid(self,
                         cotp.decode_dt(tpkt.decode(setup_req))[0],
                         s7header.S7_TYPE_JOB)

        # --- 4. Server Setup-Comm Ack-Data --------------------------
        setup_resp = _server_reply_setup(session, setup_req)
        frames.append(("S->C", "Setup Ack", setup_resp))
        _assert_tpkt_valid(self, setup_resp)
        _assert_cotp_dt_valid(self, tpkt.decode(setup_resp))
        _assert_s7_valid(self,
                         cotp.decode_dt(tpkt.decode(setup_resp))[0],
                         s7header.S7_TYPE_ACK_DATA)
        self.assertTrue(session.is_ready)
        self.assertGreaterEqual(session.negotiated_pdu_size,
                                setup_comm.MIN_PDU_LENGTH)

        # --- 5. Client Read-SZL 0x0011 ------------------------------
        szl_req = _build_client_read_szl(pdu_ref=0x0002,
                                         szl_id=SZL_ID_MODULE_IDENT,
                                         szl_index=0x0001)
        frames.append(("C->S", "SZL 0x0011 Req", szl_req))
        _assert_tpkt_valid(self, szl_req)
        _assert_cotp_dt_valid(self, tpkt.decode(szl_req))
        _assert_s7_valid(self,
                         cotp.decode_dt(tpkt.decode(szl_req))[0],
                         s7header.S7_TYPE_USERDATA)

        # --- 6. Server Read-SZL 0x0011 Ack-Data ---------------------
        cfg = FakeCpuConfig(order_number="6ES7 416-3ER05-0AB0",
                            firmware_version="V6.0.3")
        szl_resp = _server_reply_read_szl(session, szl_req, cfg)
        frames.append(("S->C", "SZL 0x0011 Ack", szl_resp))
        _assert_tpkt_valid(self, szl_resp)
        _assert_cotp_dt_valid(self, tpkt.decode(szl_resp))
        _assert_s7_valid(self,
                         cotp.decode_dt(tpkt.decode(szl_resp))[0],
                         s7header.S7_TYPE_ACK_DATA)

        # Every frame should be non-empty and consistent.
        self.assertEqual(len(frames), 6)
        for direction, name, frame in frames:
            self.assertGreater(len(frame), 0,
                               "empty frame: %s %s" % (direction, name))


if __name__ == "__main__":
    unittest.main()
