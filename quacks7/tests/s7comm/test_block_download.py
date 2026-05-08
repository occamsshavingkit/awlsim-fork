# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for DB-only Request Download (S7 function 0x1A).
#

import struct
import unittest

from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download
from quacks7.s7comm.server import S7commServer
from quacks7.s7comm.session import S7Session


def _request_download_pdu(pdu_ref=0x2600, type_code=b"0B",
                          block_number=999, load_memory_length=88,
                          mc7_length=2, length_prefix=b"0"):
    filename = (b"_" + type_code
                + ("%05d" % block_number).encode("ascii") + b"P")
    length_part = (length_prefix
                   + ("%06d" % load_memory_length).encode("ascii")
                   + ("%06d" % mc7_length).encode("ascii"))
    param = (
        struct.pack(
            ">BBHIB",
            block_download.REQUEST_DOWNLOAD_FUNCTION,
            0x00,
            0x0000,
            0x00000000,
            len(filename))
        + filename
        + bytes((len(length_part),))
        + length_part)
    header = s7header.encode_job(pdu_ref, len(param), 0)
    return header + param


def _ready_session():
    session = S7Session(peer_address=("127.0.0.1", 12000))
    session.on_cotp_connected(
        local_ref=0x0100, remote_ref=1,
        local_tsap=b"\x01\x02", remote_tsap=b"\x01\x00")
    session.on_setup_comm(
        pdu_size=240, max_amq_calling=1, max_amq_called=1)
    return session


class RequestDownloadHandleTest(unittest.TestCase):

    def test_db_request_success_acknowledges_and_creates_pending_state(self):
        session = _ready_session()
        req = _request_download_pdu(
            pdu_ref=0x2600, type_code=b"0B", block_number=999,
            load_memory_length=88, mc7_length=2, length_prefix=b"1")

        resp = block_download.handle(session, req)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x2600)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
        self.assertEqual(data, b"")

        pending = session.pending_download
        self.assertIsNotNone(pending)
        self.assertEqual(pending.block_type, block_download.BLOCK_TYPE_DB)
        self.assertEqual(pending.block_number, 999)
        self.assertEqual(pending.filename, b"_0B00999P")
        self.assertEqual(pending.filesystem, b"P")
        self.assertEqual(pending.expected_load_memory_length, 88)
        self.assertEqual(pending.expected_mc7_length, 2)
        self.assertEqual(bytes(pending.arrived_bytes), b"")

    def test_non_db_request_returns_error_without_pending_state(self):
        session = _ready_session()
        req = _request_download_pdu(type_code=b"0A", block_number=1)

        resp = block_download.handle(session, req)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, block_download.S7_ERROR_CLASS_APP)
        self.assertEqual(header.error_code, block_download.S7_ERROR_CODE_UNSUPPORTED)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)

    def test_over_ceiling_request_returns_error_without_pending_state(self):
        session = _ready_session()
        req = _request_download_pdu(
            type_code=b"0B", load_memory_length=89, mc7_length=2)

        resp = block_download.handle(
            session, req, max_load_memory_bytes=88)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, block_download.S7_ERROR_CLASS_APP)
        self.assertEqual(header.error_code, block_download.S7_ERROR_CODE_UNSUPPORTED)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)

    def test_server_dispatch_routes_function_0x1a(self):
        server = S7commServer()
        session = _ready_session()
        req = _request_download_pdu(pdu_ref=0x1234, type_code=b"0B")

        resp = server._dispatch_s7(session, req)

        header, param, _data = s7header.split(resp)
        self.assertEqual(header.pdu_ref, 0x1234)
        self.assertEqual(param, bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
        self.assertIsNotNone(session.pending_download)

    def test_server_dispatch_returns_error_for_malformed_request_download(self):
        server = S7commServer()
        session = _ready_session()
        param = bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,))
        req = s7header.encode_job(0x5678, len(param), 0) + param

        resp = server._dispatch_s7(session, req)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.pdu_ref, 0x5678)
        self.assertEqual(header.error_class, block_download.S7_ERROR_CLASS_APP)
        self.assertEqual(header.error_code, block_download.S7_ERROR_CODE_UNSUPPORTED)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)


if __name__ == "__main__":
    unittest.main()
