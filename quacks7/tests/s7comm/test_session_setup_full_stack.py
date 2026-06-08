# -*- coding: utf-8 -*-
#
# Full-stack S7comm session setup integration tests.
#
# These tests intentionally stop after COTP CR/CC and S7 Setup
# Communication. Read, write, block, diagnostic, and control operations
# belong to later user stories and are not exercised here.
#

import socket
import struct
import time
import unittest

from quacks7.s7comm import cotp, s7header, tpkt
from quacks7.s7comm.client import S7Client
from quacks7.s7comm.functions import setup_comm
from quacks7.s7comm.server import S7commServer
from quacks7.s7comm.session import COTP_CONNECTED, S7_READY
from quacks7.tests.s7comm.test_server_integration import (
    FakeCpu,
    FakeCpuConfig,
    _ServerThread,
)


RACK = 1
SLOT = 3
SRC_TSAP = b"\x01\x00"
DST_TSAP = bytes((0x01, (RACK << 5) | SLOT))
CLIENT_REF = 0x1201
SERVER_REF = 0x0100
SETUP_REF = 0x2201


class _SocketClient(object):
    def __init__(self, host, port, timeout=2.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def exchange(self, frame):
        self.sock.sendall(frame)
        return self._recv_one_frame()

    def _recv_one_frame(self):
        header = self._recv_exact(tpkt.TPKT_HEADER_SIZE)
        total = tpkt.parse_header(header)
        body = self._recv_exact(total - tpkt.TPKT_HEADER_SIZE)
        return header + body

    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Short recv")
            buf.extend(chunk)
        return bytes(buf)


class SessionSetupFullStackTest(unittest.TestCase):
    def _start_server(self):
        server = S7commServer(cpu=FakeCpu(), config=FakeCpuConfig())
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def _single_session(self, server):
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if len(server._connections) == 1:
                return next(iter(server._connections.values())).session
            time.sleep(0.01)
        self.fail("server did not expose exactly one active session")

    def _assert_tpkt_frame(self, frame):
        self.assertGreaterEqual(len(frame), tpkt.TPKT_HEADER_SIZE)
        version, reserved, total = struct.unpack(
            ">BBH", frame[:tpkt.TPKT_HEADER_SIZE])
        self.assertEqual(version, tpkt.TPKT_VERSION)
        self.assertEqual(reserved, 0)
        self.assertEqual(total, len(frame))
        self.assertEqual(tpkt.parse_header(frame[:tpkt.TPKT_HEADER_SIZE]),
                         len(frame))

    def test_raw_socket_setup_records_tpkt_cotp_tsap_limits_and_ready_state(self):
        server, thread, host, port = self._start_server()
        try:
            client = _SocketClient(host, port)
            try:
                cr = cotp.CotpConnect(
                    pdu_type=cotp.COTP_PDU_CR,
                    dst_ref=0x0000,
                    src_ref=CLIENT_REF,
                    src_tsap=SRC_TSAP,
                    dst_tsap=DST_TSAP,
                )
                cr_frame = tpkt.encode(cotp.encode_connect(cr))
                self._assert_tpkt_frame(cr_frame)

                cc_frame = client.exchange(cr_frame)
                self._assert_tpkt_frame(cc_frame)
                cc = cotp.decode_connect(tpkt.decode(cc_frame))

                self.assertEqual(cc.pdu_type, cotp.COTP_PDU_CC)
                self.assertEqual(cc.dst_ref, CLIENT_REF)
                self.assertEqual(cc.src_ref, SERVER_REF)
                self.assertEqual(cc.src_tsap, SRC_TSAP)
                self.assertEqual(cc.dst_tsap, DST_TSAP)
                self.assertEqual(cc.tpdu_size_code,
                                 cotp.DEFAULT_TPDU_SIZE_CODE)

                session = self._single_session(server)
                self.assertEqual(session.cotp_state, COTP_CONNECTED)
                self.assertEqual(session.cotp_src_ref, SERVER_REF)
                self.assertEqual(session.cotp_dst_ref, CLIENT_REF)
                self.assertEqual(session.tsap_local, DST_TSAP)
                self.assertEqual(session.tsap_remote, SRC_TSAP)
                self.assertFalse(session.is_ready)

                setup_req = setup_comm.encode_request(
                    pdu_ref=SETUP_REF,
                    max_amq_calling=8,
                    max_amq_called=4,
                    pdu_length=960,
                )
                setup_frame = tpkt.encode(cotp.encode_dt(setup_req))
                self._assert_tpkt_frame(setup_frame)

                setup_ack_frame = client.exchange(setup_frame)
                self._assert_tpkt_frame(setup_ack_frame)
                setup_ack, last = cotp.decode_dt(tpkt.decode(setup_ack_frame))
                self.assertTrue(last)

                header, param, data = s7header.split(setup_ack)
                negotiated = setup_comm.decode_param(param)
                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                self.assertEqual(header.pdu_ref, SETUP_REF)
                self.assertEqual(data, b"")
                self.assertEqual(negotiated.pdu_length, 480)
                self.assertEqual(negotiated.max_amq_calling, 1)
                self.assertEqual(negotiated.max_amq_called, 1)

                self.assertEqual(session.s7_state, S7_READY)
                self.assertTrue(session.is_ready)
                self.assertEqual(session.negotiated_pdu_size, 480)
                self.assertEqual(session.max_amq_calling, 1)
                self.assertEqual(session.max_amq_called, 1)
            finally:
                client.close()
        finally:
            self._stop(server, thread)

    def test_client_connect_surface_uses_rack_slot_route_and_negotiated_pdu(self):
        server, thread, host, port = self._start_server()
        try:
            client = S7Client(timeout=2.0)
            try:
                client.connect(host, port, rack=RACK, slot=SLOT)
                self.assertTrue(client.connected)

                session = self._single_session(server)
                self.assertEqual(session.cotp_state, COTP_CONNECTED)
                self.assertEqual(session.s7_state, S7_READY)
                self.assertTrue(session.is_ready)
                self.assertEqual(session.tsap_local, DST_TSAP)
                self.assertEqual(session.tsap_remote, S7Client.DEFAULT_SRC_TSAP)
                self.assertEqual(session.negotiated_pdu_size, 480)
                self.assertEqual(session.max_amq_calling, 1)
                self.assertEqual(session.max_amq_called, 1)
                self.assertEqual(client._max_pdu, 480)
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)


if __name__ == "__main__":
    unittest.main()
