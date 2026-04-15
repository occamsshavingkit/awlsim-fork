# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for block-list / block-info userdata (function group
# 0x3 subfunctions 0x01 / 0x02). Phase 4 Track D criterion 17.
#
# Covers:
#   * Wire format: sub-header + data section framing round-trips.
#   * Subfunction 0x01 counts-by-type (empty-payload request).
#   * Subfunction 0x01 per-type listing (2-byte ASCII request).
#   * Subfunction 0x02 block info for a known block.
#   * Subfunction 0x02 error response for an unknown block.
#   * End-to-end dispatch through S7commServer over a real TCP socket.
#

import socket
import struct
import threading
import time
import unittest

from quacks7.s7comm import cotp, s7header, tpkt, userdata
from quacks7.s7comm.functions import block_list, setup_comm
from quacks7.s7comm.functions.block_list import (
    BLOCK_INFO_RECORD_SIZE,
    BLOCK_LIST_FG,
    BLOCK_LIST_SUBFUNC_INFO,
    BLOCK_LIST_SUBFUNC_LIST,
    BLOCK_TYPE_DB,
    BLOCK_TYPE_FB,
    BLOCK_TYPE_FC,
    BLOCK_TYPE_OB,
    BlockListError,
    LANG_AWL,
    LANG_DB,
    RETURN_CODE_ITEM_NOT_AVAILABLE,
    RETURN_CODE_SUCCESS,
    TYPE_ASCII_MAP,
    decode_info_request,
    decode_list_request,
    encode_info_request,
    encode_list_request,
    encode_list_response,
    handle_info,
    handle_list,
)
from quacks7.s7comm.server import S7commServer
from quacks7.s7comm.session import S7Session


# ---------------------------------------------------------------------
# Fake CPU: the block-list handlers only need allOBs/allDBs/... iterators
# returning objects with an `.index` attribute.
# ---------------------------------------------------------------------


class _FakeBlock(object):
    def __init__(self, index, insn_count=0):
        self.index = index
        self.insns = [None] * insn_count


class _FakeCpu(object):
    def __init__(self):
        self._obs = []
        self._dbs = []
        self._fcs = []
        self._fbs = []
        self._sfcs = []
        self._sfbs = []

    def add_ob(self, number, insn_count=0):
        self._obs.append(_FakeBlock(number, insn_count))

    def add_db(self, number, insn_count=0):
        self._dbs.append(_FakeBlock(number, insn_count))

    def add_fc(self, number, insn_count=0):
        self._fcs.append(_FakeBlock(number, insn_count))

    def add_fb(self, number, insn_count=0):
        self._fbs.append(_FakeBlock(number, insn_count))

    def allOBs(self):
        return iter(self._obs)

    def allDBs(self):
        return iter(self._dbs)

    def allFCs(self):
        return iter(self._fcs)

    def allFBs(self):
        return iter(self._fbs)

    def allSFCs(self):
        return iter(self._sfcs)

    def allSFBs(self):
        return iter(self._sfbs)


# ---------------------------------------------------------------------
# Unit tests for encoders / decoders
# ---------------------------------------------------------------------


class BlockListRequestCodecTest(unittest.TestCase):

    def test_empty_request_roundtrip(self):
        req = encode_list_request(pdu_ref=0x0042, type_byte=None)
        header, sub, wanted = decode_list_request(req)
        self.assertEqual(header.pdu_ref, 0x0042)
        self.assertEqual(sub.function_group, BLOCK_LIST_FG)
        self.assertEqual(sub.subfunction, BLOCK_LIST_SUBFUNC_LIST)
        self.assertIsNone(wanted)

    def test_per_type_request_roundtrip(self):
        req = encode_list_request(pdu_ref=0x0100, type_byte=BLOCK_TYPE_DB)
        header, sub, wanted = decode_list_request(req)
        self.assertEqual(header.pdu_ref, 0x0100)
        self.assertEqual(wanted, BLOCK_TYPE_DB)

    def test_info_request_roundtrip(self):
        req = encode_info_request(
            pdu_ref=0x0200, type_byte=BLOCK_TYPE_OB, block_number=35)
        header, sub, type_byte, number = decode_info_request(req)
        self.assertEqual(header.pdu_ref, 0x0200)
        self.assertEqual(sub.subfunction, BLOCK_LIST_SUBFUNC_INFO)
        self.assertEqual(type_byte, BLOCK_TYPE_OB)
        self.assertEqual(number, 35)

    def test_info_request_bad_type_ascii_rejected(self):
        # Hand-craft a broken 0x02 request: wrong ASCII type code.
        sub = userdata.build_request_subheader(
            function_group=BLOCK_LIST_FG,
            subfunction=BLOCK_LIST_SUBFUNC_INFO)
        param = userdata.encode(sub)
        payload = bytes([0x30]) + b"ZZ" + b"00001"
        data = (bytes([RETURN_CODE_SUCCESS, 0x09])
                + struct.pack(">H", len(payload)) + payload)
        header = s7header.encode_job(
            pdu_ref=0x0300,
            param_length=len(param),
            data_length=len(data),
            msg_type=s7header.S7_TYPE_USERDATA)
        req = header + param + data
        with self.assertRaises(BlockListError):
            decode_info_request(req)


# ---------------------------------------------------------------------
# Handler tests
# ---------------------------------------------------------------------


class BlockListHandlerTest(unittest.TestCase):

    def _session(self):
        s = S7Session(peer_address=("127.0.0.1", 0))
        # The block-list handlers only require is_ready after dispatch
        # decides to route — the handler itself only calls touch().
        return s

    def test_empty_list_returns_counts_by_type(self):
        cpu = _FakeCpu()
        cpu.add_ob(1)
        cpu.add_ob(35)
        cpu.add_ob(100)
        cpu.add_fc(105)
        cpu.add_fb(41)
        cpu.add_db(1)
        cpu.add_db(2)

        req = encode_list_request(pdu_ref=0x0001)
        resp = handle_list(self._session(), req, cpu)

        # Decode the wrapped payload.
        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        # Skip return_code(1) + transport(1) + length(2).
        payload = data[4:]
        # 4 bytes per represented type. We set OBs, FCs, FBs, DBs = 4
        # types. Sorted order: OB(0x38), DB(0x41), FC(0x43), FB(0x45).
        self.assertEqual(len(payload), 4 * 4)
        # Byte offsets:
        #   OB entry: [0x38 | 0x30 | count_be16=3]
        self.assertEqual(payload[0], BLOCK_TYPE_OB)
        self.assertEqual(struct.unpack(">H", payload[2:4])[0], 3)
        #   DB entry: [0x41 | 0x30 | count_be16=2]
        self.assertEqual(payload[4], BLOCK_TYPE_DB)
        self.assertEqual(struct.unpack(">H", payload[6:8])[0], 2)
        #   FC entry: [0x43 | 0x30 | count_be16=1]
        self.assertEqual(payload[8], BLOCK_TYPE_FC)
        self.assertEqual(struct.unpack(">H", payload[10:12])[0], 1)
        #   FB entry: [0x45 | 0x30 | count_be16=1]
        self.assertEqual(payload[12], BLOCK_TYPE_FB)
        self.assertEqual(struct.unpack(">H", payload[14:16])[0], 1)

    def test_per_type_listing_of_dbs(self):
        cpu = _FakeCpu()
        cpu.add_db(1)
        cpu.add_db(10)
        cpu.add_db(5)

        req = encode_list_request(pdu_ref=0x0010, type_byte=BLOCK_TYPE_DB)
        resp = handle_list(self._session(), req, cpu)

        _h, _p, data = s7header.split(resp)
        payload = data[4:]
        # 3 DBs × 4 bytes = 12 bytes, sorted by number ascending.
        self.assertEqual(len(payload), 12)
        self.assertEqual(struct.unpack(">H", payload[0:2])[0], 1)
        self.assertEqual(struct.unpack(">H", payload[4:6])[0], 5)
        self.assertEqual(struct.unpack(">H", payload[8:10])[0], 10)
        # Flags and lang bytes:
        self.assertEqual(payload[2], block_list.BLOCK_FLAGS_LINKED)
        self.assertEqual(payload[3], LANG_AWL)

    def test_info_ob1_returns_78_byte_record(self):
        cpu = _FakeCpu()
        cpu.add_ob(1, insn_count=5)

        req = encode_info_request(
            pdu_ref=0x0050, type_byte=BLOCK_TYPE_OB, block_number=1)
        resp = handle_info(self._session(), req, cpu)

        _h, _p, data = s7header.split(resp)
        self.assertEqual(data[0], RETURN_CODE_SUCCESS)
        self.assertEqual(data[1], 0x09)
        length = struct.unpack(">H", data[2:4])[0]
        self.assertEqual(length, BLOCK_INFO_RECORD_SIZE)
        record = data[4:]
        self.assertEqual(record[0], BLOCK_TYPE_OB)
        self.assertEqual(struct.unpack(">H", record[1:3])[0], 1)
        self.assertEqual(record[3], LANG_AWL)
        mc7_len = struct.unpack(">I", record[5:9])[0]
        self.assertEqual(mc7_len, 5 * 4)  # 5 "insns" × 4 bytes est.

    def test_info_db5_returns_db_language(self):
        cpu = _FakeCpu()
        cpu.add_db(5)

        req = encode_info_request(
            pdu_ref=0x0060, type_byte=BLOCK_TYPE_DB, block_number=5)
        resp = handle_info(self._session(), req, cpu)

        _h, _p, data = s7header.split(resp)
        record = data[4:]
        self.assertEqual(record[0], BLOCK_TYPE_DB)
        self.assertEqual(record[3], LANG_DB)

    def test_info_unknown_block_returns_not_available(self):
        cpu = _FakeCpu()
        req = encode_info_request(
            pdu_ref=0x0070, type_byte=BLOCK_TYPE_OB, block_number=999)
        resp = handle_info(self._session(), req, cpu)

        _h, _p, data = s7header.split(resp)
        self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)
        # No record bytes beyond the wrapper.
        self.assertEqual(struct.unpack(">H", data[2:4])[0], 0)


# ---------------------------------------------------------------------
# End-to-end integration: dispatch through S7commServer over TCP
# ---------------------------------------------------------------------


class _ServerThread(threading.Thread):
    def __init__(self, server):
        super().__init__(daemon=True)
        self.server = server
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    def run(self):
        while not self._stop_event.is_set():
            self.server.poll(timeout=0.05)


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Short recv")
        buf.extend(chunk)
    return bytes(buf)


def _recv_frame(sock):
    header = _recv_exact(sock, tpkt.TPKT_HEADER_SIZE)
    total = tpkt.parse_header(header)
    body = _recv_exact(sock, total - tpkt.TPKT_HEADER_SIZE)
    return header + body


class BlockListEndToEndTest(unittest.TestCase):
    """CR/CC → Setup → userdata 0x3/0x01 → userdata 0x3/0x02 over TCP."""

    def _start_server(self, cpu):
        server = S7commServer(cpu=cpu)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def test_block_list_over_real_socket(self):
        cpu = _FakeCpu()
        cpu.add_ob(1)
        cpu.add_ob(35)
        cpu.add_fc(105)
        cpu.add_fb(41)
        cpu.add_db(1)

        server, thread, host, port = self._start_server(cpu)
        try:
            sock = socket.create_connection((host, port), timeout=2.0)
            try:
                # Handshake
                cr = cotp.CotpConnect(
                    pdu_type=cotp.COTP_PDU_CR,
                    dst_ref=0, src_ref=1,
                    src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
                sock.sendall(tpkt.encode(cotp.encode_connect(cr)))
                _recv_frame(sock)  # CC

                setup = setup_comm.encode_request(
                    pdu_ref=0x0100,
                    max_amq_calling=8, max_amq_called=8, pdu_length=480)
                sock.sendall(tpkt.encode(cotp.encode_dt(setup)))
                _recv_frame(sock)  # Setup ack

                # --- userdata 0x3 / 0x01 (list blocks, counts) ---
                req = encode_list_request(pdu_ref=0x0200)
                sock.sendall(tpkt.encode(cotp.encode_dt(req)))
                frame = _recv_frame(sock)
                s7_ack, _last = cotp.decode_dt(tpkt.decode(frame))
                header = s7header.decode(s7_ack)
                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                _, _, data = s7header.split(s7_ack)
                self.assertEqual(data[0], RETURN_CODE_SUCCESS)
                length = struct.unpack(">H", data[2:4])[0]
                payload = data[4:]
                self.assertEqual(length, len(payload))
                # 4 types × 4 bytes: OB, DB, FC, FB.
                self.assertEqual(length, 16)
                types_in_response = {payload[i] for i in range(0, 16, 4)}
                self.assertIn(BLOCK_TYPE_OB, types_in_response)
                self.assertIn(BLOCK_TYPE_DB, types_in_response)
                self.assertIn(BLOCK_TYPE_FC, types_in_response)
                self.assertIn(BLOCK_TYPE_FB, types_in_response)

                # --- userdata 0x3 / 0x01 (list OBs specifically) ---
                req = encode_list_request(
                    pdu_ref=0x0210, type_byte=BLOCK_TYPE_OB)
                sock.sendall(tpkt.encode(cotp.encode_dt(req)))
                frame = _recv_frame(sock)
                s7_ack, _last = cotp.decode_dt(tpkt.decode(frame))
                _, _, data = s7header.split(s7_ack)
                self.assertEqual(data[0], RETURN_CODE_SUCCESS)
                payload = data[4:]
                # 2 OBs × 4 bytes.
                self.assertEqual(len(payload), 8)
                numbers = {
                    struct.unpack(">H", payload[0:2])[0],
                    struct.unpack(">H", payload[4:6])[0],
                }
                self.assertEqual(numbers, {1, 35})

                # --- userdata 0x3 / 0x02 (block info for OB 35) ---
                req = encode_info_request(
                    pdu_ref=0x0220,
                    type_byte=BLOCK_TYPE_OB, block_number=35)
                sock.sendall(tpkt.encode(cotp.encode_dt(req)))
                frame = _recv_frame(sock)
                s7_ack, _last = cotp.decode_dt(tpkt.decode(frame))
                _, _, data = s7header.split(s7_ack)
                self.assertEqual(data[0], RETURN_CODE_SUCCESS)
                payload = data[4:]
                self.assertEqual(len(payload), BLOCK_INFO_RECORD_SIZE)
                self.assertEqual(payload[0], BLOCK_TYPE_OB)
                self.assertEqual(
                    struct.unpack(">H", payload[1:3])[0], 35)

                # --- userdata 0x3 / 0x02 for a non-existent block ---
                req = encode_info_request(
                    pdu_ref=0x0230,
                    type_byte=BLOCK_TYPE_OB, block_number=999)
                sock.sendall(tpkt.encode(cotp.encode_dt(req)))
                frame = _recv_frame(sock)
                s7_ack, _last = cotp.decode_dt(tpkt.decode(frame))
                _, _, data = s7header.split(s7_ack)
                self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)
            finally:
                sock.close()
        finally:
            self._stop(server, thread)


if __name__ == "__main__":
    unittest.main()
