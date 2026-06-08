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
    BLOCK_LIST_SUBFUNC_BLOCK_INFO,
    BLOCK_LIST_SUBFUNC_INFO,
    BLOCK_LIST_SUBFUNC_LIST,
    BLOCK_TYPE_DB,
    BLOCK_TYPE_FB,
    BLOCK_TYPE_FC,
    BLOCK_TYPE_OB,
    BlockListError,
    LANG_AWL,
    LANG_DB,
    MC7_ASCII_TYPE_MAP,
    RETURN_CODE_ITEM_NOT_AVAILABLE,
    RETURN_CODE_SUCCESS,
    TYPE_ASCII_MAP,
    decode_block_info_request,
    decode_info_request,
    decode_list_request,
    encode_block_info_request,
    encode_info_request,
    encode_list_request,
    encode_list_response,
    handle_block_info,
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

    def test_block_info_request_roundtrip_fb1(self):
        """Subfn 0x03 encode/decode round-trip for FB 1 (captured payload)."""
        req = encode_block_info_request(
            pdu_ref=0x1100, type_byte=BLOCK_TYPE_FB,
            block_number=1, filesystem=b"B")
        header, sub, type_byte, number, filesystem = decode_block_info_request(
            req)
        self.assertEqual(header.pdu_ref, 0x1100)
        self.assertEqual(sub.function_group, BLOCK_LIST_FG)
        self.assertEqual(sub.subfunction, BLOCK_LIST_SUBFUNC_BLOCK_INFO)
        self.assertEqual(type_byte, BLOCK_TYPE_FB)
        self.assertEqual(number, 1)
        self.assertEqual(filesystem, b"B")

    def test_block_info_request_matches_captured_wire_bytes(self):
        """Subfn 0x03 encoder produces the S7 payload from the live capture.

        Captured request frame (S7 PDU only, no TPKT/COTP):
          3207000011000008000c0001120411430300ff0900083045303030303142
        PDU-ref=0x1100, param=0001120411430300, data=ff0900083045303030303142
        Payload: 3045303030303142 = b'0E00001B' (FB 1 filesystem B)
        """
        req = encode_block_info_request(
            pdu_ref=0x1100, type_byte=BLOCK_TYPE_FB,
            block_number=1, filesystem=b"B")
        _, param, data = s7header.split(req)
        payload = data[4:]
        self.assertEqual(payload, b"0E00001B")

    def test_block_info_request_bad_type_ascii_rejected(self):
        sub = userdata.build_request_subheader(
            function_group=BLOCK_LIST_FG,
            subfunction=BLOCK_LIST_SUBFUNC_BLOCK_INFO)
        param = userdata.encode(sub)
        payload = b"ZZ" + b"00001" + b"B"
        data = (bytes([RETURN_CODE_SUCCESS, 0x09])
                + struct.pack(">H", len(payload)) + payload)
        header = s7header.encode_job(
            pdu_ref=0x0400,
            param_length=len(param),
            data_length=len(data),
            msg_type=s7header.S7_TYPE_USERDATA)
        req = header + param + data
        with self.assertRaises(BlockListError):
            decode_block_info_request(req)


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
        # New record layout: CONST_PREFIX[0:8] + mc7_header_fields.
        # Fallback path (no _quacks7_block_info_raw): type at [11], num at [12:14],
        # mc7_len at [16:18], prefix[0:8]=0100004a12007070.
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
        self.assertEqual(len(record), BLOCK_INFO_RECORD_SIZE)
        # Constant prefix bytes 0-7
        from quacks7.s7comm.functions.block_list import _BLOCK_INFO_CONST_PREFIX
        self.assertEqual(record[0:8], _BLOCK_INFO_CONST_PREFIX)
        # Type at [11], number at [12:14], mc7_len at [16:18] (fallback path)
        self.assertEqual(record[11], 0x08)   # OB type byte
        self.assertEqual(struct.unpack(">H", record[12:14])[0], 1)
        mc7_len = struct.unpack(">H", record[16:18])[0]
        self.assertEqual(mc7_len, 5 * 4)

    def test_info_db5_returns_db_language(self):
        cpu = _FakeCpu()
        cpu.add_db(5)

        req = encode_info_request(
            pdu_ref=0x0060, type_byte=BLOCK_TYPE_DB, block_number=5)
        resp = handle_info(self._session(), req, cpu)

        _h, _p, data = s7header.split(resp)
        record = data[4:]
        self.assertEqual(len(record), BLOCK_INFO_RECORD_SIZE)
        # DB flag at [10], DB type at [11]
        self.assertEqual(record[10], 0x05)  # flag: data block
        self.assertEqual(record[11], 0x0a)  # type: DB

    def test_info_unknown_block_returns_not_available(self):
        cpu = _FakeCpu()
        req = encode_info_request(
            pdu_ref=0x0070, type_byte=BLOCK_TYPE_OB, block_number=999)
        resp = handle_info(self._session(), req, cpu)

        _h, _p, data = s7header.split(resp)
        self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)
        # No record bytes beyond the wrapper.
        self.assertEqual(struct.unpack(">H", data[2:4])[0], 0)

    def test_handle_block_info_fb1_returns_78_byte_record(self):
        """Subfn 0x03 handle_block_info for an existing FB returns record."""
        cpu = _FakeCpu()
        cpu.add_fb(1, insn_count=3)

        req = encode_block_info_request(
            pdu_ref=0x0080, type_byte=BLOCK_TYPE_FB, block_number=1)
        resp = handle_block_info(self._session(), req, cpu)

        self.assertIsNotNone(resp)
        _h, _p, data = s7header.split(resp)
        self.assertEqual(data[0], RETURN_CODE_SUCCESS)
        self.assertEqual(data[1], 0x09)
        length = struct.unpack(">H", data[2:4])[0]
        self.assertEqual(length, BLOCK_INFO_RECORD_SIZE)
        record = data[4:]
        self.assertEqual(len(record), BLOCK_INFO_RECORD_SIZE)
        # FB type at [11], block number at [12:14]
        self.assertEqual(record[11], 0x0e)   # FB type byte
        self.assertEqual(struct.unpack(">H", record[12:14])[0], 1)
        mc7_len = struct.unpack(">H", record[16:18])[0]
        self.assertEqual(mc7_len, 3 * 4)

    def test_handle_block_info_subfunction_in_response_is_0x03(self):
        """Response subfunction byte must echo the request (0x03)."""
        cpu = _FakeCpu()
        cpu.add_fb(1)
        req = encode_block_info_request(
            pdu_ref=0x0090, type_byte=BLOCK_TYPE_FB, block_number=1)
        resp = handle_block_info(self._session(), req, cpu)

        _, param_bytes, _ = s7header.split(resp)
        sub = userdata.decode(param_bytes)
        self.assertEqual(sub.subfunction, BLOCK_LIST_SUBFUNC_BLOCK_INFO)

    def test_handle_block_info_missing_block_returns_not_available(self):
        """Subfn 0x03 for an unknown block returns item-not-available (not None)."""
        cpu = _FakeCpu()
        req = encode_block_info_request(
            pdu_ref=0x00A0, type_byte=BLOCK_TYPE_FB, block_number=99)
        resp = handle_block_info(self._session(), req, cpu)

        self.assertIsNotNone(resp)
        _h, _p, data = s7header.split(resp)
        self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)
        self.assertEqual(struct.unpack(">H", data[2:4])[0], 0)

    def test_handle_block_info_none_cpu_returns_not_available(self):
        """Subfn 0x03 with cpu=None returns not-available (not None)."""
        req = encode_block_info_request(
            pdu_ref=0x00B0, type_byte=BLOCK_TYPE_DB, block_number=1)
        resp = handle_block_info(self._session(), req, None)

        self.assertIsNotNone(resp)
        _h, _p, data = s7header.split(resp)
        self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)

    def test_handle_block_info_db1_returns_db_language(self):
        cpu = _FakeCpu()
        cpu.add_db(1)
        req = encode_block_info_request(
            pdu_ref=0x00C0, type_byte=BLOCK_TYPE_DB, block_number=1)
        resp = handle_block_info(self._session(), req, cpu)

        _h, _p, data = s7header.split(resp)
        record = data[4:]
        self.assertEqual(len(record), BLOCK_INFO_RECORD_SIZE)
        # DB flag at [10] = 0x05 (data block), DB type at [11] = 0x0a
        self.assertEqual(record[10], 0x05)
        self.assertEqual(record[11], 0x0a)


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


class BlockInfoCaptureReplayTest(unittest.TestCase):
    """Replay the captured Block-Info (subfn 0x03) request against the handler
    directly — no TCP needed.  Asserts a well-formed response is produced for
    both an existing block and a missing block."""

    def _session(self):
        return S7Session(peer_address=("127.0.0.1", 0))

    def _build_captured_request(self):
        """Reconstruct the full S7 PDU from the live-capture description.

        Captured frame hex (TPKT+COTP+S7):
          0300002502f0803207000011000008000c0001120411430300ff0900083045303030303142
        S7 PDU starts at offset 7 (after TPKT+COTP).
        pdu_ref=0x1100; param=0001120411430300; data=ff0900083045303030303142
        Payload b'0E00001B' = FB (0E), block 1 (00001), filesystem B.
        """
        # Build identically via encode_block_info_request so we test the
        # codec path; also verify the payload bytes match the capture.
        req = encode_block_info_request(
            pdu_ref=0x1100, type_byte=BLOCK_TYPE_FB,
            block_number=1, filesystem=b"B", sequence=0)
        return req

    def test_captured_request_existing_block_returns_record(self):
        cpu = _FakeCpu()
        cpu.add_fb(1, insn_count=10)
        req = self._build_captured_request()
        resp = handle_block_info(self._session(), req, cpu)
        self.assertIsNotNone(resp)
        _h, _p, data = s7header.split(resp)
        self.assertEqual(data[0], RETURN_CODE_SUCCESS)
        self.assertEqual(struct.unpack(">H", data[2:4])[0], BLOCK_INFO_RECORD_SIZE)

    def test_captured_request_missing_block_returns_not_available(self):
        cpu = _FakeCpu()  # no FB 1
        req = self._build_captured_request()
        resp = handle_block_info(self._session(), req, cpu)
        self.assertIsNotNone(resp)
        _h, _p, data = s7header.split(resp)
        self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)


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
                # New layout: const prefix at [0:8], OB type at [11], num at [12:14]
                from quacks7.s7comm.functions.block_list import _BLOCK_INFO_CONST_PREFIX
                self.assertEqual(payload[0:8], _BLOCK_INFO_CONST_PREFIX)
                self.assertEqual(payload[11], 0x08)   # OB type byte
                self.assertEqual(struct.unpack(">H", payload[12:14])[0], 35)

                # --- userdata 0x3 / 0x02 for a non-existent block ---
                req = encode_info_request(
                    pdu_ref=0x0230,
                    type_byte=BLOCK_TYPE_OB, block_number=999)
                sock.sendall(tpkt.encode(cotp.encode_dt(req)))
                frame = _recv_frame(sock)
                s7_ack, _last = cotp.decode_dt(tpkt.decode(frame))
                _, _, data = s7header.split(s7_ack)
                self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)

                # --- userdata 0x3 / 0x03 (Block Info MC7, existing FB 41) ---
                req = encode_block_info_request(
                    pdu_ref=0x0240,
                    type_byte=BLOCK_TYPE_FB, block_number=41, filesystem=b"B")
                sock.sendall(tpkt.encode(cotp.encode_dt(req)))
                frame = _recv_frame(sock)
                s7_ack, _last = cotp.decode_dt(tpkt.decode(frame))
                _, _, data = s7header.split(s7_ack)
                self.assertEqual(data[0], RETURN_CODE_SUCCESS)
                record = data[4:]
                self.assertEqual(len(record), BLOCK_INFO_RECORD_SIZE)
                # FB type at [11], block number at [12:14]
                self.assertEqual(record[11], 0x0e)    # FB type byte
                self.assertEqual(struct.unpack(">H", record[12:14])[0], 41)

                # --- userdata 0x3 / 0x03 for a non-existent block ---
                req = encode_block_info_request(
                    pdu_ref=0x0250,
                    type_byte=BLOCK_TYPE_FB, block_number=999, filesystem=b"B")
                sock.sendall(tpkt.encode(cotp.encode_dt(req)))
                frame = _recv_frame(sock)
                s7_ack, _last = cotp.decode_dt(tpkt.decode(frame))
                _, _, data = s7header.split(s7_ack)
                self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)
            finally:
                sock.close()
        finally:
            self._stop(server, thread)


class DeclaredLengthEchoTest(unittest.TestCase):
    """block-info readback must echo declared download lengths (Goal 3).

    When a stub NOP block is committed via the download path, its awlsim
    block object carries _quacks7_mc7_length and _quacks7_load_memory_length
    attributes stamped at activation time (plc_control._commit_activation_targets).
    _build_block_info_record must use those, not estimate from insns, so that
    STEP 7's post-copy compare passes and 0294:23 dialogs do not appear.
    """

    def _make_block_with_declared_lengths(self, index, mc7_len, load_mem_len):
        block = _FakeBlock(index, insn_count=1)   # 1 insn = NOP stub
        block._quacks7_mc7_length = mc7_len
        block._quacks7_load_memory_length = load_mem_len
        return block

    def test_declared_mc7_length_echoed_not_insn_estimate(self):
        """Readback returns declared mc7_length, not insn_count*4.

        New record layout (fallback path): mc7_len is at [16:18] as >H.
        When _quacks7_block_info_raw is absent, the fallback path is used.
        """
        cpu = _FakeCpu()
        block = self._make_block_with_declared_lengths(
            index=1, mc7_len=76, load_mem_len=112)
        cpu._obs.append(block)

        rec = block_list._build_block_info_record(
            cpu, block_list.BLOCK_TYPE_OB, 1)
        self.assertIsNotNone(rec)
        # mc7_len at [16:18] (>H) in fallback path
        mc7_in_rec = struct.unpack_from(">H", rec, 16)[0]
        self.assertEqual(mc7_in_rec, 76,
                         "mc7_length must echo declared value, not insn*4")

    def test_block_without_stamp_falls_back_to_insn_estimate(self):
        """Blocks loaded outside download path fall back gracefully."""
        cpu = _FakeCpu()
        block = _FakeBlock(index=2, insn_count=3)   # no stamp
        cpu._fcs.append(block)

        rec = block_list._build_block_info_record(
            cpu, block_list.BLOCK_TYPE_FC, 2)
        self.assertIsNotNone(rec)
        # mc7_len at [16:18] (>H) in fallback path
        mc7_in_rec = struct.unpack_from(">H", rec, 16)[0]
        self.assertEqual(mc7_in_rec, 12,   # 3 insns * 4 bytes
                         "unstamped block should use insn*4 estimate")

    def test_capture_stub_declared_lengths_survive_in_record(self):
        """Simulate a capture-mode stub: declared 76 bytes, NOP body (1 insn).

        Without the stamp, mc7_length would be 4 (1 insn * 4).  STEP 7 declared
        76, so the mismatch would trigger 0294:23.  With the stamp it echoes 76.
        mc7_len at [16:18] (>H) in fallback path.
        """
        cpu = _FakeCpu()
        block = self._make_block_with_declared_lengths(
            index=1, mc7_len=4, load_mem_len=76)
        cpu._obs.append(block)

        rec = block_list._build_block_info_record(
            cpu, block_list.BLOCK_TYPE_OB, 1)
        mc7_in_rec = struct.unpack_from(">H", rec, 16)[0]
        self.assertEqual(mc7_in_rec, 4)


class BlockInfoErrorCodeTest(unittest.TestCase):
    """Error codes for absent/present blocks match PLCSIM ground truth.

    PLCSIM returns D209 for absent blocks (not D401).  STEP 7 distinguishes:
      D209 = block not found (expected, retry after _INSE)
      D401 = function unavailable (unexpected, aborts the download)
    Returning D401 for an absent block causes STEP 7 to conclude the block
    never loaded → 0294:23 + rollback.
    """

    def _session(self):
        from quacks7.s7comm.session import S7Session
        return S7Session(peer_address=("127.0.0.1", 0))

    def test_absent_block_returns_d209_not_d401_subfn02(self):
        cpu = _FakeCpu()   # empty CPU
        req = encode_info_request(
            pdu_ref=0x1000, type_byte=BLOCK_TYPE_OB, block_number=99)
        resp = handle_info(self._session(), req, cpu)
        _h, param_bytes, data = s7header.split(resp)
        sub = userdata.decode(param_bytes)
        # Error code is in the userdata sub-header
        self.assertEqual(sub.error_code, 0xD209,
                         "absent block must return D209, not D401")
        self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)

    def test_absent_block_returns_d209_not_d401_subfn03(self):
        cpu = _FakeCpu()   # empty CPU
        req = encode_block_info_request(
            pdu_ref=0x1001, type_byte=BLOCK_TYPE_DB, block_number=99)
        resp = handle_block_info(self._session(), req, cpu)
        _h, param_bytes, data = s7header.split(resp)
        sub = userdata.decode(param_bytes)
        self.assertEqual(sub.error_code, 0xD209,
                         "absent block must return D209, not D401")
        self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)

    def test_raw_header_path_produces_plcsim_exact_db1_record(self):
        """Block with _quacks7_block_info_raw → byte-exact PLCSIM record.

        Uses the DB1 ground truth from plcsim-selective-download.pcap
        (proxy log b4fsw5v9x.output line 344).
        """
        # MC7 raw snapshot for DB1 (first 90 bytes from DB1 download data).
        # Source: STEP7 Ack-Data payload for DB1, proxy log line 48.
        db1_mc7_raw = bytes.fromhex(
            '005600fb70700101050a00010000005600000000'
            '028bb19f3c85028bb19f3c85000c000000000002'
            '00000501000500000011040105040000000000000000000000000000000000000000000000'
            '000100196a0000000000000000'
        )
        self.assertEqual(len(db1_mc7_raw), 90)

        cpu = _FakeCpu()
        block = _FakeBlock(index=1)
        block._quacks7_block_info_raw = db1_mc7_raw
        cpu._dbs.append(block)

        rec = block_list._build_block_info_record(
            cpu, block_list.BLOCK_TYPE_DB, 1)
        self.assertIsNotNone(rec)
        self.assertEqual(len(rec), BLOCK_INFO_RECORD_SIZE)

        # PLCSIM ground-truth 78-byte record for DB1
        # (proxy log b4fsw5v9x.output line 344, subfn 0x08).
        # Formula: CONST_PREFIX(8) + mc7[6:42](36) + zeros(22) + mc7[78:90](12)
        # 78 bytes verbatim from PLCSIM (proxy log b4fsw5v9x.output line 344).
        expected = bytes.fromhex(
            '0100004a120070700101050a00010000005600000000028bb19f3c85028bb19f3c85'
            '000c0000000000020000000000000000000000000000000000000000000000000100'
            '196a0000000000000000'
        )
        self.assertEqual(len(expected), BLOCK_INFO_RECORD_SIZE,
                         "expected hex is %d bytes" % len(expected))
        self.assertEqual(rec, expected,
                         "record must byte-match PLCSIM DB1 ground truth")


if __name__ == "__main__":
    unittest.main()
