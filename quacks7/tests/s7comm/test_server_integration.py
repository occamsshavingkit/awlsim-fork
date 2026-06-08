# -*- coding: utf-8 -*-
#
# QuackS7 — End-to-end integration test for the select-based S7comm
# server. Covers Phase 3 acceptance criterion 1 (COTP + Setup Comm ≥240
# handshake over a real TCP socket) and criterion 15 (Wireshark-clean
# full session — CR/CC/Setup/ReadVar/WriteVar/ReadSZL/Stop/Control).
#
# A real socket connects to the server on a dynamically-assigned port,
# exchanges the full sequence of PDUs, and verifies every response is
# consistent with what its decoder expects. Any protocol-level glitch
# (wrong S7 msg_type, bad TPKT length, missing userdata marker) will
# raise here — the same checks Wireshark's s7comm dissector runs.
#

import socket
import struct
import threading
import time
import unittest
from unittest import mock

from awlsim.common.blockinfo import BlockInfo
from quacks7.s7comm import cotp, s7header, tpkt, userdata
from quacks7.s7comm.functions import (
    address,
    block_download,
    plc_control,
    read_szl,
    read_var,
    setup_comm,
    write_var,
)
from quacks7.s7comm.server import S7commServer
from quacks7.s7comm.session import PendingActivationState
from quacks7.s7comm.szl.identification import SZL_ID_MODULE_IDENT


class FakeMemory(object):
    """Minimal stand-in for awlsim's AwlMemory.

    Backs a bytearray and offers the subset of the fetch/store interface
    the Read Var / Write Var handlers actually call.
    """

    def __init__(self, size=32):
        self._buf = bytearray(size)

    def _check_range(self, byte_off, length_bytes):
        if byte_off < 0 or byte_off + length_bytes > len(self._buf):
            from awlsim.common.exceptions import AwlSimError
            raise AwlSimError("FakeMemory: out of range")

    def fetch(self, offset, width_bits):
        from awlsim.core.memory import make_AwlMemoryObject_fromBytes
        byte_off = offset.byteOffset
        bit_off = offset.bitOffset
        if width_bits == 1:
            self._check_range(byte_off, 1)
            bit = (self._buf[byte_off] >> bit_off) & 0x01
            return make_AwlMemoryObject_fromBytes(bytes((bit,)), 1)
        n_bytes = width_bits // 8
        self._check_range(byte_off, n_bytes)
        return make_AwlMemoryObject_fromBytes(
            bytes(self._buf[byte_off:byte_off + n_bytes]), width_bits)

    def store(self, offset, mem_obj):
        from awlsim.core.memory import AwlMemoryObject_asBytes
        byte_off = offset.byteOffset
        bit_off = offset.bitOffset
        raw = AwlMemoryObject_asBytes(mem_obj)
        if len(raw) == 1 and mem_obj.width == 1:
            self._check_range(byte_off, 1)
            v = self._buf[byte_off]
            if raw[0] & 0x01:
                v |= (1 << bit_off)
            else:
                v &= ~(1 << bit_off)
            self._buf[byte_off] = v & 0xFF
            return
        self._check_range(byte_off, len(raw))
        self._buf[byte_off:byte_off + len(raw)] = raw

    def fetchPyBytes(self, byteOffset, bitOffset, widthBits):
        if widthBits == 1:
            self._check_range(byteOffset, 1)
            bit = (self._buf[byteOffset] >> bitOffset) & 0x01
            return bytes((bit,))
        n_bytes = widthBits // 8
        self._check_range(byteOffset, n_bytes)
        return bytes(self._buf[byteOffset:byteOffset + n_bytes])

    def storePyBytes(self, byteOffset, bitOffset, data, widthBits):
        if widthBits == 1:
            self._check_range(byteOffset, 1)
            v = self._buf[byteOffset]
            if data[0] & 0x01:
                v |= (1 << bitOffset)
            else:
                v &= ~(1 << bitOffset)
            self._buf[byteOffset] = v & 0xFF
            return
        self._check_range(byteOffset, len(data))
        self._buf[byteOffset:byteOffset + len(data)] = data


class FakeCpu(object):
    def __init__(self):
        self.inputs = FakeMemory(32)
        self.outputs = FakeMemory(32)
        self.flags = FakeMemory(32)
        self._dbs = {}
        self.blocks = set()
        self.removed_blocks = []

    def getDB(self, number):
        return self._dbs.get(number)

    def addDB(self, db):
        self._dbs[db.index] = db
        self.blocks.add((BlockInfo.TYPE_DB, db.index))

    def getBlockInfos(self, getOBInfo=False, getFCInfo=False,
                      getFBInfo=False, getDBInfo=False, getUDTInfo=False):
        wants = set()
        if getOBInfo:
            wants.add(BlockInfo.TYPE_OB)
        if getFCInfo:
            wants.add(BlockInfo.TYPE_FC)
        if getFBInfo:
            wants.add(BlockInfo.TYPE_FB)
        if getDBInfo:
            wants.add(BlockInfo.TYPE_DB)
        if getUDTInfo:
            wants.add(BlockInfo.TYPE_UDT)
        return [BlockInfo(block_type, block_number)
                for block_type, block_number in sorted(self.blocks)
                if block_type in wants]

    def removeBlock(self, block_info, sanityChecks=True):
        key = (block_info.blockType, block_info.blockIndex)
        if key not in self.blocks:
            raise KeyError(key)
        self.blocks.remove(key)
        self.removed_blocks.append((key, sanityChecks))


class FakeCpuConfig(object):
    def __init__(self, **kwargs):
        self.order_number = "6ES7 416-3ER05-0AB0"
        self.firmware_version = "V6.0.3"
        self.plc_name = "QuackS7-Test"
        for k, v in kwargs.items():
            setattr(self, k, v)


class _ServerThread(threading.Thread):
    """Run an S7commServer in a background thread, stop via flag.

    The server itself is single-threaded (one select loop). This thread
    just pumps ``poll()`` at 10 Hz until ``stop()``.
    """

    def __init__(self, server):
        super().__init__(daemon=True)
        self.server = server
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    def run(self):
        while not self._stop_event.is_set():
            self.server.poll(timeout=0.05)


class _SocketClient(object):
    """Thin blocking-socket wrapper: send a TPKT frame, recv one back."""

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

    def send_no_reply(self, frame):
        self.sock.sendall(frame)

    def send_bytes(self, data):
        self.sock.sendall(data)

    def recv_frames_from_stream(self, count, max_chunk=7):
        frames = []
        buf = bytearray()
        while len(frames) < count:
            while len(buf) < tpkt.TPKT_HEADER_SIZE:
                chunk = self.sock.recv(max_chunk)
                if not chunk:
                    raise ConnectionError("Short recv")
                buf.extend(chunk)
            total = tpkt.parse_header(bytes(buf[:tpkt.TPKT_HEADER_SIZE]))
            while len(buf) < total:
                chunk = self.sock.recv(min(max_chunk, total - len(buf)))
                if not chunk:
                    raise ConnectionError("Short recv")
                buf.extend(chunk)
            frames.append(bytes(buf[:total]))
            del buf[:total]
        return frames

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


def _control_pi_request(pdu_ref, service_name, parameter_block):
    tag = service_name.encode("ascii")
    param = (
        struct.pack(">B6xBH", plc_control.CONTROL_FUNCTION, 0xFD,
                    len(parameter_block))
        + parameter_block
        + bytes((len(tag),))
        + tag)
    header = s7header.encode_job(pdu_ref, len(param), 0)
    return header + param


def _delete_id(type_code, block_number, filesystem=b"P"):
    return type_code + ("%05d" % block_number).encode("ascii") + filesystem


def _delete_request(pdu_ref, identifiers):
    parameter_block = bytes((len(identifiers), 0x00)) + b"".join(identifiers)
    return _control_pi_request(pdu_ref, plc_control.PI_DELETE, parameter_block)


def _insert_request(pdu_ref, identifiers):
    parameter_block = bytes((len(identifiers), 0x00)) + b"".join(identifiers)
    return _control_pi_request(pdu_ref, plc_control.PI_INSERT, parameter_block)


def _request_download_pdu(pdu_ref, block_number=999,
                          load_memory_length=88, mc7_length=2):
    filename = (b"_0A"
                + ("%05d" % block_number).encode("ascii") + b"P")
    length_part = (b"0"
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
    return s7header.encode_job(pdu_ref, len(param), 0) + param


def _download_block_ack_data_pdu(pdu_ref, payload, parameter_status=0x00):
    param = bytes((block_download.DOWNLOAD_BLOCK_FUNCTION, parameter_status))
    data = struct.pack(">H", len(payload)) + b"\x00\xfb" + payload
    return s7header.encode_ack_data(pdu_ref, len(param), len(data)) + param + data


def _download_ended_ack_data_pdu(pdu_ref):
    param = bytes((block_download.DOWNLOAD_ENDED_FUNCTION,))
    return s7header.encode_ack_data(pdu_ref, len(param), 0) + param


def _raw_db_payload(block_number=999, payload=b"\xa5\x5a",
                    interface=b"\x5a\x00\x05\xe7\x03\x05\x00\x01"
                              b"\x00\x11\x04\x01\x02\x0c"):
    raw = bytearray(88)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = 0x0A
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", len(raw))
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", len(payload))
    data_start = 36 + len(interface)
    raw[36:data_start] = interface
    raw[data_start:data_start + len(payload)] = payload
    return bytes(raw)


class S7CommServerIntegrationTest(unittest.TestCase):
    """Full CR → CC → Setup → ReadVar → WriteVar → ReadSZL → Stop →
    Control conversation over a real TCP socket.
    """

    def _start_server(self):
        cpu = FakeCpu()
        # Prime M10 to 0x42 and M0.3 to 1 so reads can verify.
        cpu.flags._buf[10] = 0x42
        cpu.flags._buf[0] = 0x08  # bit 3
        config = FakeCpuConfig(allow_live_block_download=True)
        server = S7commServer(cpu=cpu, config=config)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port, cpu

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def _connect_ready_client(self, host, port):
        client = _SocketClient(host, port)
        cr = cotp.CotpConnect(
            pdu_type=cotp.COTP_PDU_CR,
            dst_ref=0x0000, src_ref=0x0001,
            src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
        client.exchange(tpkt.encode(cotp.encode_connect(cr)))
        setup_req = setup_comm.encode_request(
            pdu_ref=0x0100,
            max_amq_calling=8, max_amq_called=8, pdu_length=480)
        client.exchange(tpkt.encode(cotp.encode_dt(setup_req)))
        return client

    def _single_session(self, server):
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if len(server._connections) == 1:
                return next(iter(server._connections.values())).session
            time.sleep(0.01)
        self.fail("server did not expose exactly one active session")

    def _stage_pending_db(self, session, block_number=999):
        raw = _raw_db_payload(block_number=block_number)
        pending = session.begin_download(
            block_type=block_download.BLOCK_TYPE_DB,
            block_number=block_number,
            filename=(b"_0B"
                      + ("%05d" % block_number).encode("ascii")
                      + b"P"),
            filesystem=b"P",
            expected_load_memory_length=len(raw),
            expected_mc7_length=2)
        pending.pending_activation_state = PendingActivationState(
            block_type=block_download.BLOCK_TYPE_DB,
            block_number=block_number,
            filename=pending.filename,
            decoded_data_bytes=b"\xa5\x5a",
            interface_bytes=raw[36:50],
            expected_load_memory_length=len(raw),
            observed_load_memory_length=len(raw),
            expected_mc7_length=2,
            observed_mc7_length=2)
        return pending

    # ------------------------------------------------------------------

    def test_full_session(self):
        server, thread, host, port, cpu = self._start_server()
        try:
            client = _SocketClient(host, port)
            try:
                # CR → CC
                cr = cotp.CotpConnect(
                    pdu_type=cotp.COTP_PDU_CR,
                    dst_ref=0x0000, src_ref=0x0001,
                    src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
                cc_frame = client.exchange(
                    tpkt.encode(cotp.encode_connect(cr)))
                cc = cotp.decode_connect(tpkt.decode(cc_frame))
                self.assertEqual(cc.pdu_type, cotp.COTP_PDU_CC)
                self.assertEqual(cc.dst_ref, 0x0001)

                # Setup Comm
                setup_req = setup_comm.encode_request(
                    pdu_ref=0x0100,
                    max_amq_calling=8, max_amq_called=8, pdu_length=480)
                setup_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(setup_req)))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(setup_ack))
                header = s7header.decode(s7_ack)
                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                _, param, _ = s7header.split(s7_ack)
                negotiated = setup_comm.decode_param(param)
                self.assertGreaterEqual(
                    negotiated.pdu_length, setup_comm.MIN_PDU_LENGTH)

                # Read Var: M10 byte should return 0x42
                rv_req = read_var.encode_request(
                    pdu_ref=0x0200,
                    items=[(address.TS_BYTE, 1, 0, address.AREA_FLAGS, 10, 0)])
                rv_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(rv_req)))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(rv_ack))
                _, _, data = s7header.split(s7_ack)
                # return_code(1) | transport(1) | length_bits(2) | payload(1)
                self.assertEqual(data[0], address.RC_SUCCESS)
                self.assertEqual(data[4], 0x42)

                # Read Var: bit M0.3 should be 1
                bit_req = read_var.encode_request(
                    pdu_ref=0x0201,
                    items=[(address.TS_BIT, 1, 0, address.AREA_FLAGS, 0, 3)])
                bit_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(bit_req)))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(bit_ack))
                _, _, data = s7header.split(s7_ack)
                self.assertEqual(data[0], address.RC_SUCCESS)
                self.assertEqual(data[4] & 0x01, 0x01)

                # Write Var: write M20 = 0x99
                wv_req = write_var.encode_request(
                    pdu_ref=0x0300,
                    items_with_data=[
                        ((address.TS_BYTE, 1, 0, address.AREA_FLAGS, 20, 0),
                         b"\x99"),
                    ])
                wv_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(wv_req)))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(wv_ack))
                _, _, data = s7header.split(s7_ack)
                self.assertEqual(data, bytes([address.RC_SUCCESS]))
                self.assertEqual(cpu.flags._buf[20], 0x99)

                # Read SZL 0x0011 idx 1
                szl_req = read_szl.encode_request(
                    pdu_ref=0x0400,
                    szl_id=SZL_ID_MODULE_IDENT, szl_index=0x0001)
                szl_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(szl_req)))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(szl_ack))
                header = s7header.decode(s7_ack)
                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                _, param, _ = s7header.split(s7_ack)
                self.assertEqual(
                    param[:3], userdata.USERDATA_PARAM_MARKER)

                # PLC Stop → state goes to STOP
                self.assertEqual(
                    server.run_controller.state,
                    plc_control.PlcRunController.STATE_RUN)
                stop_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(
                        plc_control.encode_stop_request(pdu_ref=0x0500))))
                self.assertEqual(
                    s7header.decode(cotp.decode_dt(
                        tpkt.decode(stop_ack))[0]).msg_type,
                    s7header.S7_TYPE_ACK_DATA)
                self.assertEqual(
                    server.run_controller.state,
                    plc_control.PlcRunController.STATE_STOP)

                # PLC Control warm-restart → state returns to RUN
                ctl_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(
                        plc_control.encode_control_request(
                            pdu_ref=0x0600,
                            pi_service=plc_control.PI_WARM_RESTART))))
                self.assertEqual(
                    s7header.decode(cotp.decode_dt(
                        tpkt.decode(ctl_ack))[0]).msg_type,
                    s7header.S7_TYPE_ACK_DATA)
                self.assertEqual(
                    server.run_controller.state,
                    plc_control.PlcRunController.STATE_RUN)
            finally:
                client.close()
        finally:
            self._stop(server, thread)

    def test_delete_removes_block_through_default_server_controller(self):
        server, thread, host, port, cpu = self._start_server()
        cpu.blocks.add((BlockInfo.TYPE_DB, 7))
        try:
            client = self._connect_ready_client(host, port)
            try:
                delete_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(
                        _delete_request(0x0700, [_delete_id(b"0B", 7)]))))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(delete_ack))
                header = s7header.decode(s7_ack)

                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                self.assertNotIn((BlockInfo.TYPE_DB, 7), cpu.blocks)
                self.assertEqual(cpu.removed_blocks,
                                 [((BlockInfo.TYPE_DB, 7), False)])
            finally:
                client.close()
        finally:
            self._stop(server, thread)

    def test_malformed_delete_returns_error_without_deleting_or_dropping(self):
        server, thread, host, port, cpu = self._start_server()
        cpu.blocks.add((BlockInfo.TYPE_DB, 7))
        try:
            client = self._connect_ready_client(host, port)
            try:
                malformed = _delete_request(0x0701, [
                    _delete_id(b"0B", 7),
                    _delete_id(b"0B", 7),
                ])
                delete_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(malformed)))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(delete_ack))
                header = s7header.decode(s7_ack)
                _header, param, data = s7header.split(s7_ack)

                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                self.assertNotEqual(header.error_class, 0)
                self.assertEqual(param, b"")
                self.assertEqual(data, b"")
                self.assertIn((BlockInfo.TYPE_DB, 7), cpu.blocks)
                self.assertEqual(cpu.removed_blocks, [])

                ctl_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(
                        plc_control.encode_control_request(
                            pdu_ref=0x0702,
                            pi_service=plc_control.PI_WARM_RESTART))))
                s7_ctl_ack, _ = cotp.decode_dt(tpkt.decode(ctl_ack))
                self.assertEqual(
                    s7header.decode(s7_ctl_ack).msg_type,
                    s7header.S7_TYPE_ACK_DATA)
            finally:
                client.close()
        finally:
            self._stop(server, thread)

    def test_missing_delete_reports_error_removes_siblings_and_keeps_socket(self):
        server, thread, host, port, cpu = self._start_server()
        cpu.blocks.update({
            (BlockInfo.TYPE_DB, 1),
            (BlockInfo.TYPE_DB, 2),
        })
        try:
            client = self._connect_ready_client(host, port)
            try:
                delete_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(
                        _delete_request(0x0703, [
                            _delete_id(b"0B", 1),
                            _delete_id(b"0B", 99),
                            _delete_id(b"0B", 2),
                        ]))))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(delete_ack))
                header = s7header.decode(s7_ack)
                _header, param, data = s7header.split(s7_ack)

                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                # _DELE always succeeds (PLCSIM ground truth): missing blocks
                # are silently ignored; returning an error caused 0294:23.
                self.assertEqual(header.error_class, 0)
                self.assertEqual(header.error_code, 0)
                self.assertEqual(param, bytes([0x28]))
                self.assertEqual(data, b"")
                self.assertEqual(cpu.blocks, set())
                self.assertEqual(
                    cpu.removed_blocks,
                    [((BlockInfo.TYPE_DB, 1), False),
                     ((BlockInfo.TYPE_DB, 2), False)])

                ctl_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(
                        plc_control.encode_control_request(
                            pdu_ref=0x0704,
                            pi_service=plc_control.PI_WARM_RESTART))))
                s7_ctl_ack, _ = cotp.decode_dt(tpkt.decode(ctl_ack))
                self.assertEqual(
                    s7header.decode(s7_ctl_ack).msg_type,
                    s7header.S7_TYPE_ACK_DATA)
            finally:
                client.close()
        finally:
            self._stop(server, thread)

    def test_ready_job_is_tracked_only_while_handler_runs(self):
        server, thread, host, port, cpu = self._start_server()
        try:
            client = self._connect_ready_client(host, port)
            session = self._single_session(server)
            observed = {}
            original_handle = read_var.handle

            def tracking_handle(handler_session, s7_pdu, handler_cpu):
                header = s7header.decode(s7_pdu)
                observed["job"] = handler_session.outstanding_jobs.get(
                    header.pdu_ref)
                return original_handle(handler_session, s7_pdu, handler_cpu)

            try:
                with mock.patch.object(read_var, "handle", tracking_handle):
                    rv_req = read_var.encode_request(
                        pdu_ref=0x0820,
                        items=[(address.TS_BYTE, 1, 0,
                                address.AREA_FLAGS, 10, 0)])
                    rv_ack = client.exchange(
                        tpkt.encode(cotp.encode_dt(rv_req)))

                s7_ack, _ = cotp.decode_dt(tpkt.decode(rv_ack))
                self.assertEqual(
                    s7header.decode(s7_ack).msg_type,
                    s7header.S7_TYPE_ACK_DATA)
                job = observed.get("job")
                self.assertIsNotNone(job)
                self.assertEqual(job.pdu_reference, 0x0820)
                self.assertEqual(job.direction, "server_inbound")
                self.assertEqual(session.outstanding_jobs, {})
            finally:
                client.close()
        finally:
            self._stop(server, thread)

    def test_ready_job_over_negotiated_inbound_queue_gets_no_response(self):
        server, thread, host, port, cpu = self._start_server()
        try:
            client = self._connect_ready_client(host, port)
            session = self._single_session(server)
            try:
                existing = session.register_outstanding_job(
                    pdu_ref=0x0830,
                    operation="test_existing_inbound",
                    expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
                    direction="server_inbound")
                self.assertEqual(existing.pdu_reference, 0x0830)

                rv_req = read_var.encode_request(
                    pdu_ref=0x0831,
                    items=[(address.TS_BYTE, 1, 0,
                            address.AREA_FLAGS, 10, 0)])
                client.sock.settimeout(0.2)
                client.send_no_reply(tpkt.encode(cotp.encode_dt(rv_req)))
                with self.assertRaises(socket.timeout):
                    client.sock.recv(1)
                self.assertEqual(list(session.outstanding_jobs), [0x0830])
            finally:
                client.close()
        finally:
            self._stop(server, thread)

    def test_insert_activates_staged_db_and_read_var_observes_bytes(self):
        server, thread, host, port, cpu = self._start_server()
        try:
            client = self._connect_ready_client(host, port)
            try:
                session = self._single_session(server)
                self._stage_pending_db(session, block_number=999)

                insert_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(
                        _insert_request(0x0800, [_delete_id(b"0B", 999)]))))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(insert_ack))
                header = s7header.decode(s7_ack)
                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                self.assertEqual(header.error_class, 0)
                self.assertIsNone(session.pending_download)

                rv_req = read_var.encode_request(
                    pdu_ref=0x0801,
                    items=[(address.TS_BYTE, 2, 999,
                            address.AREA_DB, 0, 0)])
                rv_ack = client.exchange(tpkt.encode(cotp.encode_dt(rv_req)))
                s7_read, _ = cotp.decode_dt(tpkt.decode(rv_ack))
                _, _, data = s7header.split(s7_read)
                self.assertEqual(data[0], address.RC_SUCCESS)
                self.assertEqual(data[4:6], b"\xa5\x5a")
                self.assertIs(cpu.getDB(999), server.cpu.getDB(999))
            finally:
                client.close()
        finally:
            self._stop(server, thread)

    def test_server_driven_db_download_exchange_uses_stream_framing(self):
        server, thread, host, port, cpu = self._start_server()
        try:
            client = self._connect_ready_client(host, port)
            try:
                raw = _raw_db_payload(block_number=999)
                request = tpkt.encode(cotp.encode_dt(
                    _request_download_pdu(0x0900, block_number=999)))

                client.send_bytes(request[:5])
                time.sleep(0.05)
                client.send_bytes(request[5:])
                ack_frame, job_frame = client.recv_frames_from_stream(
                    2, max_chunk=3)

                ack_s7, _ = cotp.decode_dt(tpkt.decode(ack_frame))
                ack_header, ack_param, _ack_data = s7header.split(ack_s7)
                self.assertEqual(ack_header.pdu_ref, 0x0900)
                self.assertEqual(ack_param, bytes((
                    block_download.REQUEST_DOWNLOAD_FUNCTION,)))

                job_s7, _ = cotp.decode_dt(tpkt.decode(job_frame))
                job_header, job_param, job_data = s7header.split(job_s7)
                self.assertEqual(job_header.msg_type, s7header.S7_TYPE_JOB)
                self.assertNotEqual(job_header.pdu_ref, 0x0900)
                self.assertEqual(job_param[0],
                                 block_download.DOWNLOAD_BLOCK_FUNCTION)
                self.assertEqual(job_data, b"")

                client.send_bytes(tpkt.encode(cotp.encode_dt(
                    _download_block_ack_data_pdu(
                        job_header.pdu_ref, raw[:44],
                        parameter_status=0x01))))
                next_job_frame = client.recv_frames_from_stream(
                    1, max_chunk=2)[0]
                next_job_s7, _ = cotp.decode_dt(tpkt.decode(next_job_frame))
                next_job_header, next_job_param, _next_job_data = (
                    s7header.split(next_job_s7))
                self.assertEqual(next_job_header.msg_type,
                                 s7header.S7_TYPE_JOB)
                self.assertNotEqual(
                    next_job_header.pdu_ref, job_header.pdu_ref)
                self.assertEqual(next_job_param[0],
                                 block_download.DOWNLOAD_BLOCK_FUNCTION)

                client.send_bytes(tpkt.encode(cotp.encode_dt(
                    _download_block_ack_data_pdu(
                        next_job_header.pdu_ref, raw[44:],
                        parameter_status=0x00))))
                ended_frame = client.recv_frames_from_stream(1, max_chunk=2)[0]
                ended_s7, _ = cotp.decode_dt(tpkt.decode(ended_frame))
                ended_header, ended_param, ended_data = s7header.split(ended_s7)
                self.assertEqual(ended_header.msg_type, s7header.S7_TYPE_JOB)
                self.assertNotEqual(
                    ended_header.pdu_ref, next_job_header.pdu_ref)
                self.assertEqual(ended_param[0],
                                 block_download.DOWNLOAD_ENDED_FUNCTION)
                self.assertEqual(ended_data, b"")

                client.send_bytes(tpkt.encode(cotp.encode_dt(
                    _download_ended_ack_data_pdu(ended_header.pdu_ref))))
                session = self._single_session(server)
                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline:
                    if session.pending_activation_key(
                            block_download.BLOCK_TYPE_DB,
                            999) in session.pending_activations:
                        break
                    time.sleep(0.01)
                self.assertIsNone(session.pending_download)
                self.assertIn(
                    session.pending_activation_key(
                        block_download.BLOCK_TYPE_DB, 999),
                    session.pending_activations)
                self.assertIsNone(cpu.getDB(999))

                pre_rv_req = read_var.encode_request(
                    pdu_ref=0x0902,
                    items=[(address.TS_BYTE, 2, 999,
                            address.AREA_DB, 0, 0)])
                pre_rv_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(pre_rv_req)))
                pre_s7_read, _ = cotp.decode_dt(tpkt.decode(pre_rv_ack))
                _, _, pre_data = s7header.split(pre_s7_read)
                self.assertEqual(pre_data[0], address.RC_OBJECT_DOES_NOT_EXIST)

                insert_ack = client.exchange(tpkt.encode(cotp.encode_dt(
                    _insert_request(0x0901, [_delete_id(b"0B", 999)]))))
                insert_s7, _ = cotp.decode_dt(tpkt.decode(insert_ack))
                insert_header = s7header.decode(insert_s7)
                self.assertEqual(insert_header.error_class, 0)
                self.assertIsNone(session.pending_download)
                self.assertIsNotNone(cpu.getDB(999))

                post_rv_req = read_var.encode_request(
                    pdu_ref=0x0903,
                    items=[(address.TS_BYTE, 2, 999,
                            address.AREA_DB, 0, 0)])
                post_rv_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(post_rv_req)))
                post_s7_read, _ = cotp.decode_dt(tpkt.decode(post_rv_ack))
                _, _, post_data = s7header.split(post_s7_read)
                self.assertEqual(post_data[0], address.RC_SUCCESS)
                self.assertEqual(post_data[4:6], b"\xa5\x5a")
            finally:
                client.close()
        finally:
            self._stop(server, thread)

    def test_malformed_insert_returns_error_and_keeps_socket_usable(self):
        server, thread, host, port, _cpu = self._start_server()
        try:
            client = self._connect_ready_client(host, port)
            try:
                malformed = _insert_request(0x0802, [
                    _delete_id(b"0B", 999),
                    _delete_id(b"0B", 999),
                ])
                insert_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(malformed)))
                s7_ack, _ = cotp.decode_dt(tpkt.decode(insert_ack))
                header = s7header.decode(s7_ack)
                _header, param, data = s7header.split(s7_ack)

                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                self.assertNotEqual(header.error_class, 0)
                self.assertEqual(param, b"")
                self.assertEqual(data, b"")

                ctl_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(
                        plc_control.encode_control_request(
                            pdu_ref=0x0803,
                            pi_service=plc_control.PI_WARM_RESTART))))
                s7_ctl_ack, _ = cotp.decode_dt(tpkt.decode(ctl_ack))
                self.assertEqual(
                    s7header.decode(s7_ctl_ack).msg_type,
                    s7header.S7_TYPE_ACK_DATA)
            finally:
                client.close()
        finally:
            self._stop(server, thread)


class ServerFramingTest(unittest.TestCase):
    """Low-level framing robustness: split frames, multiple frames per
    recv, partial reads."""

    def _start_server(self):
        server = S7commServer(cpu=FakeCpu(), config=FakeCpuConfig())
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port

    def test_cr_split_across_two_sends(self):
        server, thread, host, port = self._start_server()
        try:
            sock = socket.create_connection((host, port), timeout=2.0)
            try:
                cr = tpkt.encode(cotp.encode_connect(cotp.CotpConnect(
                    pdu_type=cotp.COTP_PDU_CR,
                    dst_ref=0, src_ref=1,
                    src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")))
                sock.sendall(cr[:4])
                time.sleep(0.05)
                sock.sendall(cr[4:])
                # Expect CC back.
                header = sock.recv(tpkt.TPKT_HEADER_SIZE)
                total = tpkt.parse_header(header)
                body = sock.recv(total - tpkt.TPKT_HEADER_SIZE)
                cc = cotp.decode_connect(tpkt.decode(header + body))
                self.assertEqual(cc.pdu_type, cotp.COTP_PDU_CC)
            finally:
                sock.close()
        finally:
            thread.stop()
            thread.join(timeout=2.0)
            server.close()

    def test_coalesced_inbound_tpkts_are_dispatched_in_order(self):
        server, thread, host, port = self._start_server()
        try:
            client = _SocketClient(host, port)
            try:
                cr = tpkt.encode(cotp.encode_connect(cotp.CotpConnect(
                    pdu_type=cotp.COTP_PDU_CR,
                    dst_ref=0, src_ref=1,
                    src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")))
                setup_req = setup_comm.encode_request(
                    pdu_ref=0x0100,
                    max_amq_calling=8, max_amq_called=8, pdu_length=480)
                client.send_bytes(cr + tpkt.encode(cotp.encode_dt(setup_req)))

                cc_frame, setup_ack_frame = client.recv_frames_from_stream(
                    2, max_chunk=5)

                cc = cotp.decode_connect(tpkt.decode(cc_frame))
                self.assertEqual(cc.pdu_type, cotp.COTP_PDU_CC)
                setup_ack_s7, _ = cotp.decode_dt(tpkt.decode(setup_ack_frame))
                header, param, _data = s7header.split(setup_ack_s7)
                self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
                self.assertEqual(header.pdu_ref, 0x0100)
                negotiated = setup_comm.decode_param(param)
                self.assertGreaterEqual(
                    negotiated.pdu_length, setup_comm.MIN_PDU_LENGTH)
            finally:
                client.close()
        finally:
            thread.stop()
            thread.join(timeout=2.0)
            server.close()

    def test_malformed_frame_drops_connection(self):
        server, thread, host, port = self._start_server()
        try:
            sock = socket.create_connection((host, port), timeout=2.0)
            try:
                # TPKT version byte is wrong → server drops us.
                sock.sendall(b"\x00\x00\x00\x08garbage!")
                sock.settimeout(0.5)
                # Socket should close; recv returns b'' eventually.
                deadline = time.monotonic() + 1.0
                closed = False
                while time.monotonic() < deadline:
                    try:
                        data = sock.recv(64)
                        if not data:
                            closed = True
                            break
                    except socket.timeout:
                        continue
                    except OSError:
                        closed = True
                        break
                self.assertTrue(closed,
                                "server did not drop connection on malformed frame")
            finally:
                sock.close()
        finally:
            thread.stop()
            thread.join(timeout=2.0)
            server.close()

    def test_empty_cotp_dt_does_not_drop_connection(self):
        """Regression: STEP 7 sends a zero-length COTP DT (EOT=0, no S7
        payload) after Setup-Comm.  The server must silently ignore it and
        keep the connection alive — not crash into S7HeaderError."""
        server, thread, host, port = self._start_server()
        try:
            client = _SocketClient(host, port)
            try:
                # --- CR / CC ---
                cr = tpkt.encode(cotp.encode_connect(cotp.CotpConnect(
                    pdu_type=cotp.COTP_PDU_CR,
                    dst_ref=0x0000, src_ref=0x0018,
                    src_tsap=bytes.fromhex("0100"),
                    dst_tsap=bytes.fromhex("0103"))))
                cc_frame = client.exchange(cr)
                cc = cotp.decode_connect(tpkt.decode(cc_frame))
                self.assertEqual(cc.pdu_type, cotp.COTP_PDU_CC)

                # --- Setup-Comm job (exact bytes captured from real STEP 7) ---
                setup_raw = bytes.fromhex(
                    "0300001902f080"
                    "32010000020000080000f0000001000101e0")
                ack_frame = client.exchange(setup_raw)
                ack_s7, _ = cotp.decode_dt(tpkt.decode(ack_frame))
                ack_hdr = s7header.decode(ack_s7)
                self.assertEqual(ack_hdr.msg_type, s7header.S7_TYPE_ACK_DATA)

                # --- Empty DT EOT=0 (STEP 7 null segment) ---
                # Captured: 03 00 00 07 02 f0 00 — TPKT len=7, COTP DT, EOT=0,
                # zero S7 payload.  Before the fix this crashed the server.
                empty_dt = bytes.fromhex("0300000702f000")
                client.send_no_reply(empty_dt)
                # No response expected; give the server a tick to process it.
                time.sleep(0.1)

                # Connection must still be alive: a second Setup-Comm succeeds.
                ack_frame2 = client.exchange(setup_raw)
                ack_s7_2, _ = cotp.decode_dt(tpkt.decode(ack_frame2))
                ack_hdr2 = s7header.decode(ack_s7_2)
                self.assertEqual(
                    ack_hdr2.msg_type, s7header.S7_TYPE_ACK_DATA,
                    "connection dropped after empty COTP DT — fix regressed")
            finally:
                client.close()
        finally:
            thread.stop()
            thread.join(timeout=2.0)
            server.close()


if __name__ == "__main__":
    unittest.main()
