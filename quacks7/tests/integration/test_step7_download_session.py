# -*- coding: utf-8 -*-
#
# Phase 8 live code-block download fixture over the real TPKT/COTP path.
#

import socket
import struct
import threading
import time
import unittest
from types import SimpleNamespace

from awlsim.awlcompiler.tokenizer import AwlParser
from awlsim.common.sources import AwlSource
from awlsim.core.main import AwlSim

from quacks7.mc7.model import BlockType
from quacks7.s7comm import cotp, s7header, tpkt
from quacks7.s7comm.functions import (
    address,
    block_download,
    plc_control,
    read_var,
    setup_comm,
)
from quacks7.s7comm.server import S7commServer
from quacks7.tests.s7comm.test_server_integration import (
    _SocketClient,
    _delete_id,
    _download_block_ack_data_pdu,
    _download_ended_ack_data_pdu,
    _insert_request,
)


_FB_UDT_BYTE_SSB = (
    b"\x01\x07"
    + b"".join(struct.pack(">H", 16) for _idx in range(7))
    + b"\x00\x02\x00\x00")

_FB_TWO_BYTE_SSB = (
    b"\x01\x07"
    + b"".join(struct.pack(">H", 16) for _idx in range(7))
    + b"\x00\x02\x00\x00"
    + b"\x00\x02\x00\x08")


def _parse_awl(awl):
    parser = AwlParser()
    parser.parseData(awl.encode(AwlSource.ENCODING))
    return parser.getParseTree()


def _initial_sim():
    sim = AwlSim()
    sim.reset()
    sim.load(_parse_awl(
        "ORGANIZATION_BLOCK OB 1\r\n"
        "VAR_TEMP\r\n"
        "    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
        "END_VAR\r\n"
        "BEGIN\r\n"
        "    NOP 0\r\n"
        "END_ORGANIZATION_BLOCK\r\n"
        "FUNCTION FC 1 : VOID\r\n"
        "BEGIN\r\n"
        "    NOP 0\r\n"
        "END_FUNCTION\r\n"
        "FUNCTION_BLOCK FB 1\r\n"
        "VAR\r\n"
        "    var_0000 : BYTE;\r\n"
        "END_VAR\r\n"
        "BEGIN\r\n"
        "    NOP 0\r\n"
        "END_FUNCTION_BLOCK\r\n"
        "TYPE UDT 1\r\n"
        "STRUCT\r\n"
        "    var_0000 : BYTE;\r\n"
        "END_STRUCT;\r\n"
        "END_TYPE\r\n"
        "DATA_BLOCK DB 1\r\n"
        "STRUCT\r\n"
        "    var_0000 : BYTE;\r\n"
        "END_STRUCT;\r\n"
        "BEGIN\r\n"
        "    var_0000 := B#16#00;\r\n"
        "END_DATA_BLOCK\r\n"
        "DATA_BLOCK DB 2\r\n"
        "    FB 1\r\n"
        "BEGIN\r\n"
        "    var_0000 := B#16#00;\r\n"
        "END_DATA_BLOCK\r\n"), rebuild=True)
    return sim


def _sim_with_live_fc_marker(marker):
    sim = AwlSim()
    sim.reset()
    sim.load(_parse_awl(
        "ORGANIZATION_BLOCK OB 1\r\n"
        "VAR_TEMP\r\n"
        "    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
        "END_VAR\r\n"
        "BEGIN\r\n"
        "    CALL FC 1\r\n"
        "END_ORGANIZATION_BLOCK\r\n"
        "FUNCTION FC 1 : VOID\r\n"
        "BEGIN\r\n"
        "    L B#16#%02X\r\n"
        "    T MB 30\r\n"
        "END_FUNCTION\r\n" % marker), rebuild=True)
    return sim


def _sim_with_live_instance_db_marker(marker):
    sim = AwlSim()
    sim.reset()
    sim.load(_parse_awl(
        "ORGANIZATION_BLOCK OB 1\r\n"
        "VAR_TEMP\r\n"
        "    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
        "END_VAR\r\n"
        "BEGIN\r\n"
        "    CALL FB 1, DB 2\r\n"
        "END_ORGANIZATION_BLOCK\r\n"
        "FUNCTION_BLOCK FB 1\r\n"
        "VAR\r\n"
        "    var_0000 : BYTE;\r\n"
        "END_VAR\r\n"
        "BEGIN\r\n"
        "    L #var_0000\r\n"
        "    T MB 40\r\n"
        "END_FUNCTION_BLOCK\r\n"
        "DATA_BLOCK DB 2\r\n"
        "    FB 1\r\n"
        "BEGIN\r\n"
        "    var_0000 := B#16#%02X;\r\n"
        "END_DATA_BLOCK\r\n" % marker), rebuild=True)
    return sim


def _raw_code_payload(block_type, block_number, mc7, interface=b""):
    load_memory_length = 36 + len(interface) + len(mc7) + 36
    raw = bytearray(load_memory_length)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = int(block_type)
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_memory_length)
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", len(mc7))
    body_start = 36 + len(interface)
    raw[36:body_start] = interface
    raw[body_start:body_start + len(mc7)] = mc7
    return bytes(raw)


def _raw_db_payload(block_number, payload, interface=_FB_UDT_BYTE_SSB):
    load_memory_length = 36 + len(interface) + len(payload) + 36
    raw = bytearray(load_memory_length)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = int(BlockType.DB)
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_memory_length)
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", len(payload))
    data_start = 36 + len(interface)
    raw[36:data_start] = interface
    raw[data_start:data_start + len(payload)] = payload
    return bytes(raw)


def _request_download_pdu(pdu_ref, type_code, block_number,
                          load_memory_length, mc7_length):
    filename = (
        b"_" + type_code + ("%05d" % block_number).encode("ascii") + b"P")
    length_part = (
        b"1"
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


class _SafeBoundaryController(plc_control.PlcRunController):

    def __init__(self, cpu):
        super(_SafeBoundaryController, self).__init__(cpu=cpu)
        self.boundary_calls = 0

    def can_activate_at_scan_boundary(self, targets, cpu):
        self.boundary_calls += 1
        return cpu is self.cpu and len(tuple(targets)) >= 1


class _CyclePollThread(threading.Thread):

    def __init__(self, sim, server):
        super(_CyclePollThread, self).__init__(daemon=True)
        self.sim = sim
        self.server = server
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    def run(self):
        while not self._stop_event.is_set():
            self.sim.runCycle()
            self.server.poll(timeout=0.01)


class Step7CodeDownloadSessionTest(unittest.TestCase):

    def _start_server(self):
        sim = _initial_sim()
        cpu = sim.getCPU()
        controller = _SafeBoundaryController(cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(
            cpu=cpu, config=config, run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        return sim, cpu, controller, server, thread, host, port

    def _stop_server(self, server, thread):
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

    def _download_block(self, client, pdu_ref, type_code, block_number,
                        raw, mc7_length, chunks=1):
        request = _request_download_pdu(
            pdu_ref, type_code, block_number, len(raw), mc7_length)
        client.send_bytes(tpkt.encode(cotp.encode_dt(request)))
        ack_frame, job_frame = client.recv_frames_from_stream(2, max_chunk=5)
        ack_s7, _last = cotp.decode_dt(tpkt.decode(ack_frame))
        ack_header, ack_param, ack_data = s7header.split(ack_s7)
        self.assertEqual(ack_header.pdu_ref, pdu_ref)
        self.assertEqual(
            ack_param, bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
        self.assertEqual(ack_data, b"")

        offset = 0
        job_s7, _last = cotp.decode_dt(tpkt.decode(job_frame))
        for chunk_index in range(chunks):
            job_header, job_param, job_data = s7header.split(job_s7)
            self.assertEqual(job_header.msg_type, s7header.S7_TYPE_JOB)
            self.assertEqual(
                job_param[0], block_download.DOWNLOAD_BLOCK_FUNCTION)
            self.assertEqual(job_data, b"")
            remaining_chunks = chunks - chunk_index
            next_offset = offset + ((len(raw) - offset) // remaining_chunks)
            payload = raw[offset:next_offset]
            offset = next_offset
            parameter_status = 0x00 if chunk_index == chunks - 1 else 0x01
            client.send_bytes(tpkt.encode(cotp.encode_dt(
                _download_block_ack_data_pdu(
                    job_header.pdu_ref, payload,
                    parameter_status=parameter_status))))
            next_frame = client.recv_frames_from_stream(1)[0]
            job_s7, _last = cotp.decode_dt(tpkt.decode(next_frame))

        ended_header, ended_param, ended_data = s7header.split(job_s7)
        self.assertEqual(ended_header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(
            ended_param[0], block_download.DOWNLOAD_ENDED_FUNCTION)
        self.assertEqual(ended_data, b"")
        client.send_bytes(tpkt.encode(cotp.encode_dt(
            _download_ended_ack_data_pdu(ended_header.pdu_ref))))
        time.sleep(0.05)

    def _insert_all(self, client, pdu_ref):
        insert_ack = client.exchange(tpkt.encode(cotp.encode_dt(
            _insert_request(pdu_ref, [
                _delete_id(b"0A", 1),
                _delete_id(b"0D", 1),
                _delete_id(b"0F", 1),
                _delete_id(b"11", 1),
                _delete_id(b"0B", 1),
                _delete_id(b"0B", 2),
            ]))))
        insert_s7, _last = cotp.decode_dt(tpkt.decode(insert_ack))
        header, param, data = s7header.split(insert_s7)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        return header

    def _insert_blocks(self, client, pdu_ref, block_ids):
        insert_ack = client.exchange(tpkt.encode(cotp.encode_dt(
            _insert_request(pdu_ref, block_ids))))
        insert_s7, _last = cotp.decode_dt(tpkt.decode(insert_ack))
        header, param, data = s7header.split(insert_s7)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        return header

    def _read_m_bytes(self, client, pdu_ref, start, length):
        read_req = read_var.encode_request(
            pdu_ref=pdu_ref,
            items=[(address.TS_BYTE, length, 0, address.AREA_FLAGS, start, 0)])
        read_ack = client.exchange(tpkt.encode(cotp.encode_dt(read_req)))
        read_s7, _last = cotp.decode_dt(tpkt.decode(read_ack))
        _header, _param, data = s7header.split(read_s7)
        self.assertEqual(data[0], address.RC_SUCCESS)
        return data[4:4 + length]

    def _wait_for_pending_activation(self, session, block_type, block_number,
                                     timeout_s=1.0):
        activation_key = session.pending_activation_key(
            block_type, block_number)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            activation = session.pending_activations.get(activation_key)
            if activation is not None and session.pending_download is None:
                return activation_key, activation
            time.sleep(0.01)
        self.fail("server did not stage pending activation")

    def test_run_safe_boundary_downloads_activates_and_executes_code_set(self):
        _sim, cpu, controller, server, thread, host, port = self._start_server()
        try:
            client = self._connect_ready_client(host, port)
            try:
                fc1 = _raw_code_payload(
                    BlockType.FC, 1,
                    b"\x28\x12\x0b\x14\x65\x00")
                fb1 = _raw_code_payload(
                    BlockType.FB, 1,
                    b"\x41\x42\x00\x00\x0b\x15\x65\x00",
                    interface=_FB_UDT_BYTE_SSB)
                ob1 = _raw_code_payload(
                    BlockType.OB, 1,
                    b"\x7f\xf8\x00\x01"
                    b"\xff\xf8\x00\x01\x00\x02"
                    b"\x7f\x00\x00\x01"
                    b"\x41\x40\x00\x00"
                    b"\x0b\x1e"
                    b"\x65\x00")
                udt1 = _raw_code_payload(
                    BlockType.UDT, 1, b"", interface=_FB_UDT_BYTE_SSB)
                db1 = _raw_db_payload(1, b"\x56")
                db2 = _raw_db_payload(2, b"\x34")

                self.assertEqual(self._read_m_bytes(client, 0x3000, 20, 11),
                                 b"\x00" * 11)

                self._download_block(
                    client, 0x3100, b"0D", 1, fc1, len(fc1) - 72)
                self._download_block(
                    client, 0x3101, b"0F", 1, fb1, 8)
                self._download_block(
                    client, 0x3102, b"11", 1, udt1, 0)
                self._download_block(
                    client, 0x3103, b"0B", 1, db1, 1)
                self._download_block(
                    client, 0x3104, b"0B", 2, db2, 1)
                self._download_block(
                    client, 0x3105, b"0A", 1, ob1, 22, chunks=2)

                time.sleep(0.05)
                self.assertEqual(self._read_m_bytes(client, 0x3110, 20, 11),
                                 b"\x00" * 11)

                insert_header = self._insert_all(client, 0x3120)
                self.assertEqual(insert_header.error_class, 0)
                self.assertEqual(insert_header.error_code, 0)
                self.assertGreaterEqual(controller.boundary_calls, 1)

                deadline = time.monotonic() + 1.0
                observed = b""
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3130, 20, 11)
                    if observed[0:2] == b"\x12\x34" and observed[10:11] == b"\x56":
                        break
                    time.sleep(0.02)
                self.assertEqual(observed[0:2], b"\x12\x34")
                self.assertEqual(observed[10:11], b"\x56")
                self.assertIsNotNone(cpu.getOB(1))
                self.assertIsNotNone(cpu.getFC(1))
                self.assertIsNotNone(cpu.getFB(1))
                self.assertIsNotNone(cpu.getUDT(1))
                self.assertIsNotNone(cpu.getDB(1))
                self.assertTrue(cpu.getDB(2).isInstanceDB())
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)

    def test_run_code_replacement_requires_stop_and_leaves_old_blocks_active(self):
        sim = _sim_with_live_fc_marker(0x12)
        cpu = sim.getCPU()
        old_fc = cpu.getFC(1)
        controller = plc_control.PlcRunController(cpu=cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(
            cpu=cpu, config=config, run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        try:
            client = self._connect_ready_client(host, port)
            try:
                deadline = time.monotonic() + 1.0
                observed = b""
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3200, 30, 1)
                    if observed == b"\x12":
                        break
                    time.sleep(0.02)
                self.assertEqual(observed, b"\x12")

                replacement_fc1 = _raw_code_payload(
                    BlockType.FC, 1, b"\x28\xab\x0b\x1e\x65\x00")
                self._download_block(
                    client, 0x3210, b"0D", 1,
                    replacement_fc1, len(replacement_fc1) - 72)

                insert_header = self._insert_blocks(
                    client, 0x3220, [_delete_id(b"0D", 1)])
                self.assertEqual(insert_header.error_class, 0x83)
                self.assertEqual(insert_header.error_code, 0x04)
                self.assertIs(cpu.getFC(1), old_fc)

                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3230, 30, 1)
                    self.assertNotEqual(observed, b"\xab")
                    time.sleep(0.02)
                self.assertEqual(
                    self._read_m_bytes(client, 0x3240, 30, 1), b"\x12")
                self.assertIs(cpu.getFC(1), old_fc)
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)

    def test_malformed_insert_after_code_staging_rejects_and_leaves_old_code_active(self):
        sim = _sim_with_live_fc_marker(0x12)
        cpu = sim.getCPU()
        old_fc = cpu.getFC(1)
        controller = _SafeBoundaryController(cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(
            cpu=cpu, config=config, run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        try:
            client = self._connect_ready_client(host, port)
            try:
                session = self._single_session(server)
                deadline = time.monotonic() + 1.0
                observed = b""
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3240, 30, 1)
                    if observed == b"\x12":
                        break
                    time.sleep(0.02)
                self.assertEqual(observed, b"\x12")

                replacement_fc1 = _raw_code_payload(
                    BlockType.FC, 1, b"\x28\xab\x0b\x1e\x65\x00")
                self._download_block(
                    client, 0x3250, b"0D", 1,
                    replacement_fc1, len(replacement_fc1) - 72)
                self._wait_for_pending_activation(
                    session, block_download.BLOCK_TYPE_FC, 1)
                self.assertIsNone(session.pending_download)
                self.assertIs(cpu.getFC(1), old_fc)

                malformed_header = self._insert_blocks(
                    client, 0x3260, [
                        _delete_id(b"0D", 1),
                        _delete_id(b"0D", 1),
                    ])
                self.assertEqual(
                    malformed_header.msg_type, s7header.S7_TYPE_ACK_DATA)
                self.assertNotEqual(malformed_header.error_class, 0)
                self.assertNotEqual(malformed_header.error_code, 0)
                self.assertIsNone(session.pending_download)
                self.assertEqual(session.pending_activations, {})
                self.assertEqual(controller.boundary_calls, 0)
                self.assertIs(cpu.getFC(1), old_fc)

                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3270, 30, 1)
                    self.assertEqual(observed, b"\x12")
                    time.sleep(0.02)
                self.assertIs(cpu.getFC(1), old_fc)

                stale_insert_header = self._insert_blocks(
                    client, 0x3280, [_delete_id(b"0D", 1)])
                self.assertEqual(
                    stale_insert_header.error_class,
                    plc_control.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    stale_insert_header.error_code,
                    plc_control.S7_ERROR_CODE_UNSUPPORTED)
                self.assertIsNone(session.pending_download)
                self.assertEqual(session.pending_activations, {})
                self.assertEqual(controller.boundary_calls, 0)
                self.assertIs(cpu.getFC(1), old_fc)
                self.assertEqual(
                    self._read_m_bytes(client, 0x3290, 30, 1), b"\x12")
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)

    def test_stale_insert_rejects_superseded_activation_and_leaves_old_code_active(self):
        sim = _sim_with_live_fc_marker(0x12)
        cpu = sim.getCPU()
        old_fc = cpu.getFC(1)
        controller = _SafeBoundaryController(cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(
            cpu=cpu, config=config, run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        try:
            client = self._connect_ready_client(host, port)
            try:
                session = self._single_session(server)
                deadline = time.monotonic() + 1.0
                observed = b""
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3290, 30, 1)
                    if observed == b"\x12":
                        break
                    time.sleep(0.02)
                self.assertEqual(observed, b"\x12")

                first_replacement_fc1 = _raw_code_payload(
                    BlockType.FC, 1, b"\x28\xab\x0b\x1e\x65\x00")
                self._download_block(
                    client, 0x32A0, b"0D", 1,
                    first_replacement_fc1, len(first_replacement_fc1) - 72)
                activation_key, first_activation = (
                    self._wait_for_pending_activation(
                        session, block_download.BLOCK_TYPE_FC, 1))
                self.assertIsNone(session.pending_download)
                self.assertIs(cpu.getFC(1), old_fc)

                second_replacement_fc1 = _raw_code_payload(
                    BlockType.FC, 1, b"\x28\xcd\x0b\x1e\x65\x00")
                second_request = _request_download_pdu(
                    0x32B0, b"0D", 1,
                    len(second_replacement_fc1),
                    len(second_replacement_fc1) - 72)
                client.send_bytes(tpkt.encode(cotp.encode_dt(second_request)))
                ack_frame, job_frame = client.recv_frames_from_stream(
                    2, max_chunk=5)
                ack_s7, _last = cotp.decode_dt(tpkt.decode(ack_frame))
                ack_header, ack_param, ack_data = s7header.split(ack_s7)
                self.assertEqual(ack_header.pdu_ref, 0x32B0)
                self.assertEqual(
                    ack_param,
                    bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
                self.assertEqual(ack_data, b"")

                job_s7, _last = cotp.decode_dt(tpkt.decode(job_frame))
                job_header, job_param, job_data = s7header.split(job_s7)
                self.assertEqual(job_header.msg_type, s7header.S7_TYPE_JOB)
                self.assertEqual(
                    job_param[0], block_download.DOWNLOAD_BLOCK_FUNCTION)
                self.assertEqual(job_data, b"")
                self.assertIsNotNone(session.pending_download)
                self.assertIsNone(
                    session.pending_download.pending_activation_state)
                self.assertIs(
                    session.pending_activations[activation_key],
                    first_activation)

                insert_header = self._insert_blocks(
                    client, 0x32C0, [_delete_id(b"0D", 1)])
                self.assertEqual(
                    insert_header.msg_type, s7header.S7_TYPE_ACK_DATA)
                self.assertEqual(
                    insert_header.error_class,
                    plc_control.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    insert_header.error_code,
                    plc_control.S7_ERROR_CODE_UNSUPPORTED)
                self.assertIsNone(session.pending_download)
                self.assertEqual(session.pending_activations, {})
                self.assertEqual(controller.boundary_calls, 0)
                self.assertIs(cpu.getFC(1), old_fc)

                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x32D0, 30, 1)
                    self.assertNotIn(observed, (b"\xab", b"\xcd"))
                    self.assertEqual(observed, b"\x12")
                    time.sleep(0.02)
                self.assertEqual(
                    self._read_m_bytes(client, 0x32E0, 30, 1), b"\x12")
                self.assertIs(cpu.getFC(1), old_fc)
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)

    def test_disasm_failure_rejects_download_ended_and_leaves_old_code_active(self):
        sim = _sim_with_live_fc_marker(0x12)
        cpu = sim.getCPU()
        old_fc = cpu.getFC(1)
        controller = plc_control.PlcRunController(cpu=cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(
            cpu=cpu, config=config, run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        try:
            client = self._connect_ready_client(host, port)
            try:
                deadline = time.monotonic() + 1.0
                observed = b""
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3250, 30, 1)
                    if observed == b"\x12":
                        break
                    time.sleep(0.02)
                self.assertEqual(observed, b"\x12")

                invalid_fc1 = _raw_code_payload(
                    BlockType.FC, 1, b"\xff\xff")
                request = _request_download_pdu(
                    0x3260, b"0D", 1, len(invalid_fc1),
                    len(invalid_fc1) - 72)
                client.send_bytes(tpkt.encode(cotp.encode_dt(request)))
                ack_frame, job_frame = client.recv_frames_from_stream(
                    2, max_chunk=5)
                ack_s7, _last = cotp.decode_dt(tpkt.decode(ack_frame))
                ack_header, ack_param, ack_data = s7header.split(ack_s7)
                self.assertEqual(ack_header.pdu_ref, 0x3260)
                self.assertEqual(
                    ack_param,
                    bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
                self.assertEqual(ack_data, b"")

                job_s7, _last = cotp.decode_dt(tpkt.decode(job_frame))
                job_header, job_param, job_data = s7header.split(job_s7)
                self.assertEqual(job_header.msg_type, s7header.S7_TYPE_JOB)
                self.assertEqual(
                    job_param[0], block_download.DOWNLOAD_BLOCK_FUNCTION)
                self.assertEqual(job_data, b"")

                client.send_bytes(tpkt.encode(cotp.encode_dt(
                    _download_block_ack_data_pdu(
                        job_header.pdu_ref, invalid_fc1))))
                ended_frame = client.recv_frames_from_stream(1)[0]
                ended_s7, _last = cotp.decode_dt(tpkt.decode(ended_frame))
                ended_header, ended_param, ended_data = s7header.split(
                    ended_s7)
                self.assertEqual(ended_header.msg_type, s7header.S7_TYPE_JOB)
                self.assertEqual(
                    ended_param[0],
                    block_download.DOWNLOAD_ENDED_FUNCTION)
                self.assertEqual(ended_data, b"")

                client.send_bytes(tpkt.encode(cotp.encode_dt(
                    _download_ended_ack_data_pdu(ended_header.pdu_ref))))
                error_frame = client.recv_frames_from_stream(1)[0]
                error_s7, _last = cotp.decode_dt(tpkt.decode(error_frame))
                error_header, error_param, error_data = s7header.split(
                    error_s7)
                self.assertEqual(
                    error_header.error_class,
                    block_download.S7_ERROR_CLASS_SESSION)
                self.assertEqual(
                    error_header.error_code,
                    block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
                self.assertEqual(error_param, b"")
                self.assertEqual(error_data, b"")

                self.assertIs(cpu.getFC(1), old_fc)
                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3270, 30, 1)
                    self.assertEqual(observed, b"\x12")
                    time.sleep(0.02)
                self.assertIs(cpu.getFC(1), old_fc)

                insert_header = self._insert_blocks(
                    client, 0x3280, [_delete_id(b"0D", 1)])
                self.assertEqual(
                    insert_header.error_class,
                    plc_control.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    insert_header.error_code,
                    plc_control.S7_ERROR_CODE_UNSUPPORTED)
                self.assertIs(cpu.getFC(1), old_fc)
                self.assertEqual(
                    self._read_m_bytes(client, 0x3290, 30, 1), b"\x12")
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)

    def test_awl_build_failure_rejects_download_ended_and_leaves_old_code_active(self):
        sim = _sim_with_live_fc_marker(0x12)
        cpu = sim.getCPU()
        old_fc = cpu.getFC(1)
        controller = plc_control.PlcRunController(cpu=cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(
            cpu=cpu, config=config, run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        try:
            client = self._connect_ready_client(host, port)
            try:
                deadline = time.monotonic() + 1.0
                observed = b""
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x32A0, 30, 1)
                    if observed == b"\x12":
                        break
                    time.sleep(0.02)
                self.assertEqual(observed, b"\x12")

                missing_call_fc1 = _raw_code_payload(
                    BlockType.FC, 1, b"\x7f\xf8\x00\x63\x65\x00")
                request = _request_download_pdu(
                    0x32B0, b"0D", 1, len(missing_call_fc1),
                    len(missing_call_fc1) - 72)
                client.send_bytes(tpkt.encode(cotp.encode_dt(request)))
                ack_frame, job_frame = client.recv_frames_from_stream(
                    2, max_chunk=5)
                ack_s7, _last = cotp.decode_dt(tpkt.decode(ack_frame))
                ack_header, ack_param, ack_data = s7header.split(ack_s7)
                self.assertEqual(ack_header.pdu_ref, 0x32B0)
                self.assertEqual(
                    ack_param,
                    bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
                self.assertEqual(ack_data, b"")

                job_s7, _last = cotp.decode_dt(tpkt.decode(job_frame))
                job_header, job_param, job_data = s7header.split(job_s7)
                self.assertEqual(job_header.msg_type, s7header.S7_TYPE_JOB)
                self.assertEqual(
                    job_param[0], block_download.DOWNLOAD_BLOCK_FUNCTION)
                self.assertEqual(job_data, b"")

                client.send_bytes(tpkt.encode(cotp.encode_dt(
                    _download_block_ack_data_pdu(
                        job_header.pdu_ref, missing_call_fc1))))
                ended_frame = client.recv_frames_from_stream(1)[0]
                ended_s7, _last = cotp.decode_dt(tpkt.decode(ended_frame))
                ended_header, ended_param, ended_data = s7header.split(
                    ended_s7)
                self.assertEqual(ended_header.msg_type, s7header.S7_TYPE_JOB)
                self.assertEqual(
                    ended_param[0],
                    block_download.DOWNLOAD_ENDED_FUNCTION)
                self.assertEqual(ended_data, b"")

                client.send_bytes(tpkt.encode(cotp.encode_dt(
                    _download_ended_ack_data_pdu(ended_header.pdu_ref))))
                error_frame = client.recv_frames_from_stream(1)[0]
                error_s7, _last = cotp.decode_dt(tpkt.decode(error_frame))
                error_header, error_param, error_data = s7header.split(
                    error_s7)
                self.assertEqual(
                    error_header.error_class,
                    block_download.S7_ERROR_CLASS_SESSION)
                self.assertEqual(
                    error_header.error_code,
                    block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
                self.assertEqual(error_param, b"")
                self.assertEqual(error_data, b"")

                self.assertIs(cpu.getFC(1), old_fc)
                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x32C0, 30, 1)
                    self.assertEqual(observed, b"\x12")
                    time.sleep(0.02)
                self.assertIs(cpu.getFC(1), old_fc)

                insert_header = self._insert_blocks(
                    client, 0x32D0, [_delete_id(b"0D", 1)])
                self.assertEqual(
                    insert_header.error_class,
                    plc_control.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    insert_header.error_code,
                    plc_control.S7_ERROR_CODE_UNSUPPORTED)
                self.assertIs(cpu.getFC(1), old_fc)
                self.assertEqual(
                    self._read_m_bytes(client, 0x32E0, 30, 1), b"\x12")
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)

    def test_multi_chunk_length_mismatch_rejects_without_download_ended_and_leaves_old_code_active(self):
        sim = _sim_with_live_fc_marker(0x12)
        cpu = sim.getCPU()
        old_fc = cpu.getFC(1)
        controller = plc_control.PlcRunController(cpu=cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(
            cpu=cpu, config=config, run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        try:
            client = self._connect_ready_client(host, port)
            try:
                deadline = time.monotonic() + 1.0
                observed = b""
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x32F0, 30, 1)
                    if observed == b"\x12":
                        break
                    time.sleep(0.02)
                self.assertEqual(observed, b"\x12")

                replacement_fc1 = _raw_code_payload(
                    BlockType.FC, 1, b"\x28\xab\x0b\x1e\x65\x00")
                request = _request_download_pdu(
                    0x3400, b"0D", 1, len(replacement_fc1),
                    len(replacement_fc1) - 72)
                client.send_bytes(tpkt.encode(cotp.encode_dt(request)))
                ack_frame, first_job_frame = client.recv_frames_from_stream(
                    2, max_chunk=5)
                ack_s7, _last = cotp.decode_dt(tpkt.decode(ack_frame))
                ack_header, ack_param, ack_data = s7header.split(ack_s7)
                self.assertEqual(ack_header.pdu_ref, 0x3400)
                self.assertEqual(
                    ack_param,
                    bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
                self.assertEqual(ack_data, b"")

                first_job_s7, _last = cotp.decode_dt(tpkt.decode(
                    first_job_frame))
                first_header, first_param, first_data = s7header.split(
                    first_job_s7)
                self.assertEqual(first_header.msg_type, s7header.S7_TYPE_JOB)
                self.assertEqual(
                    first_param[0], block_download.DOWNLOAD_BLOCK_FUNCTION)
                self.assertEqual(first_data, b"")

                first_payload = replacement_fc1[:3]
                client.send_bytes(tpkt.encode(cotp.encode_dt(
                    _download_block_ack_data_pdu(
                        first_header.pdu_ref, first_payload,
                        parameter_status=0x01))))
                second_job_frame = client.recv_frames_from_stream(1)[0]
                second_job_s7, _last = cotp.decode_dt(tpkt.decode(
                    second_job_frame))
                second_header, second_param, second_data = s7header.split(
                    second_job_s7)
                self.assertEqual(second_header.msg_type, s7header.S7_TYPE_JOB)
                self.assertEqual(
                    second_param[0], block_download.DOWNLOAD_BLOCK_FUNCTION)
                self.assertEqual(second_data, b"")

                short_terminal_payload = replacement_fc1[3:10]
                self.assertLess(
                    len(first_payload) + len(short_terminal_payload),
                    len(replacement_fc1))
                client.send_bytes(tpkt.encode(cotp.encode_dt(
                    _download_block_ack_data_pdu(
                        second_header.pdu_ref, short_terminal_payload,
                        parameter_status=0x00))))
                error_frame = client.recv_frames_from_stream(1)[0]
                error_s7, _last = cotp.decode_dt(tpkt.decode(error_frame))
                error_header, error_param, error_data = s7header.split(
                    error_s7)
                self.assertEqual(error_header.pdu_ref, second_header.pdu_ref)
                self.assertEqual(
                    error_header.error_class,
                    block_download.S7_ERROR_CLASS_SESSION)
                self.assertEqual(
                    error_header.error_code,
                    block_download.S7_ERROR_CODE_INVALID_STATE)
                self.assertEqual(error_param, b"")
                self.assertEqual(error_data, b"")

                client.sock.settimeout(0.2)
                with self.assertRaises(socket.timeout):
                    client.sock.recv(1)
                client.sock.settimeout(2.0)

                self.assertIs(cpu.getFC(1), old_fc)
                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3410, 30, 1)
                    self.assertEqual(observed, b"\x12")
                    time.sleep(0.02)
                self.assertIs(cpu.getFC(1), old_fc)

                insert_header = self._insert_blocks(
                    client, 0x3420, [_delete_id(b"0D", 1)])
                self.assertEqual(
                    insert_header.error_class,
                    plc_control.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    insert_header.error_code,
                    plc_control.S7_ERROR_CODE_UNSUPPORTED)
                self.assertIs(cpu.getFC(1), old_fc)
                self.assertEqual(
                    self._read_m_bytes(client, 0x3430, 30, 1), b"\x12")
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)

    def test_run_instance_db_structure_change_requires_stop_and_leaves_old_instance_active(self):
        sim = _sim_with_live_instance_db_marker(0x12)
        cpu = sim.getCPU()
        old_fb = cpu.getFB(1)
        old_db = cpu.getDB(2)
        controller = _SafeBoundaryController(cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(
            cpu=cpu, config=config, run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        try:
            client = self._connect_ready_client(host, port)
            try:
                deadline = time.monotonic() + 1.0
                observed = b""
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3300, 40, 1)
                    if observed == b"\x12":
                        break
                    time.sleep(0.02)
                self.assertEqual(observed, b"\x12")

                replacement_fb1 = _raw_code_payload(
                    BlockType.FB, 1,
                    b"\x28\xab\x0b\x28\x65\x00",
                    interface=_FB_TWO_BYTE_SSB)
                replacement_db2 = _raw_db_payload(
                    2, b"\x34\x56", interface=_FB_TWO_BYTE_SSB)
                self._download_block(
                    client, 0x3310, b"0F", 1,
                    replacement_fb1, 6)
                self._download_block(
                    client, 0x3311, b"0B", 2,
                    replacement_db2, 2)

                insert_header = self._insert_blocks(
                    client, 0x3320, [
                        _delete_id(b"0F", 1),
                        _delete_id(b"0B", 2),
                    ])
                self.assertEqual(insert_header.error_class, 0x83)
                self.assertEqual(insert_header.error_code, 0x04)
                self.assertGreaterEqual(controller.boundary_calls, 1)
                self.assertIs(cpu.getFB(1), old_fb)
                self.assertIs(cpu.getDB(2), old_db)
                self.assertIs(cpu.getDB(2).codeBlock, old_fb)

                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3330, 40, 1)
                    self.assertNotEqual(observed, b"\xab")
                    self.assertNotEqual(observed, b"\x34")
                    time.sleep(0.02)
                self.assertEqual(
                    self._read_m_bytes(client, 0x3340, 40, 1), b"\x12")
                self.assertIs(cpu.getFB(1), old_fb)
                self.assertIs(cpu.getDB(2), old_db)
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)

    def test_unsupported_code_type_rejects_request_without_1b_job(self):
        sim = _sim_with_live_fc_marker(0x12)
        cpu = sim.getCPU()
        old_fc = cpu.getFC(1)
        controller = plc_control.PlcRunController(cpu=cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(
            cpu=cpu, config=config, run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        try:
            client = self._connect_ready_client(host, port)
            try:
                session = self._single_session(server)
                deadline = time.monotonic() + 1.0
                observed = b""
                while time.monotonic() < deadline:
                    observed = self._read_m_bytes(client, 0x3500, 30, 1)
                    if observed == b"\x12":
                        break
                    time.sleep(0.02)
                self.assertEqual(observed, b"\x12")

                sfc1 = _raw_code_payload(BlockType.SFC, 1, b"\x65\x00")
                request = _request_download_pdu(
                    0x3510, b"0E", 1, len(sfc1), len(sfc1) - 72)
                frame = client.exchange(tpkt.encode(cotp.encode_dt(request)))
                ack_s7, _last = cotp.decode_dt(tpkt.decode(frame))
                header, param, data = s7header.split(ack_s7)
                self.assertEqual(header.pdu_ref, 0x3510)
                self.assertEqual(
                    header.error_class,
                    block_download.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    header.error_code,
                    block_download.S7_ERROR_CODE_UNSUPPORTED)
                self.assertEqual(param, b"")
                self.assertEqual(data, b"")
                self.assertIsNone(session.pending_download)
                self.assertEqual(session.pending_activations, {})

                client.sock.settimeout(0.2)
                with self.assertRaises(socket.timeout):
                    client.sock.recv(1)
                client.sock.settimeout(2.0)

                self.assertIs(cpu.getFC(1), old_fc)
                self.assertEqual(
                    self._read_m_bytes(client, 0x3520, 30, 1), b"\x12")
                self.assertIsNone(session.pending_download)
                self.assertEqual(session.pending_activations, {})
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)

    def test_default_off_rejects_code_request_without_1b_job(self):
        sim = _initial_sim()
        cpu = sim.getCPU()
        config = SimpleNamespace(allow_live_block_download=False)
        server = S7commServer(cpu=cpu, config=config)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _CyclePollThread(sim, server)
        thread.start()
        try:
            client = self._connect_ready_client(host, port)
            try:
                fc1 = _raw_code_payload(
                    BlockType.FC, 1,
                    b"\x28\x12\x0b\x14\x65\x00")
                request = _request_download_pdu(
                    0x3200, b"0D", 1, len(fc1), 6)
                frame = client.exchange(tpkt.encode(cotp.encode_dt(request)))
                ack_s7, _last = cotp.decode_dt(tpkt.decode(frame))
                header, param, data = s7header.split(ack_s7)
                self.assertEqual(
                    header.error_class,
                    block_download.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    header.error_code,
                    block_download.S7_ERROR_CODE_UNSUPPORTED)
                self.assertEqual(param, b"")
                self.assertEqual(data, b"")

                client.sock.settimeout(0.2)
                with self.assertRaises(socket.timeout):
                    client.sock.recv(1)
            finally:
                client.close()
        finally:
            self._stop_server(server, thread)


if __name__ == "__main__":
    unittest.main()
