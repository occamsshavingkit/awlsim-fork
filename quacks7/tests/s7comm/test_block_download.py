# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for DB-only Request Download (S7 function 0x1A).
#

import struct
import time
import unittest
import logging
from types import SimpleNamespace
from unittest.mock import patch

from quacks7.s7comm import cotp, s7header, tpkt
from quacks7.s7comm.functions import block_download
from quacks7.s7comm.server import S7commServer
from quacks7.s7comm.session import S7Session


class _ListHandler(logging.Handler):

    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class _CloseOnlySocket(object):

    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class _StubValidationCpu(object):

    def allOBs(self):
        return [object() for _ in range(512)]


def _request_download_pdu(pdu_ref=0x2600, type_code=b"0A",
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


def _enabled_config():
    return SimpleNamespace(allow_live_block_download=True)


def _download_block_ack_data_pdu(pdu_ref, payload, function=None,
                                 declared_payload_length=None,
                                 control=b"\x00\xfb",
                                 parameter_status=0x00):
    if function is None:
        function = block_download.DOWNLOAD_BLOCK_FUNCTION
    if declared_payload_length is None:
        declared_payload_length = len(payload)
    param = bytes((function, parameter_status))
    data = struct.pack(">H", declared_payload_length) + control + payload
    header = s7header.encode_ack_data(pdu_ref, len(param), len(data))
    return header + param + data


def _download_ended_ack_data_pdu(pdu_ref, param=None, data=b"",
                                 error_class=0, error_code=0):
    if param is None:
        param = bytes((block_download.DOWNLOAD_ENDED_FUNCTION,))
    header = s7header.encode_ack_data(
        pdu_ref, len(param), len(data),
        error_class=error_class, error_code=error_code)
    return header + param + data


def _raw_db_payload(load_memory_length=88, mc7_length=2,
                    block_number=999, block_kind=0x0A,
                    data=None,
                    interface=b"\x5a\x00\x05\xe7\x03\x05\x00\x01"
                              b"\x00\x11\x04\x01\x02\x0c"):
    if data is None:
        data = bytes((0xA5, 0x5A))[:mc7_length].ljust(mc7_length, b"\x00")
    raw = bytearray(load_memory_length)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = block_kind
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_memory_length)
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", mc7_length)
    data_start = 36 + len(interface)
    raw[36:data_start] = interface
    raw[data_start:data_start + len(data)] = data
    return bytes(raw)


class ServerLiveBlockDownloadGateTest(unittest.TestCase):

    def test_gate_only_enables_for_explicit_boolean_true(self):
        cases = [
            (SimpleNamespace(
                s7comm_server=SimpleNamespace(
                    allow_live_block_download=True)), True),
            (SimpleNamespace(
                s7comm_server=SimpleNamespace(
                    allow_live_block_download=False)), False),
            (SimpleNamespace(allow_live_block_download=True), True),
            (SimpleNamespace(allow_live_block_download=False), False),
            (None, False),
            (SimpleNamespace(), False),
            (SimpleNamespace(s7comm_server=SimpleNamespace()), False),
            (SimpleNamespace(
                s7comm_server=None,
                allow_live_block_download=True), False),
            (SimpleNamespace(
                s7comm_server=SimpleNamespace(),
                allow_live_block_download=True), False),
            (SimpleNamespace(
                s7comm_server=SimpleNamespace(
                    allow_live_block_download="true"),
                allow_live_block_download=True), False),
            (SimpleNamespace(allow_live_block_download="true"), False),
            (SimpleNamespace(
                s7comm_server=SimpleNamespace(
                    allow_live_block_download="true")), False),
            (SimpleNamespace(allow_live_block_download=1), False),
        ]
        for config, expected in cases:
            server = S7commServer(config=config)
            self.assertIs(
                server._allow_live_block_download(), expected,
                "config=%r" % (config,))

    def test_warning_is_logged_for_explicit_enabled_gate(self):
        with self.assertLogs("quacks7.s7comm.server", level="WARNING") as logs:
            S7commServer(config=_enabled_config())
        self.assertTrue(any(
            "allow_live_block_download" in line
            and "lab" in line.lower()
            for line in logs.output))

    def test_warning_is_not_logged_for_disabled_missing_or_malformed_gate(self):
        logger = logging.getLogger("quacks7.s7comm.server")
        handler = _ListHandler()
        logger.addHandler(handler)
        old_level = logger.level
        logger.setLevel(logging.WARNING)
        try:
            S7commServer()
            S7commServer(config=SimpleNamespace(allow_live_block_download=False))
            S7commServer(config=SimpleNamespace(
                s7comm_server=SimpleNamespace(
                    allow_live_block_download=False)))
            S7commServer(config=SimpleNamespace())
            S7commServer(config=SimpleNamespace(
                s7comm_server=None,
                allow_live_block_download=True))
            S7commServer(config=SimpleNamespace(allow_live_block_download="true"))
            S7commServer(config=SimpleNamespace(
                s7comm_server=SimpleNamespace(
                    allow_live_block_download="true")))
        finally:
            logger.setLevel(old_level)
            logger.removeHandler(handler)
        self.assertEqual(handler.records, [])


class RequestDownloadHandleTest(unittest.TestCase):

    def test_db_request_success_acknowledges_and_creates_pending_state(self):
        session = _ready_session()
        req = _request_download_pdu(
            pdu_ref=0x2600, type_code=b"0A", block_number=999,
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
        self.assertEqual(pending.filename, b"_0A00999P")
        self.assertEqual(pending.filesystem, b"P")
        self.assertEqual(pending.expected_load_memory_length, 88)
        self.assertEqual(pending.expected_mc7_length, 2)
        self.assertEqual(bytes(pending.arrived_bytes), b"")

    def test_system_block_request_returns_error_without_pending_state(self):
        # "10" maps to SFB which is not in _CODE_BLOCK_TYPES — stays unsupported.
        session = _ready_session()
        req = _request_download_pdu(type_code=b"10", block_number=1)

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
            type_code=b"0A", load_memory_length=89, mc7_length=2)

        resp = block_download.handle(
            session, req, max_load_memory_bytes=88)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, block_download.S7_ERROR_CLASS_APP)
        self.assertEqual(header.error_code, block_download.S7_ERROR_CODE_UNSUPPORTED)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)

    def test_preallocation_rejects_are_audited_without_pending_state(self):
        # "10" = SFB — not in _CODE_BLOCK_TYPES, so still unsupported.
        cases = [
            ("unsupported_block_type", _request_download_pdu(type_code=b"10"),
             {}),
            ("resource_limit", _request_download_pdu(
                type_code=b"0A", load_memory_length=89, mc7_length=2),
             {"max_load_memory_bytes": 88}),
            ("malformed_request",
             s7header.encode_job(
                 0x2600, 1, 0) + bytes((
                     block_download.REQUEST_DOWNLOAD_FUNCTION,)),
             {}),
        ]
        for reason, req, kwargs in cases:
            session = _ready_session()
            with self.subTest(reason=reason):
                with self.assertLogs(
                        "quacks7.s7comm.functions.block_download",
                        level="WARNING") as logs:
                    block_download.handle(session, req, **kwargs)

            self.assertTrue(any(
                "live_block_download_rejected" in line
                and ("reason=%s" % reason) in line
                for line in logs.output))
            self.assertIsNone(session.pending_download)

    def test_server_dispatch_routes_function_0x1a(self):
        server = S7commServer(config=_enabled_config())
        session = _ready_session()
        req = _request_download_pdu(pdu_ref=0x1234, type_code=b"0A")

        resp = server._dispatch_s7(session, req)

        header, param, _data = s7header.split(resp)
        self.assertEqual(header.pdu_ref, 0x1234)
        self.assertEqual(param, bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
        self.assertIsNotNone(session.pending_download)

    def test_session_allocates_server_owned_pdu_refs(self):
        session = _ready_session()

        first = session.next_pdu_reference()
        second = session.next_pdu_reference()

        self.assertNotEqual(first, second)
        self.assertEqual(second, first + 1)

    def test_cleanup_clears_pending_state_and_queued_download_jobs(self):
        session = _ready_session()
        block_download.handle(session, _request_download_pdu())
        pending = session.pending_download
        pending.outstanding_download_pdu_ref = 0x4300
        pending.outstanding_download_ended_pdu_ref = 0x4500
        pending.pending_activation_state = object()
        pending_out = bytearray(b"queued-job")

        block_download.clear_download_exchange(session, pending_out)

        self.assertIsNone(session.pending_download)
        self.assertEqual(pending_out, bytearray())

    def test_server_drop_normal_close_without_download_state_is_quiet(self):
        logger = logging.getLogger(
            "quacks7.s7comm.functions.block_download")
        handler = _ListHandler()
        logger.addHandler(handler)
        old_level = logger.level
        logger.setLevel(logging.WARNING)
        try:
            server = S7commServer()
            session = _ready_session()
            sock = _CloseOnlySocket()
            conn = SimpleNamespace(
                sock=sock, fileno=123, peer=session.peer_address,
                session=session, pending_out=bytearray())
            server._connections[conn.fileno] = conn
            server._active_session_count = 1

            server._drop(conn)
        finally:
            logger.setLevel(old_level)
            logger.removeHandler(handler)

        self.assertTrue(sock.closed)
        self.assertNotIn(conn.fileno, server._connections)
        self.assertEqual(server._active_session_count, 0)
        self.assertFalse(any(
            "live_block_download_rejected" in record.getMessage()
            for record in handler.records))

    def test_server_drop_clears_staged_activation_without_pending_download(self):
        logger = logging.getLogger(
            "quacks7.s7comm.functions.block_download")
        handler = _ListHandler()
        logger.addHandler(handler)
        old_level = logger.level
        logger.setLevel(logging.WARNING)
        try:
            server = S7commServer()
            session = _ready_session()
            staged = SimpleNamespace(
                block_type=block_download.BLOCK_TYPE_DB,
                block_number=999)
            session.stage_pending_activation(staged)
            pending_out = bytearray()
            conn = SimpleNamespace(
                sock=_CloseOnlySocket(), fileno=123,
                peer=session.peer_address, session=session,
                pending_out=pending_out)
            server._connections[conn.fileno] = conn
            server._active_session_count = 1

            server._drop(conn)
        finally:
            logger.setLevel(old_level)
            logger.removeHandler(handler)

        self.assertEqual(session.pending_activations, {})
        self.assertEqual(pending_out, bytearray())
        self.assertTrue(any(
            "live_block_download_rejected" in record.getMessage()
            and "reason=connection_closed" in record.getMessage()
            for record in handler.records))

    def test_server_drop_clears_and_logs_queued_download_bytes(self):
        logger = logging.getLogger(
            "quacks7.s7comm.functions.block_download")
        handler = _ListHandler()
        logger.addHandler(handler)
        old_level = logger.level
        logger.setLevel(logging.WARNING)
        try:
            server = S7commServer()
            session = _ready_session()
            pending_out = bytearray(b"queued-job")
            conn = SimpleNamespace(
                sock=_CloseOnlySocket(), fileno=123,
                peer=session.peer_address, session=session,
                pending_out=pending_out)
            server._connections[conn.fileno] = conn
            server._active_session_count = 1

            server._drop(conn)
        finally:
            logger.setLevel(old_level)
            logger.removeHandler(handler)

        self.assertEqual(pending_out, bytearray())
        self.assertTrue(any(
            "live_block_download_rejected" in record.getMessage()
            and "reason=connection_closed" in record.getMessage()
            for record in handler.records))

    def test_server_queues_download_block_job_with_distinct_server_ref(self):
        server = S7commServer(config=_enabled_config())
        session = _ready_session()
        block_download.handle(
            session, _request_download_pdu(pdu_ref=0x4000))
        conn = SimpleNamespace(session=session, pending_out=bytearray())

        server._queue_pending_download_jobs(conn)

        s7_pdu, _last = cotp.decode_dt(tpkt.decode(bytes(conn.pending_out)))
        header, param, data = s7header.split(s7_pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_JOB)
        self.assertNotEqual(header.pdu_ref, 0x4000)
        self.assertEqual(param[0], block_download.DOWNLOAD_BLOCK_FUNCTION)
        self.assertEqual(data, b"")

    def test_server_drain_drops_malformed_s7_in_cotp_and_cleans_state(self):
        class FakeSocket(object):
            def __init__(self, payload):
                self.payload = payload
                self.closed = False
                self.sent = []

            def recv(self, _size):
                payload = self.payload
                self.payload = b""
                return payload

            def sendall(self, data):
                self.sent.append(data)

            def close(self):
                self.closed = True

        malformed_s7 = b"\x33" + b"\x01\x00\x00\x00\x01\x00\x00\x00\x00"
        frame = tpkt.encode(cotp.encode_dt(malformed_s7))
        server = S7commServer(config=_enabled_config())
        session = _ready_session()
        block_download.handle(session, _request_download_pdu())
        pending_out = bytearray(b"queued-job")
        sock = FakeSocket(frame)
        conn = SimpleNamespace(
            sock=sock, fileno=123, peer=session.peer_address,
            session=session, buffer=bytearray(), pending_out=pending_out)
        server._connections[conn.fileno] = conn
        server._active_session_count = 1

        server._drain(conn)

        self.assertTrue(sock.closed)
        self.assertNotIn(conn.fileno, server._connections)
        self.assertEqual(server._active_session_count, 0)
        self.assertIsNone(session.pending_download)
        self.assertEqual(pending_out, bytearray())

    def test_server_dispatch_rejects_0x1a_by_default_before_handler(self):
        server = S7commServer()
        session = _ready_session()
        req = _request_download_pdu(pdu_ref=0x1234, type_code=b"0A")
        pending_out = bytearray()

        with patch.object(block_download, "handle") as handle:
            resp = server._dispatch_s7(
                session, req, pending_out=pending_out)

        handle.assert_not_called()
        header, param, data = s7header.split(resp)
        self.assertEqual(header.pdu_ref, 0x1234)
        self.assertEqual(header.error_class, block_download.S7_ERROR_CLASS_APP)
        self.assertEqual(header.error_code, block_download.S7_ERROR_CODE_UNSUPPORTED)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)
        self.assertEqual(session.server_pdu_reference, 0x4000)
        self.assertEqual(pending_out, bytearray())

    def test_server_dispatch_returns_error_for_malformed_request_download(self):
        server = S7commServer(config=_enabled_config())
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

    def test_emit_download_block_job_records_outstanding_pdu_ref(self):
        session = _ready_session()
        req = _request_download_pdu(
            pdu_ref=0x2600, type_code=b"0A", block_number=999,
            load_memory_length=88, mc7_length=2, length_prefix=b"1")
        block_download.handle(session, req)

        job = block_download.encode_download_block_job(session, pdu_ref=0x4300)

        header, param, data = s7header.split(job)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(header.pdu_ref, 0x4300)
        self.assertEqual(
            param,
            bytes.fromhex("1b00000000000000095f3041303039393950"))
        self.assertEqual(data, b"")
        self.assertEqual(
            session.pending_download.outstanding_download_pdu_ref, 0x4300)

    def test_download_block_ack_data_accumulates_payload(self):
        session = _ready_session()
        req = _request_download_pdu(load_memory_length=8, mc7_length=2)
        block_download.handle(session, req)
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        ack = _download_block_ack_data_pdu(0x4300, b"ABCDEFGH")

        resp = block_download.handle_download_block_ack_data(session, ack)

        self.assertIsNone(resp)
        pending = session.pending_download
        self.assertIsNotNone(pending)
        self.assertEqual(bytes(pending.arrived_bytes), b"ABCDEFGH")
        self.assertEqual(pending.requested_payload_offset, 8)
        self.assertIsNone(pending.outstanding_download_pdu_ref)
        self.assertIsNone(pending.pending_activation_state)

    def test_two_download_block_cycles_accumulate_declared_length(self):
        session = _ready_session()
        req = _request_download_pdu(load_memory_length=8, mc7_length=2)
        block_download.handle(session, req)

        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        first_resp = block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(
                0x4300, b"ABC", parameter_status=0x01))
        block_download.encode_download_block_job(session, pdu_ref=0x4400)
        second_resp = block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(
                0x4400, b"DEFGH", parameter_status=0x00))

        self.assertIsNone(first_resp)
        self.assertIsNone(second_resp)
        pending = session.pending_download
        self.assertIsNotNone(pending)
        self.assertEqual(bytes(pending.arrived_bytes), b"ABCDEFGH")
        self.assertEqual(pending.requested_payload_offset, 8)
        self.assertIsNone(pending.outstanding_download_pdu_ref)
        self.assertIsNone(pending.pending_activation_state)

    def test_nonterminal_ack_data_parameter_status_accumulates_then_terminal(self):
        session = _ready_session()
        req = _request_download_pdu(load_memory_length=8, mc7_length=2)
        block_download.handle(session, req)

        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        first_resp = block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(
                0x4300, b"ABC", parameter_status=0x01))
        block_download.encode_download_block_job(session, pdu_ref=0x4400)
        second_resp = block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(
                0x4400, b"DEFGH", parameter_status=0x00))

        self.assertIsNone(first_resp)
        self.assertIsNone(second_resp)
        self.assertEqual(
            bytes(session.pending_download.arrived_bytes), b"ABCDEFGH")

    def test_partial_terminal_ack_data_rejects_and_clears(self):
        session = _ready_session()
        req = _request_download_pdu(load_memory_length=8, mc7_length=2)
        block_download.handle(session, req)
        block_download.encode_download_block_job(session, pdu_ref=0x4300)

        resp = block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(
                0x4300, b"ABC", parameter_status=0x00))

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)

    def test_exact_final_nonterminal_ack_data_rejects_and_clears(self):
        session = _ready_session()
        req = _request_download_pdu(load_memory_length=8, mc7_length=2)
        block_download.handle(session, req)
        block_download.encode_download_block_job(session, pdu_ref=0x4300)

        resp = block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(
                0x4300, b"ABCDEFGH", parameter_status=0x01))

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)

    def test_download_block_ack_data_after_deadline_rejects_and_clears(self):
        session = _ready_session()
        block_download.handle(
            session, _request_download_pdu(load_memory_length=3, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        session.pending_download.deadline = time.monotonic() - 1.0

        resp = block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, b"ABC"))

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)

    def test_download_block_ack_data_rejects_without_pending_download(self):
        session = _ready_session()
        ack = _download_block_ack_data_pdu(0x4300, b"ABC")

        resp = block_download.handle_download_block_ack_data(session, ack)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.pdu_ref, 0x4300)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)

    def test_download_block_ack_data_rejects_mismatched_pdu_ref(self):
        session = _ready_session()
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        ack = _download_block_ack_data_pdu(0x4301, b"ABC")

        resp = block_download.handle_download_block_ack_data(session, ack)

        header, _param, _data = s7header.split(resp)
        self.assertEqual(header.pdu_ref, 0x4301)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertIsNone(session.pending_download)

    def test_download_block_ack_data_rejects_malformed_envelope(self):
        session = _ready_session()
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        ack = _download_block_ack_data_pdu(
            0x4300, b"ABC", declared_payload_length=4)

        resp = block_download.handle_download_block_ack_data(session, ack)

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertIsNone(session.pending_download)

    def test_download_block_ack_data_rejects_oversized_payload(self):
        session = _ready_session()
        block_download.handle(
            session, _request_download_pdu(load_memory_length=3, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        ack = _download_block_ack_data_pdu(0x4300, b"ABCD")

        resp = block_download.handle_download_block_ack_data(session, ack)

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertIsNone(session.pending_download)

    def test_server_dispatch_routes_matching_download_block_ack_data(self):
        server = S7commServer()
        session = _ready_session()
        block_download.handle(session, _request_download_pdu(
            load_memory_length=3, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)

        resp = server._dispatch_s7(
            session, _download_block_ack_data_pdu(0x4300, b"ABC"))

        self.assertIsNone(resp)
        self.assertEqual(bytes(session.pending_download.arrived_bytes), b"ABC")

    def test_emit_download_ended_job_records_outstanding_pdu_ref(self):
        session = _ready_session()
        raw = _raw_db_payload()
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, raw))

        job = block_download.encode_download_ended_job(
            session, pdu_ref=0x4500)

        header, param, data = s7header.split(job)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(header.pdu_ref, 0x4500)
        self.assertEqual(
            param,
            bytes.fromhex("1c00000000000000095f3041303039393950"))
        self.assertEqual(data, b"")
        self.assertEqual(
            session.pending_download.outstanding_download_ended_pdu_ref,
            0x4500)

    def test_emit_download_ended_job_rejects_incomplete_payload(self):
        session = _ready_session()
        block_download.handle(session, _request_download_pdu(
            load_memory_length=88, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(
                0x4300, _raw_db_payload()[:44], parameter_status=0x01))

        with self.assertRaises(block_download.DownloadBlockAckDataError):
            block_download.encode_download_ended_job(session, pdu_ref=0x4500)

    def test_emit_download_ended_job_rejects_missing_or_outstanding_state(self):
        session = _ready_session()
        with self.assertRaises(block_download.DownloadBlockAckDataError):
            block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        raw = _raw_db_payload()
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        with self.assertRaises(block_download.DownloadBlockAckDataError):
            block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, raw))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)
        with self.assertRaises(block_download.DownloadBlockAckDataError):
            block_download.encode_download_ended_job(session, pdu_ref=0x4501)

    def test_download_ended_ack_data_stages_decoded_payload(self):
        session = _ready_session()
        raw = _raw_db_payload()
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, raw))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        resp = block_download.handle_download_ended_ack_data(
            session, _download_ended_ack_data_pdu(0x4500))

        self.assertIsNone(resp)
        self.assertIsNone(session.pending_download)
        staged = session.pending_activations[
            session.pending_activation_key(block_download.BLOCK_TYPE_DB, 999)]
        self.assertIsNotNone(staged)
        self.assertEqual(staged.block_type, block_download.BLOCK_TYPE_DB)
        self.assertEqual(staged.block_number, 999)
        self.assertEqual(staged.filename, b"_0A00999P")
        self.assertEqual(staged.decoded_data_bytes, b"\xa5\x5a")
        self.assertEqual(staged.interface_bytes, raw[36:50])
        self.assertEqual(staged.expected_load_memory_length, 88)
        self.assertEqual(staged.observed_load_memory_length, 88)
        self.assertEqual(staged.expected_mc7_length, 2)
        self.assertEqual(staged.observed_mc7_length, 2)

    def test_download_ended_ack_data_rejects_mismatched_pdu_ref(self):
        session = _ready_session()
        raw = _raw_db_payload()
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, raw))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        resp = block_download.handle_download_ended_ack_data(
            session, _download_ended_ack_data_pdu(0x4501))

        header, param, data = s7header.split(resp)
        self.assertEqual(header.pdu_ref, 0x4501)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)

    def test_download_ended_ack_data_rejects_malformed_ack(self):
        session = _ready_session()
        raw = _raw_db_payload()
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, raw))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        resp = block_download.handle_download_ended_ack_data(
            session, _download_ended_ack_data_pdu(
                0x4500, param=b"\x1c\x00"))

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertIsNone(session.pending_download)

    def test_download_ended_ack_data_rejects_raw_header_mismatch(self):
        session = _ready_session()
        raw = bytearray(_raw_db_payload())
        raw[32:36] = struct.pack(">I", 3)
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, bytes(raw)))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        resp = block_download.handle_download_ended_ack_data(
            session, _download_ended_ack_data_pdu(0x4500))

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertIsNone(session.pending_download)

    def test_download_ended_ack_data_rejects_shifted_db_body_boundary(self):
        session = _ready_session()
        raw = bytearray(_raw_db_payload())
        raw[28:30] = struct.pack(">H", 0)
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, bytes(raw)))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        resp = block_download.handle_download_ended_ack_data(
            session, _download_ended_ack_data_pdu(0x4500))

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertIsNone(session.pending_download)

    def test_download_ended_ack_data_cleans_up_decoder_exception(self):
        session = _ready_session()
        pending_out = bytearray(b"queued-job")
        raw = _raw_db_payload()
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, raw))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        with patch.object(block_download, "decode_live_db_load_memory",
                          side_effect=RuntimeError("parser exploded")):
            resp = block_download.handle_download_ended_ack_data(
                session, _download_ended_ack_data_pdu(0x4500),
                pending_out=pending_out)

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertIsNone(session.pending_download)
        self.assertEqual(pending_out, bytearray())

    def test_download_ended_ack_data_rejects_incomplete_raw_payload(self):
        session = _ready_session()
        block_download.handle(session, _request_download_pdu())
        pending = session.pending_download
        pending.arrived_bytes.extend(_raw_db_payload()[:-1])
        pending.requested_payload_offset = len(pending.arrived_bytes)
        pending.outstanding_download_ended_pdu_ref = 0x4500

        resp = block_download.handle_download_ended_ack_data(
            session, _download_ended_ack_data_pdu(0x4500))

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertIsNone(session.pending_download)

    def test_download_ended_ack_data_rejects_raw_load_length_mismatch(self):
        session = _ready_session()
        raw = bytearray(_raw_db_payload())
        raw[8:12] = struct.pack(">I", 89)
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, bytes(raw)))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        resp = block_download.handle_download_ended_ack_data(
            session, _download_ended_ack_data_pdu(0x4500))

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertIsNone(session.pending_download)

    def test_download_ended_ack_data_rejects_raw_block_identity_mismatch(self):
        session = _ready_session()
        raw = bytearray(_raw_db_payload())
        raw[6:8] = struct.pack(">H", 1000)
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, bytes(raw)))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        resp = block_download.handle_download_ended_ack_data(
            session, _download_ended_ack_data_pdu(0x4500))

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertIsNone(session.pending_download)

    def test_server_dispatch_routes_matching_download_ended_ack_data(self):
        server = S7commServer()
        session = _ready_session()
        raw = _raw_db_payload()
        block_download.handle(session, _request_download_pdu())
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, raw))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        resp = server._dispatch_s7(
            session, _download_ended_ack_data_pdu(0x4500))

        self.assertIsNone(resp)
        self.assertEqual(
            session.pending_activations[
                session.pending_activation_key(
                    block_download.BLOCK_TYPE_DB,
                    999)].decoded_data_bytes,
            b"\xa5\x5a")

    def test_stub_awl_validation_does_not_seed_or_rebuild_validation_cpu(self):
        load_calls = []

        class FakeCpu(object):

            def build(self):
                pass

        class FakeAwlSim(object):

            def __init__(self):
                self.cpu = FakeCpu()

            def reset(self):
                pass

            def getCPU(self):
                return self.cpu

            def load(self, parse_tree, rebuild=True):
                load_calls.append(rebuild)

        awl = block_download._make_stub_awl(
            block_download.BlockType.FC, 501)

        with patch("awlsim.core.main.AwlSim", FakeAwlSim), \
                patch("quacks7.mc7.pipeline._seed_shadow_cpu") as seed:
            block_download._parse_stub_awl(
                awl,
                block_model_type=block_download.BlockType.FC,
                block_number=501,
                validation_cpu=_StubValidationCpu())

        self.assertEqual(load_calls, [False])
        self.assertEqual(seed.call_count, 0)

    def test_capture_mode_real_code_validation_does_not_seed_validation_cpu(self):
        session = _ready_session()
        pending = session.begin_download(
            block_type=block_download.BLOCK_TYPE_FC,
            block_number=501,
            filename=b"_0D00501P",
            filesystem=b"P",
            expected_load_memory_length=90,
            expected_mc7_length=4)
        pending.arrived_bytes.extend(bytes(90))
        validation_cpu = _StubValidationCpu()
        artifact = SimpleNamespace(
            mc7_bytes=b"\x00\x00\x65\x00",
            interface_bytes=b"",
            load_memory_length=90,
            mc7_length=4,
            parsed_block=object(),
            awl_text="FUNCTION FC 501 : VOID\r\nEND_FUNCTION\r\n",
            parse_tree=object())

        with patch.dict(
                block_download.os.environ,
                {"AWLSIM_DOWNLOAD_CAPTURE_MODE": "1"}), \
                patch.object(
                    block_download, "validate_live_code_load_memory",
                    return_value=artifact) as validate:
            staged = block_download._decode_code_activation_payload(
                pending, validation_cpu=validation_cpu)

        self.assertIs(staged.parsed_block, artifact.parsed_block)
        self.assertIsNone(validate.call_args.kwargs["validation_cpu"])


if __name__ == "__main__":
    unittest.main()
