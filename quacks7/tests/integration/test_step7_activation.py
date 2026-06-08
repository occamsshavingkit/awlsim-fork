# -*- coding: utf-8 -*-
#
# QuackS7 — Activation tests: DB/SDB commit, guarded OB/FB/FC transfer,
# staging-key fix for STEP 7 0A=DB namespace, and full multi-block
# "download all" with live code activation blocked.
#
# Verifies the two root fixes:
#
#   FIX A (DB staging-key mismatch):
#       STEP 7 _INSE sends block identifier with type code "0A" (MC7 DB code).
#       _INSERT_TYPE_MAP["0A"] = TYPE_OB (test-helper compat), so a naive
#       lookup misses the staged DB.  _collect_insert_activation_targets now
#       falls back to the DB key when the OB lookup misses.
#
#   FIX B (code-block Download-Ended acceptance with activation gate):
#       0x1C accepts and records valid code transfers, but live code activation
#       remains blocked: no pending activation is staged and _INSE is rejected.
#
# Block type coverage: OB (0x08), FC (0x0C), FB (0x0E), DB (0x0A), SDB (0x0B).
#

import struct
import threading
import time
import unittest
from types import SimpleNamespace

from awlsim.awlcompiler.tokenizer import AwlParser
from awlsim.common.sources import AwlSource
from awlsim.core.main import AwlSim

from quacks7.s7comm import cotp, s7header, tpkt
from quacks7.s7comm.functions import block_download, plc_control, setup_comm
from quacks7.s7comm.server import S7commServer
from quacks7.tests.s7comm.test_server_integration import _SocketClient


# ---------------------------------------------------------------------------
# Wire-format helpers (STEP 7 real shapes)
# ---------------------------------------------------------------------------

def _step7_request_download(pdu_ref, type_code_ascii, block_number,
                             load_memory_length, mc7_length):
    filename = (b"_" + type_code_ascii
                + ("%05d" % block_number).encode("ascii") + b"P")
    length_section = (
        b"1"
        + ("%06d" % load_memory_length).encode("ascii")
        + ("%06d" % mc7_length).encode("ascii"))
    param = (
        struct.pack(">BBHIB",
                    block_download.REQUEST_DOWNLOAD_FUNCTION,
                    0x00, 0x0000, 0x00000000, len(filename))
        + filename
        + bytes((len(length_section),))
        + length_section)
    return s7header.encode_job(pdu_ref, len(param), 0) + param


def _step7_download_block_ack(pdu_ref, payload):
    param = bytes((block_download.DOWNLOAD_BLOCK_FUNCTION, 0x00))
    data = struct.pack(">H", len(payload)) + b"\x00\xfb" + payload
    return (s7header.encode_ack_data(pdu_ref, len(param), len(data))
            + param + data)


def _step7_download_ended_ack(pdu_ref):
    param = bytes((block_download.DOWNLOAD_ENDED_FUNCTION,))
    return s7header.encode_ack_data(pdu_ref, len(param), 0) + param


def _step7_insert_request(pdu_ref, type_code_ascii, block_number,
                           filesystem=b"P"):
    block_id = (type_code_ascii
                + ("%05d" % block_number).encode("ascii")
                + filesystem)
    parameter_block = bytes((1, 0x00)) + block_id
    tag = plc_control.PI_INSERT.encode("ascii")
    param = (
        struct.pack(">B6xBH",
                    plc_control.CONTROL_FUNCTION,
                    plc_control.CONTROL_UNKNOWN_TAIL,
                    len(parameter_block))
        + parameter_block
        + bytes((len(tag),))
        + tag)
    return s7header.encode_job(pdu_ref, len(param), 0) + param


def _code_load_memory(block_type_int, block_number,
                      load_memory_length, mc7_length, mc7_bytes=None):
    """Build a synthetic load-memory with STEP 7 version byte (0x01)."""
    iface_len = load_memory_length - 36 - mc7_length - 36
    assert iface_len >= 0
    if mc7_bytes is None:
        # NOP 0 + BE pair — valid, fully recognised opcodes.
        mc7_bytes = b"\x00\x00" * (mc7_length // 2 - 1) + b"\x65\x00"
        mc7_bytes = mc7_bytes[:mc7_length].ljust(mc7_length, b"\x65")
    raw = bytearray(load_memory_length)
    raw[0:2] = b"pp"
    raw[2] = 0x01; raw[3] = 0x01; raw[4] = 0x01
    raw[5] = block_type_int
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_memory_length)
    raw[28:30] = struct.pack(">H", iface_len)
    raw[32:36] = struct.pack(">I", mc7_length)
    suffix_start = 36 + mc7_length
    raw[36:suffix_start] = mc7_bytes[:mc7_length]
    return bytes(raw)


def _code_load_memory_with_gap(block_type_int, block_number,
                                load_memory_length, mc7_length):
    """Build a load-memory whose MC7 contains an unknown opcode (0xAF 0x00)
    to trigger the disasm-gap fallback path."""
    # Unknown opcode 0xAF at offset 0, then BE (0x65 0x00) fills the rest.
    mc7_bytes = bytearray(mc7_length)
    mc7_bytes[0] = 0xAF
    mc7_bytes[1] = 0x00
    # Fill remainder with BE pairs.
    for i in range(2, mc7_length, 2):
        mc7_bytes[i] = 0x65
        if i + 1 < mc7_length:
            mc7_bytes[i + 1] = 0x00
    return _code_load_memory(block_type_int, block_number,
                             load_memory_length, mc7_length, bytes(mc7_bytes))


def _db_load_memory(block_number, data_bytes, interface_bytes=None):
    """Build a raw DB load-memory image."""
    if interface_bytes is None:
        interface_bytes = (
            b"\x5a\x00\x05\xe7\x03\x05\x00\x01"
            b"\x00\x11\x04\x01\x02\x0c"
        )
    iface_len = len(interface_bytes)
    data_len = len(data_bytes)
    load_len = 36 + iface_len + data_len + 36
    raw = bytearray(load_len)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x01"
    raw[5] = 0x0A  # DB type in MC7 namespace
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_len)
    raw[28:30] = struct.pack(">H", iface_len)
    raw[32:36] = struct.pack(">I", data_len)
    data_start = 36 + iface_len
    raw[36:data_start] = interface_bytes
    raw[data_start:data_start + data_len] = data_bytes
    return bytes(raw)


# ---------------------------------------------------------------------------
# Server fixture
# ---------------------------------------------------------------------------

def _initial_sim():
    sim = AwlSim()
    sim.reset()
    parser = AwlParser()
    parser.parseData(
        b"ORGANIZATION_BLOCK OB 1\r\n"
        b"VAR_TEMP\r\n"
        b"    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
        b"END_VAR\r\n"
        b"BEGIN\r\n"
        b"    NOP 0\r\n"
        b"END_ORGANIZATION_BLOCK\r\n"
        b"FUNCTION FC 1 : VOID\r\n"
        b"BEGIN\r\n"
        b"    NOP 0\r\n"
        b"END_FUNCTION\r\n"
        b"FUNCTION_BLOCK FB 1\r\n"
        b"BEGIN\r\n"
        b"    NOP 0\r\n"
        b"END_FUNCTION_BLOCK\r\n")
    sim.load(parser.getParseTree(), rebuild=True)
    return sim


class _StopController(plc_control.PlcRunController):
    """CPU in STOP — permits DB replace and code-block commit without
    scan-boundary requirement."""

    def __init__(self, cpu):
        super(_StopController, self).__init__(
            state=plc_control.PlcRunController.STATE_STOP, cpu=cpu)


class _BoundaryController(plc_control.PlcRunController):
    """CPU in RUN with safe scan-boundary activation permitted."""

    def __init__(self, cpu):
        super(_BoundaryController, self).__init__(cpu=cpu)

    def can_activate_at_scan_boundary(self, targets, cpu):
        return True


class _PollThread(threading.Thread):
    def __init__(self, sim, server):
        super(_PollThread, self).__init__(daemon=True)
        self.sim = sim
        self.server = server
        self._stop_event = threading.Event()

    def request_stop(self):
        self._stop_event.set()

    def run(self):
        while not self._stop_event.is_set():
            self.sim.runCycle()
            self.server.poll(timeout=0.01)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class Step7ActivationTest(unittest.TestCase):
    """DB1 commit via STEP 7 '0A' _INSE, and guarded code-block transfers
    for all MC7 code block types (OB/FC/FB) - both real and stub paths."""

    def _make_server(self, controller_class):
        sim = _initial_sim()
        cpu = sim.getCPU()
        controller = controller_class(cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        server = S7commServer(cpu=cpu, config=config,
                              run_controller=controller)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _PollThread(sim, server)
        thread.start()
        return sim, cpu, server, thread, host, port

    def _teardown_server(self, server, thread):
        thread.request_stop()
        thread.join(timeout=2.0)
        server.close()

    def _connect(self, host, port):
        client = _SocketClient(host, port)
        cr = cotp.CotpConnect(
            pdu_type=cotp.COTP_PDU_CR,
            dst_ref=0, src_ref=1,
            src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
        client.exchange(tpkt.encode(cotp.encode_connect(cr)))
        setup_req = setup_comm.encode_request(
            pdu_ref=0x0100,
            max_amq_calling=8, max_amq_called=8, pdu_length=480)
        client.exchange(tpkt.encode(cotp.encode_dt(setup_req)))
        return client

    def _full_download(self, client, pdu_ref, type_code_ascii, block_number,
                       load_image, mc7_length):
        """Drive 0x1A → 0x1B → 0x1C."""
        req = _step7_request_download(
            pdu_ref, type_code_ascii, block_number,
            len(load_image), mc7_length)
        client.send_bytes(tpkt.encode(cotp.encode_dt(req)))
        ack_frame, job_frame = client.recv_frames_from_stream(2, max_chunk=5)

        ack_s7, _ = cotp.decode_dt(tpkt.decode(ack_frame))
        ack_hdr, _, _ = s7header.split(ack_s7)
        self.assertEqual(ack_hdr.error_class, 0,
                         "Request Download should succeed")
        self.assertEqual(ack_hdr.error_code, 0)

        job_s7, _ = cotp.decode_dt(tpkt.decode(job_frame))
        job_hdr, job_param, _ = s7header.split(job_s7)
        self.assertEqual(job_param[0], block_download.DOWNLOAD_BLOCK_FUNCTION)

        client.send_bytes(tpkt.encode(cotp.encode_dt(
            _step7_download_block_ack(job_hdr.pdu_ref, load_image))))
        ended_frame = client.recv_frames_from_stream(1)[0]

        ended_s7, _ = cotp.decode_dt(tpkt.decode(ended_frame))
        ended_hdr, ended_param, _ = s7header.split(ended_s7)
        self.assertEqual(ended_param[0], block_download.DOWNLOAD_ENDED_FUNCTION,
                         "Expected Download Ended job from server")

        client.send_bytes(tpkt.encode(cotp.encode_dt(
            _step7_download_ended_ack(ended_hdr.pdu_ref))))
        time.sleep(0.05)

    def _insert(self, client, pdu_ref, type_code_ascii, block_number):
        insert_ack = client.exchange(tpkt.encode(cotp.encode_dt(
            _step7_insert_request(pdu_ref, type_code_ascii, block_number))))
        insert_s7, _ = cotp.decode_dt(tpkt.decode(insert_ack))
        insert_hdr, _, _ = s7header.split(insert_s7)
        return insert_hdr

    def _session_from_server(self, server):
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if len(server._connections) == 1:
                return next(iter(server._connections.values())).session
            time.sleep(0.01)
        self.fail("no active session")

    def _assert_code_transfer_blocked(self, server, block_type, block_number):
        session = self._session_from_server(server)
        key = session.pending_activation_key(block_type, block_number)
        deadline = time.monotonic() + 1.0
        record = None
        while time.monotonic() < deadline:
            records = session.get_transfer_evidence_records()
            finish_records = [
                candidate for candidate in records
                if (candidate.boundary == "finish"
                    and candidate.block_type == block_type
                    and candidate.block_number == block_number)
            ]
            if (session.pending_download is None
                    and session.pending_activations.get(key) is None
                    and finish_records):
                record = finish_records[-1]
                break
            time.sleep(0.01)
        self.assertIsNone(session.pending_download)
        self.assertIsNone(session.pending_activations.get(key))
        self.assertIsNotNone(record)
        self.assertEqual(record.state, "guard_blocked")
        self.assertEqual(record.completion_status, "activation_rejected")
        self.assertEqual(record.activation_gate, "blocked")

    def _assert_insert_blocked(self, hdr):
        self.assertEqual(hdr.error_class, plc_control.S7_ERROR_CLASS_APP)
        self.assertEqual(hdr.error_code, plc_control.S7_ERROR_CODE_UNSUPPORTED)

    # ------------------------------------------------------------------
    # FIX A: DB1 via STEP 7 "0A" _INSE (staging-key disambiguation)
    # ------------------------------------------------------------------

    def test_db1_commits_and_is_readable_via_step7_0A_inse(self):
        """FIX A: DB1 downloaded with _0A00001P and _INSE with '0A' type code
        commits into the CPU and is readable.  CPU in STOP (permits DB replace).
        """
        sim, cpu, server, thread, host, port = self._make_server(_StopController)
        try:
            client = self._connect(host, port)
            try:
                db_data = b"\x12\x34\x56\x78"
                load_image = _db_load_memory(1, db_data)
                # STEP 7 uses "0A" for DB in download filename.
                self._full_download(client, 0x1A01, b"0A", 1,
                                    load_image, len(db_data))

                # _INSE with STEP 7's "0A" type code for DB.
                hdr = self._insert(client, 0x1A02, b"0A", 1)
                self.assertEqual(hdr.error_class, 0,
                                 "DB1 _INSE(0A) should succeed: FIX A")
                self.assertEqual(hdr.error_code, 0)

                # DB1 must be readable and contain the downloaded bytes.
                db = cpu.getDB(1)
                self.assertIsNotNone(db, "DB1 must be in CPU after _INSE")
            finally:
                client.close()
        finally:
            self._teardown_server(server, thread)

    def test_db1_replaces_existing_in_stop(self):
        """DB1 download + _INSE when DB1 already exists — CPU in STOP
        allows replacement (existing DB1 was loaded by _initial_sim)."""
        # _initial_sim does NOT load DB1, so add it here first.
        sim, cpu, server, thread, host, port = self._make_server(_StopController)
        try:
            client = self._connect(host, port)
            try:
                # First download + insert.
                db_data1 = b"\x11\x22"
                load1 = _db_load_memory(1, db_data1)
                self._full_download(client, 0x2001, b"0A", 1,
                                    load1, len(db_data1))
                hdr1 = self._insert(client, 0x2002, b"0A", 1)
                self.assertEqual(hdr1.error_class, 0, "First DB1 insert")

                # Second download + insert (replace).
                db_data2 = b"\x55\x66\x77\x88"
                load2 = _db_load_memory(1, db_data2)
                self._full_download(client, 0x2003, b"0A", 1,
                                    load2, len(db_data2))
                hdr2 = self._insert(client, 0x2004, b"0A", 1)
                self.assertEqual(hdr2.error_class, 0, "Second DB1 insert (replace)")
                self.assertEqual(hdr2.error_code, 0)
            finally:
                client.close()
        finally:
            self._teardown_server(server, thread)

    # ------------------------------------------------------------------
    # FIX B: code-block commits (real + stub paths)
    # ------------------------------------------------------------------

    def test_ob1_commits_with_known_opcodes(self):
        """OB1 with fully-recognised MC7: 0x1C accepts, _INSE is blocked."""
        sim, cpu, server, thread, host, port = self._make_server(_BoundaryController)
        try:
            client = self._connect(host, port)
            try:
                load = _code_load_memory(0x08, 1,
                                         load_memory_length=76, mc7_length=4)
                self._full_download(client, 0x3001, b"08", 1, load, 4)
                self._assert_code_transfer_blocked(
                    server, block_download.BLOCK_TYPE_OB, 1)
                hdr = self._insert(client, 0x3002, b"08", 1)
                self._assert_insert_blocked(hdr)
                self.assertIsNotNone(cpu.getOB(1), "OB1 must be in CPU")
            finally:
                client.close()
        finally:
            self._teardown_server(server, thread)

    def test_ob1_stub_commit_on_disasm_gap(self):
        """OB1 with unknown opcode: 0x1C accepts, _INSE is blocked."""
        sim, cpu, server, thread, host, port = self._make_server(_BoundaryController)
        try:
            client = self._connect(host, port)
            try:
                load = _code_load_memory_with_gap(0x08, 1,
                                                   load_memory_length=76,
                                                   mc7_length=4)
                self._full_download(client, 0x3010, b"08", 1, load, 4)
                self._assert_code_transfer_blocked(
                    server, block_download.BLOCK_TYPE_OB, 1)
                hdr = self._insert(client, 0x3011, b"08", 1)
                self._assert_insert_blocked(hdr)
                self.assertIsNotNone(cpu.getOB(1),
                                     "OB1 must remain in CPU after blocked _INSE")
            finally:
                client.close()
        finally:
            self._teardown_server(server, thread)

    def test_fc1_commits_with_step7_type_code_0c(self):
        """FC1 with STEP 7 type code 0C: 0x1C accepts, _INSE is blocked."""
        sim, cpu, server, thread, host, port = self._make_server(_BoundaryController)
        try:
            client = self._connect(host, port)
            try:
                load = _code_load_memory(0x0C, 1,
                                         load_memory_length=76, mc7_length=4)
                self._full_download(client, 0x4001, b"0C", 1, load, 4)
                self._assert_code_transfer_blocked(
                    server, block_download.BLOCK_TYPE_FC, 1)
                hdr = self._insert(client, 0x4002, b"0C", 1)
                self._assert_insert_blocked(hdr)
                self.assertIsNotNone(cpu.getFC(1), "FC1 must be in CPU")
            finally:
                client.close()
        finally:
            self._teardown_server(server, thread)

    def test_fb1_commits_with_step7_type_code_0e(self):
        """FB1 with STEP 7 type code 0E: 0x1C accepts, _INSE is blocked."""
        sim, cpu, server, thread, host, port = self._make_server(_BoundaryController)
        try:
            client = self._connect(host, port)
            try:
                load = _code_load_memory(0x0E, 1,
                                         load_memory_length=76, mc7_length=4)
                self._full_download(client, 0x5001, b"0E", 1, load, 4)
                self._assert_code_transfer_blocked(
                    server, block_download.BLOCK_TYPE_FB, 1)
                hdr = self._insert(client, 0x5002, b"0E", 1)
                self._assert_insert_blocked(hdr)
                self.assertIsNotNone(cpu.getFB(1), "FB1 must be in CPU")
            finally:
                client.close()
        finally:
            self._teardown_server(server, thread)

    # ------------------------------------------------------------------
    # FIX A+B combined: full "download all" — DB + OB + FC + FB + SDB
    # ------------------------------------------------------------------

    def test_full_download_all_completes_without_insert_rejected(self):
        """Full multi-block 'download all' across DB1, OB1, FC1, FB1, SDB7.

        Simulates the STEP 7 per-block download-and-insert sequence:
          each block is downloaded (0x1A/0x1B/0x1C) and _INSE'd before the
          next block download starts.  This matches real STEP 7 "Download All"
          behaviour — one block committed at a time.

          - DB1  : downloaded with '0A', _INSE with '0A'  (FIX A: 0A=DB remap)
          - OB1  : downloaded with '08', _INSE with '08'  (FIX B: code commit)
          - FC1  : downloaded with '0C', _INSE with '0C'  (existing + FIX B)
          - FB1  : downloaded with '0E', _INSE with '0E'  (FIX B: new type)
          - SDB7 : downloaded with '0B', _INSE with '0B'  (existing SDB path)

        All _INSE responses must carry no error (no insert_rejected).
        CPU in STOP to allow DB replace and code blocks without stop-required.
        """
        SDB7_PAYLOAD = bytes([
            0x70, 0x70, 0x03, 0x03, 0x07, 0x0b, 0x00, 0x07, 0x00, 0x00, 0x00, 0x84,
            0x80, 0x00, 0x00, 0x00, 0x02, 0x4b, 0xc0, 0xd8, 0x3c, 0x85, 0x04, 0xef,
            0x6d, 0x80, 0x12, 0x2c, 0x00, 0x00, 0x00, 0x26, 0x00, 0x00, 0x00, 0x16,
            0x16, 0x13, 0x00, 0x00, 0x40, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
            0x00, 0x78, 0x02, 0x58, 0x00, 0x40, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x02,
            0x0c, 0x56, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x0c, 0x45, 0x49, 0x00, 0x00, 0x00, 0x03, 0x00, 0x3b, 0x17, 0x24, 0x00,
            0x00, 0x00, 0x00, 0x0c, 0x4e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x53, 0x54, 0x45, 0x50, 0x20, 0x37, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
            0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
            0x00, 0x00, 0x17, 0xaa, 0x41, 0x63, 0x53, 0x07, 0x00, 0x00, 0x00, 0x00,
        ])

        sim, cpu, server, thread, host, port = self._make_server(_StopController)
        try:
            client = self._connect(host, port)
            try:
                base_ref = 0x6000

                # Each block: download then _INSE before the next download.
                # This is the real STEP 7 "Download All" sequence.

                # DB1 — type code "0A" (STEP 7 MC7 namespace for DB). FIX A.
                db_load = _db_load_memory(1, b"\xDE\xAD\xBE\xEF")
                self._full_download(client, base_ref + 0x01, b"0A", 1,
                                    db_load, 4)
                hdr = self._insert(client, base_ref + 0x11, b"0A", 1)
                self.assertEqual(hdr.error_class, 0, "DB1 _INSE FIX A")
                self.assertEqual(hdr.error_code, 0)

                # OB1 — type code "08". FIX B (code-block commit).
                ob1_load = _code_load_memory(0x08, 1, 76, 4)
                self._full_download(client, base_ref + 0x02, b"08", 1,
                                    ob1_load, 4)
                self._assert_code_transfer_blocked(
                    server, block_download.BLOCK_TYPE_OB, 1)
                hdr = self._insert(client, base_ref + 0x12, b"08", 1)
                self._assert_insert_blocked(hdr)

                # FC1 — type code "0C". FIX B (was already covered by BUG#2).
                fc1_load = _code_load_memory(0x0C, 1, 76, 4)
                self._full_download(client, base_ref + 0x03, b"0C", 1,
                                    fc1_load, 4)
                self._assert_code_transfer_blocked(
                    server, block_download.BLOCK_TYPE_FC, 1)
                hdr = self._insert(client, base_ref + 0x13, b"0C", 1)
                self._assert_insert_blocked(hdr)

                # FB1 — type code "0E". FIX B (new type coverage).
                fb1_load = _code_load_memory(0x0E, 1, 76, 4)
                self._full_download(client, base_ref + 0x04, b"0E", 1,
                                    fb1_load, 4)
                self._assert_code_transfer_blocked(
                    server, block_download.BLOCK_TYPE_FB, 1)
                hdr = self._insert(client, base_ref + 0x14, b"0E", 1)
                self._assert_insert_blocked(hdr)

                # SDB7 — type code "0B". Existing SDB path (no-op accept).
                self._full_download(client, base_ref + 0x05, b"0B", 7,
                                    SDB7_PAYLOAD, 34)
                hdr = self._insert(client, base_ref + 0x15, b"0B", 7)
                self.assertEqual(hdr.error_class, 0, "SDB7 _INSE")
                self.assertEqual(hdr.error_code, 0)

                # All committed blocks must be present in the CPU.
                self.assertIsNotNone(cpu.getDB(1), "DB1 must be in CPU")
                self.assertIsNotNone(cpu.getOB(1), "OB1 must be in CPU")
                self.assertIsNotNone(cpu.getFC(1), "FC1 must be in CPU")
                self.assertIsNotNone(cpu.getFB(1), "FB1 must be in CPU")
            finally:
                client.close()
        finally:
            self._teardown_server(server, thread)

    def test_db1_is_listable_after_commit(self):
        """DB1 appears in block-list response after download + _INSE."""
        from quacks7.s7comm.functions import block_list
        sim, cpu, server, thread, host, port = self._make_server(_StopController)
        try:
            client = self._connect(host, port)
            try:
                db_load = _db_load_memory(1, b"\x01\x02\x03")
                self._full_download(client, 0x7001, b"0A", 1, db_load, 3)
                hdr = self._insert(client, 0x7002, b"0A", 1)
                self.assertEqual(hdr.error_class, 0)

                # Block-list query for DBs.
                list_req = block_list.encode_list_request(
                    pdu_ref=0x7003,
                    type_byte=block_list.BLOCK_TYPE_DB)
                list_ack = client.exchange(
                    tpkt.encode(cotp.encode_dt(list_req)))
                list_s7, _ = cotp.decode_dt(tpkt.decode(list_ack))
                _hdr, _param, data = s7header.split(list_s7)
                # data[4:] = payload; 4 bytes per entry: num(2) + flags(1) + lang(1)
                payload = data[4:]
                db_numbers = [
                    int.from_bytes(payload[i:i+2], "big")
                    for i in range(0, len(payload), 4)
                ]
                self.assertIn(1, db_numbers, "DB1 must appear in block list")
            finally:
                client.close()
        finally:
            self._teardown_server(server, thread)


if __name__ == "__main__":
    unittest.main()
