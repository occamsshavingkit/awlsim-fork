# -*- coding: utf-8 -*-
#
# QuackS7 — End-to-end test for STEP 7 / SIMATIC Manager download protocol.
#
# Verifies BUG fixes #1, #2, #3:
#
#   BUG #3: STEP 7 download filenames use MC7 block-type codes ("08"=OB,
#           "0C"=FC, "0E"=FB, "0A"=DB).  Previously "0C" mapped to SDB and
#           was rejected.  Now FC1 with filename "_0C00001P" is accepted.
#
#   BUG #1: When the MC7 disassembler encounters an unknown opcode the
#           Download Ended (0x1C) handler now stages a stub AWL instead of
#           hard-rejecting with D4/0A.  _INSE then activates the stub.
#
#   BUG #2: STEP 7 _INSE/_DELE PI-service block identifiers use MC7 type
#           codes ("08"=OB, "0C"=FC).  Previously "08" was not in the
#           _INSERT_TYPE_MAP and _DELE/_INSE with OB identifiers were
#           rejected as malformed.
#
# The test drives the exact protocol sequence STEP 7 uses:
#   0x1A Request Download  (PG -> PLC, Job)
#   Ack                    (PLC -> PG, Ack-Data)
#   0x1B Download Block    (PLC -> PG, Job)
#   Ack-Data + payload     (PG -> PLC, Ack-Data)
#   0x1C Download Ended    (PLC -> PG, Job)
#   Ack                    (PG -> PLC, Ack-Data, param=0x1C)
#   0x28 PI-service _INSE  (PG -> PLC, Job)
#   Ack                    (PLC -> PG, Ack-Data, no error)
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

from quacks7.s7comm import cotp, s7header, tpkt
from quacks7.s7comm.functions import block_download, plc_control, setup_comm
from quacks7.s7comm.server import S7commServer
from quacks7.tests.s7comm.test_server_integration import _SocketClient


# ---------------------------------------------------------------------------
# Helpers: build load-memory images with STEP 7's raw[4]=0x01 version byte
# ---------------------------------------------------------------------------

def _step7_code_load_memory(block_type_int, block_number,
                            load_memory_length, mc7_length,
                            mc7_bytes=None, interface_bytes=None):
    """Build a synthetic load-memory image shaped like real STEP 7 output.

    Differs from test_step7_download_session._raw_code_payload in that raw[4]
    is 0x01 (as captured from SIMATIC Manager) rather than 0x05.
    """
    if interface_bytes is None:
        interface_length = load_memory_length - 36 - mc7_length - 36
        interface_bytes = bytes(interface_length)
    else:
        interface_length = len(interface_bytes)
        assert load_memory_length == 36 + interface_length + mc7_length + 36
    if mc7_bytes is None:
        # NOP 0 repeated, then BE
        mc7_bytes = (bytes([0x00, 0x00] * ((mc7_length - 2) // 2)
                           + ([0x65, 0x00] if mc7_length >= 2 else [])))
        mc7_bytes = mc7_bytes[:mc7_length].ljust(mc7_length, b"\x65")

    raw = bytearray(load_memory_length)
    raw[0:2] = b"pp"
    raw[2] = 0x01
    raw[3] = 0x01
    raw[4] = 0x01   # STEP 7 version byte (0x01, not 0x05 used in test helpers)
    raw[5] = block_type_int
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_memory_length)
    raw[28:30] = struct.pack(">H", interface_length)
    raw[32:36] = struct.pack(">I", mc7_length)
    suffix_start = 36 + mc7_length
    raw[36:suffix_start] = mc7_bytes[:mc7_length]
    raw[suffix_start:suffix_start + interface_length] = interface_bytes
    return bytes(raw)


def _step7_request_download_pdu(pdu_ref, type_code_ascii, block_number,
                                load_memory_length, mc7_length):
    """Build a 0x1A Request Download PDU using STEP 7's real param shape.

    Filename is "_" + type_code_ascii(2) + number(5) + "P" (9 chars).
    Length section is "1" + load_len(6) + mc7_len(6) (13 chars).
    """
    filename = (b"_" + type_code_ascii
                + ("%05d" % block_number).encode("ascii") + b"P")
    length_section = (
        b"1"
        + ("%06d" % load_memory_length).encode("ascii")
        + ("%06d" % mc7_length).encode("ascii"))
    param = (
        struct.pack(
            ">BBHIB",
            block_download.REQUEST_DOWNLOAD_FUNCTION,
            0x00, 0x0000, 0x00000000, len(filename))
        + filename
        + bytes((len(length_section),))
        + length_section)
    return s7header.encode_job(pdu_ref, len(param), 0) + param


def _step7_download_ended_ack(pdu_ref):
    """Build the 0x1C ACK_DATA that STEP 7 sends to confirm Download Ended."""
    param = bytes((block_download.DOWNLOAD_ENDED_FUNCTION,))
    return s7header.encode_ack_data(pdu_ref, len(param), 0) + param


def _step7_insert_request(pdu_ref, type_code_ascii, block_number,
                          filesystem=b"P"):
    """Build a 0x28 PI-service _INSE request using STEP 7's real format.

    Block identifier: count(1) + 0x00(1) + type_code_ascii(2) +
                      block_number_ascii(5) + filesystem(1)
    Service name: length-prefixed "_INSE".
    """
    block_id = (type_code_ascii
                + ("%05d" % block_number).encode("ascii")
                + filesystem)
    parameter_block = bytes((1, 0x00)) + block_id
    return _plc_control_request(pdu_ref, plc_control.PI_INSERT,
                                parameter_block)


def _step7_delete_request(pdu_ref, type_code_ascii, block_number,
                          filesystem=b"P"):
    """Build a 0x28 PI-service _DELE request using STEP 7's real format."""
    block_id = (type_code_ascii
                + ("%05d" % block_number).encode("ascii")
                + filesystem)
    parameter_block = bytes((1, 0x00)) + block_id
    return _plc_control_request(pdu_ref, plc_control.PI_DELETE,
                                parameter_block)


def _plc_control_request(pdu_ref, tag, parameter_block):
    tag_bytes = tag.encode("ascii")
    param = (
        struct.pack(">B6xBH",
                    plc_control.CONTROL_FUNCTION,
                    plc_control.CONTROL_UNKNOWN_TAIL,
                    len(parameter_block))
        + parameter_block
        + bytes((len(tag_bytes),))
        + tag_bytes)
    return s7header.encode_job(pdu_ref, len(param), 0) + param


def _download_block_ack_data(pdu_ref, payload, parameter_status=0x00):
    param = bytes((block_download.DOWNLOAD_BLOCK_FUNCTION, parameter_status))
    data = struct.pack(">H", len(payload)) + b"\x00\xfb" + payload
    return (s7header.encode_ack_data(pdu_ref, len(param), len(data))
            + param + data)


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
        b"END_FUNCTION\r\n")
    sim.load(parser.getParseTree(), rebuild=True)
    return sim


class _SafeBoundaryController(plc_control.PlcRunController):

    def __init__(self, cpu):
        super(_SafeBoundaryController, self).__init__(cpu=cpu)

    def can_activate_at_scan_boundary(self, targets, cpu):
        return cpu is self.cpu and len(tuple(targets)) >= 1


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
# Test
# ---------------------------------------------------------------------------

class Step7RealDownloadFrameTest(unittest.TestCase):
    """Drive OB1 and FC1 downloads using STEP 7's actual wire format."""

    def setUp(self):
        sim = _initial_sim()
        cpu = sim.getCPU()
        self._controller = _SafeBoundaryController(cpu)
        config = SimpleNamespace(allow_live_block_download=True)
        self._server = S7commServer(
            cpu=cpu, config=config,
            run_controller=self._controller)
        host, port = self._server.listen(host="127.0.0.1", port=0)
        self._thread = _PollThread(sim, self._server)
        self._thread.start()
        self._cpu = cpu
        self._host = host
        self._port = port

    def tearDown(self):
        self._thread.request_stop()
        self._thread.join(timeout=2.0)
        self._server.close()

    def _connect(self):
        client = _SocketClient(self._host, self._port)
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

    def _session(self):
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if len(self._server._connections) == 1:
                return next(iter(
                    self._server._connections.values())).session
            time.sleep(0.01)
        self.fail("no active session")

    def _full_download(self, client, pdu_ref, type_code_ascii, block_number,
                       load_image, mc7_length):
        """Drive 0x1A → 0x1B × N → 0x1C using STEP 7 real frame shapes."""
        # 0x1A Request Download
        req = _step7_request_download_pdu(
            pdu_ref, type_code_ascii, block_number,
            len(load_image), mc7_length)
        client.send_bytes(tpkt.encode(cotp.encode_dt(req)))
        ack_frame, job_frame = client.recv_frames_from_stream(2, max_chunk=5)

        ack_s7, _ = cotp.decode_dt(tpkt.decode(ack_frame))
        ack_hdr, ack_param, _ = s7header.split(ack_s7)
        self.assertEqual(ack_hdr.pdu_ref, pdu_ref)
        self.assertEqual(ack_hdr.error_class, 0)
        self.assertEqual(ack_hdr.error_code, 0)
        self.assertEqual(ack_param,
                         bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))

        # 0x1B Download Block (single chunk)
        job_s7, _ = cotp.decode_dt(tpkt.decode(job_frame))
        job_hdr, job_param, _ = s7header.split(job_s7)
        self.assertEqual(job_hdr.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(job_param[0], block_download.DOWNLOAD_BLOCK_FUNCTION)

        client.send_bytes(tpkt.encode(cotp.encode_dt(
            _download_block_ack_data(job_hdr.pdu_ref, load_image,
                                     parameter_status=0x00))))
        ended_frame = client.recv_frames_from_stream(1)[0]

        # 0x1C Download Ended (server job)
        ended_s7, _ = cotp.decode_dt(tpkt.decode(ended_frame))
        ended_hdr, ended_param, _ = s7header.split(ended_s7)
        self.assertEqual(ended_hdr.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(ended_param[0],
                         block_download.DOWNLOAD_ENDED_FUNCTION)

        # ACK the 0x1C with STEP 7's real ACK_DATA shape (param = b'\x1c')
        client.send_bytes(tpkt.encode(cotp.encode_dt(
            _step7_download_ended_ack(ended_hdr.pdu_ref))))
        time.sleep(0.05)

    def test_ob1_download_with_step7_type_code_08(self):
        """BUG #3: OB1 with STEP 7 filename _0800001P is accepted."""
        client = self._connect()
        try:
            # OB type in MC7 = 0x08 = int(BlockType.OB)
            load = _step7_code_load_memory(
                block_type_int=0x08, block_number=1,
                load_memory_length=212, mc7_length=106)
            self._full_download(client, 0x0800, b"08", 1, load, 106)

            session = self._session()
            # After download, staged activation should be present
            deadline = time.monotonic() + 1.0
            staged = None
            while time.monotonic() < deadline:
                staged = session.pending_activations.get(
                    session.pending_activation_key(
                        block_download.BLOCK_TYPE_OB, 1))
                if staged is not None and session.pending_download is None:
                    break
                time.sleep(0.01)
            self.assertIsNotNone(staged, "OB1 not staged after download")
            self.assertIsNone(session.pending_download)
            self.assertIsNotNone(staged.parse_tree,
                                 "OB1 staged without parse_tree")

            # _INSE with STEP 7's real type code '08' for OB
            insert = _step7_insert_request(0x0A00, b"08", 1)
            insert_ack = client.exchange(tpkt.encode(cotp.encode_dt(insert)))
            insert_s7, _ = cotp.decode_dt(tpkt.decode(insert_ack))
            insert_hdr, _, _ = s7header.split(insert_s7)
            self.assertEqual(insert_hdr.error_class, 0,
                             "OB1 _INSE error class")
            self.assertEqual(insert_hdr.error_code, 0,
                             "OB1 _INSE error code")
            self.assertIsNotNone(self._cpu.getOB(1))
        finally:
            client.close()

    def test_fc1_download_with_step7_type_code_0c(self):
        """BUG #3 + #2: FC1 with STEP 7 filename _0C00001P is accepted
        and _INSE with type code '0C' activates the block."""
        client = self._connect()
        try:
            # FC type in MC7 = 0x0C = int(BlockType.FC)
            load = _step7_code_load_memory(
                block_type_int=0x0C, block_number=1,
                load_memory_length=112, mc7_length=26)
            self._full_download(client, 0x0700, b"0C", 1, load, 26)

            session = self._session()
            deadline = time.monotonic() + 1.0
            staged = None
            while time.monotonic() < deadline:
                staged = session.pending_activations.get(
                    session.pending_activation_key(
                        block_download.BLOCK_TYPE_FC, 1))
                if staged is not None and session.pending_download is None:
                    break
                time.sleep(0.01)
            self.assertIsNotNone(staged, "FC1 not staged after download")
            self.assertIsNone(session.pending_download)
            self.assertIsNotNone(staged.parse_tree,
                                 "FC1 staged without parse_tree")

            # _INSE with STEP 7's real type code '0C' for FC (BUG #2 fix)
            insert = _step7_insert_request(0x0A01, b"0C", 1)
            insert_ack = client.exchange(tpkt.encode(cotp.encode_dt(insert)))
            insert_s7, _ = cotp.decode_dt(tpkt.decode(insert_ack))
            insert_hdr, _, _ = s7header.split(insert_s7)
            self.assertEqual(insert_hdr.error_class, 0,
                             "FC1 _INSE error class")
            self.assertEqual(insert_hdr.error_code, 0,
                             "FC1 _INSE error code")
            self.assertIsNotNone(self._cpu.getFC(1))
        finally:
            client.close()

    def test_ob1_and_fc1_are_listable_after_download_and_insert(self):
        """OB1 and FC1 are loadable/listable after the full download sequence."""
        client = self._connect()
        try:
            ob1_load = _step7_code_load_memory(
                block_type_int=0x08, block_number=1,
                load_memory_length=212, mc7_length=106)
            self._full_download(client, 0x0800, b"08", 1, ob1_load, 106)

            fc1_load = _step7_code_load_memory(
                block_type_int=0x0C, block_number=1,
                load_memory_length=112, mc7_length=26)
            self._full_download(client, 0x0700, b"0C", 1, fc1_load, 26)

            session = self._session()

            # Wait for both activations to be staged
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                ob_key = session.pending_activation_key(
                    block_download.BLOCK_TYPE_OB, 1)
                fc_key = session.pending_activation_key(
                    block_download.BLOCK_TYPE_FC, 1)
                if (session.pending_activations.get(ob_key) is not None
                        and session.pending_activations.get(fc_key) is not None
                        and session.pending_download is None):
                    break
                time.sleep(0.01)
            self.assertIsNotNone(
                session.pending_activations.get(ob_key), "OB1 not staged")
            self.assertIsNotNone(
                session.pending_activations.get(fc_key), "FC1 not staged")

            # _INSE both with STEP 7 type codes
            from quacks7.tests.s7comm.test_server_integration import (
                _SocketClient as SC)
            parameter_block = (
                bytes((2, 0x00))
                + b"08" + b"00001" + b"P"   # OB1
                + b"0C" + b"00001" + b"P")  # FC1
            insert_req = _plc_control_request(
                0x0B00, plc_control.PI_INSERT, parameter_block)
            insert_ack = client.exchange(
                tpkt.encode(cotp.encode_dt(insert_req)))
            insert_s7, _ = cotp.decode_dt(tpkt.decode(insert_ack))
            insert_hdr, _, _ = s7header.split(insert_s7)
            self.assertEqual(insert_hdr.error_class, 0,
                             "joint _INSE error class")
            self.assertEqual(insert_hdr.error_code, 0,
                             "joint _INSE error code")

            # Both blocks must be present in the CPU
            self.assertIsNotNone(self._cpu.getOB(1), "OB1 missing from CPU")
            self.assertIsNotNone(self._cpu.getFC(1), "FC1 missing from CPU")
        finally:
            client.close()

    def test_inse_with_step7_ob_type_code_08_accepted(self):
        """BUG #2: _INSE with PI-service type code '08' (OB, STEP 7 MC7
        namespace) is accepted rather than rejected as malformed."""
        client = self._connect()
        try:
            # Download OB1 first so there is a staged activation to insert
            load = _step7_code_load_memory(
                block_type_int=0x08, block_number=1,
                load_memory_length=212, mc7_length=106)
            self._full_download(client, 0x0800, b"08", 1, load, 106)

            session = self._session()
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                if (session.pending_activations.get(
                        session.pending_activation_key(
                            block_download.BLOCK_TYPE_OB, 1)) is not None
                        and session.pending_download is None):
                    break
                time.sleep(0.01)

            insert = _step7_insert_request(0x0A00, b"08", 1)
            insert_ack = client.exchange(tpkt.encode(cotp.encode_dt(insert)))
            insert_s7, _ = cotp.decode_dt(tpkt.decode(insert_ack))
            insert_hdr, _, _ = s7header.split(insert_s7)
            # Must not be error 0x81/0x04 (insert_malformed / unsupported)
            self.assertEqual(insert_hdr.error_class, 0,
                             "_INSE '08' OB should succeed")
            self.assertEqual(insert_hdr.error_code, 0)
        finally:
            client.close()


    def test_sdb_download_accepted_and_inse_acks_without_error(self):
        """SDB download (filename _0B…) is accepted, accumulated, and the
        _INSE PI-service returns success.

        Protocol sequence verified against pcap step7-plcsim-full-download.pcap
        frames 434-455 (SDB7 single-segment download):
          PG  → CPU : Job  Request Download  _0B00007P  load=132 mc7=34
          CPU → PG  : Ack_Data  (no error)
          CPU → PG  : Job  Download Block  _0B00007P
          PG  → CPU : Ack_Data + 132-byte SDB binary  status=0x00
          CPU → PG  : Job  Download Ended  _0B00007P
          PG  → CPU : Ack_Data (param=0x1c)
          PG  → CPU : Job  PI-Service _INSE(0B00007P)
          CPU → PG  : Ack_Data (no error)
        """
        # 132-byte SDB7 binary from pcap frame 447 (the real captured payload
        # from the reassembled COTP, after the 4-byte data envelope header).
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
        self.assertEqual(len(SDB7_PAYLOAD), 132)

        client = self._connect()
        try:
            # PG → CPU: Request Download for SDB7 (STEP 7 filename _0B00007P).
            # load_memory_length=132 (0x84), mc7_length=34 (0x22) from frame 434.
            req = _step7_request_download_pdu(
                0x0500, b"0B", 7, load_memory_length=132, mc7_length=34)
            client.send_bytes(tpkt.encode(cotp.encode_dt(req)))

            # Expect: CPU Ack_Data (no error) + CPU Download Block Job.
            ack_frame, job_frame = client.recv_frames_from_stream(2, max_chunk=5)

            # Verify Ack_Data for Request Download.
            ack_s7, _ = cotp.decode_dt(tpkt.decode(ack_frame))
            ack_hdr, ack_param, _ = s7header.split(ack_s7)
            self.assertEqual(ack_hdr.pdu_ref, 0x0500,
                             "Request-download ack pdu_ref mismatch")
            self.assertEqual(ack_hdr.error_class, 0,
                             "Request-download ack should have no error")
            self.assertEqual(ack_hdr.error_code, 0)
            self.assertEqual(ack_param,
                             bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))

            # Verify CPU-originated Download Block Job.
            job_s7, _ = cotp.decode_dt(tpkt.decode(job_frame))
            job_hdr, job_param, job_data = s7header.split(job_s7)
            self.assertEqual(job_hdr.msg_type, s7header.S7_TYPE_JOB,
                             "Download Block must be a Job from the CPU")
            self.assertEqual(job_param[0], block_download.DOWNLOAD_BLOCK_FUNCTION,
                             "Download Block function code mismatch")
            self.assertEqual(job_data, b"", "Download Block Job has no data")
            # Filename in the Job param must match the requested block.
            # param layout: func(1) + status(1) + unk16(2) + unk32(4) + len(1) + filename
            self.assertEqual(job_param[1], 0x00, "Download Block status should be 0")
            filename_len = job_param[8]
            filename = bytes(job_param[9:9 + filename_len])
            self.assertEqual(filename, b"_0B00007P",
                             "Download Block Job filename mismatch")

            # PG → CPU: Ack_Data with SDB payload, status=0x00 (single segment).
            ack_data_pdu = _download_block_ack_data(
                job_hdr.pdu_ref, SDB7_PAYLOAD, parameter_status=0x00)
            client.send_bytes(tpkt.encode(cotp.encode_dt(ack_data_pdu)))

            # Expect: CPU Download Ended Job.
            ended_frame = client.recv_frames_from_stream(1)[0]
            ended_s7, _ = cotp.decode_dt(tpkt.decode(ended_frame))
            ended_hdr, ended_param, ended_data = s7header.split(ended_s7)
            self.assertEqual(ended_hdr.msg_type, s7header.S7_TYPE_JOB,
                             "Download Ended must be a Job from the CPU")
            self.assertEqual(ended_param[0], block_download.DOWNLOAD_ENDED_FUNCTION,
                             "Download Ended function code mismatch")
            self.assertEqual(ended_data, b"", "Download Ended Job has no data")
            ended_filename_len = ended_param[8]
            ended_filename = bytes(ended_param[9:9 + ended_filename_len])
            self.assertEqual(ended_filename, b"_0B00007P",
                             "Download Ended Job filename mismatch")

            # PG → CPU: Ack_Data for Download Ended (STEP 7 real format: param=b'\x1c').
            client.send_bytes(tpkt.encode(cotp.encode_dt(
                _step7_download_ended_ack(ended_hdr.pdu_ref))))
            time.sleep(0.05)

            # Verify SDB is staged as a pending activation.
            session = self._session()
            deadline = time.monotonic() + 1.0
            sdb_key = session.pending_activation_key(
                block_download.BLOCK_TYPE_SDB, 7)
            staged = None
            while time.monotonic() < deadline:
                staged = session.pending_activations.get(sdb_key)
                if staged is not None and session.pending_download is None:
                    break
                time.sleep(0.01)
            self.assertIsNotNone(staged, "SDB7 not staged after download")
            self.assertIsNone(session.pending_download)
            self.assertEqual(staged.block_type, block_download.BLOCK_TYPE_SDB)
            self.assertEqual(staged.block_number, 7)
            self.assertEqual(bytes(staged.decoded_data_bytes), SDB7_PAYLOAD)

            # PG → CPU: PI-Service _INSE for SDB7.
            # In STEP 7 _INSE PI-service, SDB uses type code "0B" (same as
            # download filename) in the block identifier (8 bytes: 0B00007P).
            insert = _step7_insert_request(0x0600, b"0B", 7)
            insert_ack = client.exchange(tpkt.encode(cotp.encode_dt(insert)))
            insert_s7, _ = cotp.decode_dt(tpkt.decode(insert_ack))
            insert_hdr, _, _ = s7header.split(insert_s7)
            self.assertEqual(insert_hdr.error_class, 0,
                             "SDB7 _INSE should succeed (no error class)")
            self.assertEqual(insert_hdr.error_code, 0,
                             "SDB7 _INSE should succeed (no error code)")

            # After _INSE, the staged SDB activation is cleared.
            time.sleep(0.02)
            self.assertIsNone(session.pending_activations.get(sdb_key),
                              "SDB activation should be cleared after _INSE")
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
