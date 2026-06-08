# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for live code-block Request Download (S7 function 0x1A).
#

import os
import struct
import tempfile
import unittest
from unittest.mock import patch

from awlsim.awlcompiler.tokenizer import AwlParser
from awlsim.common.sources import AwlSource
from awlsim.core.main import AwlSim

from quacks7.mc7 import pipeline
from quacks7.mc7.model import BlockType
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download, block_list
from quacks7.s7comm.server import S7commServer
from quacks7.s7comm.session import S7Session


def _ready_session():
    session = S7Session(peer_address=("127.0.0.1", 12000))
    session.on_cotp_connected(
        local_ref=0x0100, remote_ref=1,
        local_tsap=b"\x01\x02", remote_tsap=b"\x01\x00")
    session.on_setup_comm(
        pdu_size=240, max_amq_calling=1, max_amq_called=1)
    return session


def _request_download_pdu(pdu_ref=0x2600, type_code=b"08",
                          block_number=1, load_memory_length=76,
                          mc7_length=4, length_prefix=b"1"):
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
    return s7header.encode_job(pdu_ref, len(param), 0) + param


def _download_block_type_for_ascii(type_code):
    return {
        b"08": block_download.BLOCK_TYPE_OB,
        b"0D": block_download.BLOCK_TYPE_FC,
        b"0F": block_download.BLOCK_TYPE_FB,
        b"11": block_download.BLOCK_TYPE_UDT,
    }[type_code]


def _download_block_ack_data_pdu(pdu_ref, payload, parameter_status=0x00):
    param = bytes((block_download.DOWNLOAD_BLOCK_FUNCTION, parameter_status))
    data = struct.pack(">H", len(payload)) + b"\x00\xfb" + payload
    return s7header.encode_ack_data(
        pdu_ref, len(param), len(data)) + param + data


def _download_ended_ack_data_pdu(pdu_ref):
    param = bytes((block_download.DOWNLOAD_ENDED_FUNCTION,))
    return s7header.encode_ack_data(pdu_ref, len(param), 0) + param


def _code_interface_bytes():
    return b""


def _udt_interface_bytes():
    # SSB: version=1, three section directory entries, one BYTE variable.
    return b"\x01\x03\x00\x08\x00\x0c\x00\x0c\x00\x02\x00\x00"


def _raw_code_payload(block_type, block_number=1, mc7=b"\x00\x00\x65\x00",
                      interface=None, load_memory_length=None):
    if interface is None:
        interface = _udt_interface_bytes() if block_type == BlockType.UDT else (
            _code_interface_bytes())
    if load_memory_length is None:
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


def _complete_download(session, req, raw, validation_cpu=None):
    block_download.handle(session, req)
    block_download.encode_download_block_job(session, pdu_ref=0x4300)
    block_download.handle_download_block_ack_data(
        session, _download_block_ack_data_pdu(0x4300, raw))
    block_download.encode_download_ended_job(session, pdu_ref=0x4500)
    return block_download.handle_download_ended_ack_data(
        session, _download_ended_ack_data_pdu(0x4500),
        validation_cpu=validation_cpu)


def _record_value(record, field):
    if isinstance(record, dict):
        return record[field]
    return getattr(record, field)


def _transfer_records(session):
    accessors = (
        "get_transfer_evidence_records",
        "transfer_evidence_records",
        "s7comm_transfer_evidence",
        "block_transfer_evidence",
        "block_transfer_records",
    )
    for accessor in accessors:
        if not hasattr(session, accessor):
            continue
        records = getattr(session, accessor)
        if callable(records):
            records = records()
        return list(records)
    raise AssertionError(
        "S7Session must expose S7comm Block Transfer evidence records")


def _finish_record(session):
    records = [
        record for record in _transfer_records(session)
        if _record_value(record, "boundary") == "finish"
    ]
    if len(records) != 1:
        raise AssertionError("expected exactly one finish record")
    return records[0]


def _assert_activation_rejected(testcase, session, block_type, block_number,
                                observed_length=None, mc7_length=None,
                                mc7_gate_status="pass"):
    testcase.assertEqual(session.pending_activations, {})
    record = _finish_record(session)
    testcase.assertEqual(_record_value(record, "state"), "guard_blocked")
    testcase.assertEqual(
        _record_value(record, "completion_status"), "activation_rejected")
    testcase.assertEqual(
        _record_value(record, "mc7_gate_status"), mc7_gate_status)
    testcase.assertEqual(_record_value(record, "activation_gate"), "blocked")
    testcase.assertEqual(_record_value(record, "block_type"), block_type)
    testcase.assertEqual(_record_value(record, "block_number"), block_number)
    testcase.assertIsNotNone(_record_value(record, "frame_ref"))
    if observed_length is not None:
        testcase.assertEqual(
            _record_value(record, "observed_length"), observed_length)
    if mc7_length is not None:
        testcase.assertIn(
            ":mc7=%d:" % mc7_length,
            _record_value(record, "frame_ref"))
    return record


def _cpu_with_fc1():
    awl = (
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
        "END_FUNCTION\r\n")
    parser = AwlParser()
    parser.parseData(awl.encode(AwlSource.ENCODING))
    sim = AwlSim()
    sim.reset()
    sim.load(parser.getParseTree(), rebuild=True)
    return sim.getCPU()


def _cpu_with_fb41():
    awl = (
        "FUNCTION_BLOCK FB 41\r\n"
        "BEGIN\r\n"
        "    NOP 0\r\n"
        "END_FUNCTION_BLOCK\r\n")
    parser = AwlParser()
    parser.parseData(awl.encode(AwlSource.ENCODING))
    sim = AwlSim()
    sim.reset()
    sim.load(parser.getParseTree(), rebuild=True)
    return sim.getCPU()


class CodeRequestDownloadTest(unittest.TestCase):

    def test_udt_request_uses_block_list_ascii_type_map(self):
        self.assertEqual(
            block_list.ASCII_TYPE_MAP[b"11"], block_download.BLOCK_TYPE_UDT)
        self.assertEqual(
            block_list.TYPE_ASCII_MAP[block_download.BLOCK_TYPE_UDT], b"11")

    def test_gated_code_requests_accept_ob_fc_fb_udt_identifiers(self):
        cases = [
            (b"08", block_download.BLOCK_TYPE_OB, 1),
            (b"0D", block_download.BLOCK_TYPE_FC, 2),
            (b"0F", block_download.BLOCK_TYPE_FB, 3),
            (b"11", block_download.BLOCK_TYPE_UDT, 4),
        ]
        for type_code, expected_block_type, block_number in cases:
            with self.subTest(type_code=type_code):
                session = _ready_session()
                req = _request_download_pdu(
                    type_code=type_code, block_number=block_number)

                resp = block_download.handle(session, req)

                header, param, data = s7header.split(resp)
                self.assertEqual(header.error_class, 0)
                self.assertEqual(header.error_code, 0)
                self.assertEqual(
                    param, bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
                self.assertEqual(data, b"")
                self.assertEqual(
                    session.pending_download.block_type, expected_block_type)
                self.assertEqual(
                    session.pending_download.block_number, block_number)

    def test_system_and_unsupported_types_reject_before_allocation(self):
        # "0C"/"0E" now map to FC/FB (supported) per BUG #3 fix.
        # "10"=SFB and unknown codes remain unsupported.
        for type_code in (b"10", b"ZZ"):
            with self.subTest(type_code=type_code):
                session = _ready_session()

                resp = block_download.handle(
                    session, _request_download_pdu(type_code=type_code))

                header, param, data = s7header.split(resp)
                self.assertEqual(
                    header.error_class, block_download.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    header.error_code, block_download.S7_ERROR_CODE_UNSUPPORTED)
                self.assertEqual(param, b"")
                self.assertEqual(data, b"")
                self.assertIsNone(session.pending_download)

    def test_server_default_gate_rejects_code_request_before_handler(self):
        server = S7commServer()
        session = _ready_session()
        req = _request_download_pdu(type_code=b"08")

        resp = server._dispatch_s7(session, req)

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_APP)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_UNSUPPORTED)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)
        self.assertEqual(session.pending_activations, {})
        records = _transfer_records(session)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(_record_value(record, "boundary"), "request")
        self.assertEqual(_record_value(record, "status"), "rejected")
        self.assertEqual(_record_value(record, "state"), "guard_blocked")
        self.assertEqual(
            _record_value(record, "completion_status"), "request_rejected")
        self.assertEqual(
            _record_value(record, "mc7_gate_status"), "not_evaluated")
        self.assertEqual(_record_value(record, "activation_gate"), "blocked")


class CodeDownloadEndedValidationTest(unittest.TestCase):

    def test_code_download_ended_stages_validated_ob_fc_fb_udt_artifact(self):
        cases = [
            (b"08", BlockType.OB, 1),
            (b"0D", BlockType.FC, 2),
            (b"0F", BlockType.FB, 3),
            (b"11", BlockType.UDT, 4),
        ]
        for type_code, model_block_type, block_number in cases:
            with self.subTest(type_code=type_code):
                raw = _raw_code_payload(
                    model_block_type, block_number=block_number,
                    mc7=(b"" if model_block_type == BlockType.UDT
                         else b"\x00\x00\x65\x00"))
                req = _request_download_pdu(
                    type_code=type_code, block_number=block_number,
                    load_memory_length=len(raw),
                    mc7_length=(0 if model_block_type == BlockType.UDT else 4))
                session = _ready_session()

                resp = _complete_download(session, req, raw)

                self.assertIsNone(resp)
                self.assertIsNone(session.pending_download)
                _assert_activation_rejected(
                    self,
                    session,
                    _download_block_type_for_ascii(type_code),
                    block_number,
                    observed_length=len(raw),
                    mc7_length=(
                        0 if model_block_type == BlockType.UDT else 4),
                    mc7_gate_status=(
                        "not_applicable"
                        if model_block_type == BlockType.UDT else "pass"))

    def test_code_download_ended_rejects_identity_mismatch_and_cleans_state(self):
        session = _ready_session()
        raw = _raw_code_payload(BlockType.OB, block_number=2)
        req = _request_download_pdu(
            type_code=b"08", block_number=1,
            load_memory_length=len(raw), mc7_length=4)

        resp = _complete_download(session, req, raw)

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)

    def test_code_download_ended_stubs_unknown_mc7_via_framing_fallback(self):
        # BUG #1 fix: unknown MC7 opcodes now trigger a stub-AWL fallback
        # rather than a hard rejection. T113 keeps the validation path but
        # blocks live activation.
        session = _ready_session()
        raw = _raw_code_payload(BlockType.OB, mc7=b"\xff\xff")
        req = _request_download_pdu(
            type_code=b"08", load_memory_length=len(raw), mc7_length=2)

        resp = _complete_download(session, req, raw)

        self.assertIsNone(resp)
        self.assertIsNone(session.pending_download)
        _assert_activation_rejected(
            self, session, block_download.BLOCK_TYPE_OB, 1,
            observed_length=len(raw), mc7_length=2)

    def test_code_download_ended_uses_existing_cpu_context_for_calls(self):
        cpu = _cpu_with_fc1()
        server = S7commServer(cpu=cpu)
        session = _ready_session()
        raw = _raw_code_payload(
            BlockType.OB, block_number=2, mc7=b"\x7f\xf8\x00\x01")
        req = _request_download_pdu(
            type_code=b"08", block_number=2,
            load_memory_length=len(raw), mc7_length=4)

        block_download.handle(session, req)
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, raw))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)
        resp = server._dispatch_s7(
            session, _download_ended_ack_data_pdu(0x4500))

        self.assertIsNone(resp)
        self.assertIsNone(session.pending_download)
        _assert_activation_rejected(
            self, session, block_download.BLOCK_TYPE_OB, 2,
            observed_length=len(raw), mc7_length=4)
        self.assertIsNotNone(cpu.getOB(1))
        self.assertIsNone(cpu.getOB(2))

    def test_fast_capture_stages_stub_and_writes_raw_without_validation(self):
        session = _ready_session()
        raw = _raw_code_payload(
            BlockType.FC, block_number=7, mc7=b"\x00\x00\x65\x00")
        req = _request_download_pdu(
            type_code=b"0D", block_number=7,
            load_memory_length=len(raw), mc7_length=4)

        with tempfile.TemporaryDirectory() as capture_dir, \
                patch.dict(os.environ, {
                    "AWLSIM_DOWNLOAD_FAST_CAPTURE": "1",
                    "AWLSIM_DOWNLOAD_FAST_CAPTURE_DIR": capture_dir,
                }), \
                patch.object(
                    block_download, "validate_live_code_load_memory",
                    side_effect=AssertionError(
                        "fast capture must not validate live code")) \
                as validate_live_code:
            with self.assertLogs(
                    "quacks7.s7comm.functions.block_download",
                    level="WARNING") as logs:
                resp = _complete_download(session, req, raw)

            self.assertFalse(validate_live_code.called)
            self.assertIsNone(resp)
            self.assertIsNone(session.pending_download)
            capture_files = os.listdir(capture_dir)
            self.assertEqual(len(capture_files), 1)
            capture_path = os.path.join(capture_dir, capture_files[0])
            with open(capture_path, "rb") as capture_file:
                self.assertEqual(capture_file.read(), raw)

        _assert_activation_rejected(
            self, session, block_download.BLOCK_TYPE_FC, 7,
            observed_length=len(raw), mc7_length=4,
            mc7_gate_status="fail")
        self.assertTrue(any(
            "captured real MC7" in line
            and "real MC7 NOT executed" in line
            for line in logs.output))

    def test_code_download_ended_accepts_missing_sfb_call_dependency(self):
        session = _ready_session()
        raw = _raw_code_payload(
            BlockType.FC, block_number=99,
            mc7=b"\xff\xbf\x00\x63\x65\x00")
        req = _request_download_pdu(
            type_code=b"0D", block_number=99,
            load_memory_length=len(raw), mc7_length=6)

        resp = _complete_download(session, req, raw)

        self.assertIsNone(resp)
        self.assertIsNone(session.pending_download)
        _assert_activation_rejected(
            self, session, block_download.BLOCK_TYPE_FC, 99,
            observed_length=len(raw), mc7_length=6)

    def test_code_download_ended_accepts_mixed_deferred_call_and_db_reference(self):
        session = _ready_session()
        raw = _raw_code_payload(
            BlockType.FC, block_number=99,
            mc7=(
                b"\xff\xb8\x00\x29"
                b"\x7f\x00\x00\x63"
                b"\x41\x40\x00\x00"
                b"\x65\x00"))
        req = _request_download_pdu(
            type_code=b"0D", block_number=99,
            load_memory_length=len(raw), mc7_length=14)

        resp = _complete_download(session, req, raw)

        self.assertIsNone(resp)
        self.assertIsNone(session.pending_download)
        _assert_activation_rejected(
            self, session, block_download.BLOCK_TYPE_FC, 99,
            observed_length=len(raw), mc7_length=14)

    def test_code_download_ended_accepts_deferred_fb_call_missing_instance_db(self):
        session = _ready_session()
        raw = _raw_code_payload(
            BlockType.FC, block_number=99,
            mc7=b"\xff\xf1\x00\x29\x00\x63\x65\x00")
        req = _request_download_pdu(
            type_code=b"0D", block_number=99,
            load_memory_length=len(raw), mc7_length=8)

        resp = _complete_download(session, req, raw)

        self.assertIsNone(resp)
        self.assertIsNone(session.pending_download)
        _assert_activation_rejected(
            self, session, block_download.BLOCK_TYPE_FC, 99,
            observed_length=len(raw), mc7_length=8)

    def test_code_download_ended_accepts_call_fb_without_instance_db(self):
        session = _ready_session()
        raw = _raw_code_payload(
            BlockType.FC, block_number=99,
            mc7=b"\xff\xb8\x00\x29\x65\x00")
        req = _request_download_pdu(
            type_code=b"0D", block_number=99,
            load_memory_length=len(raw), mc7_length=6)

        resp = _complete_download(
            session, req, raw, validation_cpu=_cpu_with_fb41())

        self.assertIsNone(resp)
        self.assertIsNone(session.pending_download)
        _assert_activation_rejected(
            self, session, block_download.BLOCK_TYPE_FC, 99,
            observed_length=len(raw), mc7_length=6)

    def test_code_download_validation_does_not_share_live_blocks(self):
        cpu = _cpu_with_fc1()
        cpu.specs.setNrLocalbytes(128)
        cpu.reallocate()
        live_ob1 = cpu.getOB(1)
        live_fc1 = cpu.getFC(1)
        live_ob1_lstack = live_ob1.lstack
        live_ob1_lstack_max_alloc_bits = live_ob1_lstack.maxAllocBits
        observed = []
        original_awlsim = pipeline.AwlSim

        class CapturingAwlSim(original_awlsim):
            def load(self, parse_tree, rebuild=False, sourceManager=None):
                shadow_cpu = self.getCPU()
                shadow_ob1 = shadow_cpu.getOB(1)
                shadow_fc1 = shadow_cpu.getFC(1)
                observed.append((shadow_ob1, shadow_fc1, shadow_ob1.lstack))
                return original_awlsim.load(
                    self, parse_tree, rebuild=rebuild,
                    sourceManager=sourceManager)

        pipeline.AwlSim = CapturingAwlSim
        try:
            server = S7commServer(cpu=cpu)
            session = _ready_session()
            raw = _raw_code_payload(
                BlockType.OB, block_number=2, mc7=b"\x7f\xf8\x00\x01")
            req = _request_download_pdu(
                type_code=b"08", block_number=2,
                load_memory_length=len(raw), mc7_length=4)

            block_download.handle(session, req)
            block_download.encode_download_block_job(session, pdu_ref=0x4300)
            block_download.handle_download_block_ack_data(
                session, _download_block_ack_data_pdu(0x4300, raw))
            block_download.encode_download_ended_job(session, pdu_ref=0x4500)
            resp = server._dispatch_s7(
                session, _download_ended_ack_data_pdu(0x4500))
        finally:
            pipeline.AwlSim = original_awlsim

        self.assertIsNone(resp)
        self.assertEqual(len(observed), 1)
        shadow_ob1, shadow_fc1, shadow_ob1_lstack = observed[0]
        self.assertIsNotNone(shadow_ob1)
        self.assertIsNotNone(shadow_fc1)
        self.assertIsNot(shadow_ob1, live_ob1)
        self.assertIsNot(shadow_fc1, live_fc1)
        self.assertIsNot(shadow_ob1_lstack, live_ob1_lstack)
        self.assertIsNone(session.pending_download)
        _assert_activation_rejected(
            self, session, block_download.BLOCK_TYPE_OB, 2,
            observed_length=len(raw), mc7_length=4)
        self.assertIs(cpu.getOB(1), live_ob1)
        self.assertIs(cpu.getFC(1), live_fc1)
        self.assertIs(live_ob1.lstack, live_ob1_lstack)
        self.assertEqual(
            live_ob1.lstack.maxAllocBits, live_ob1_lstack_max_alloc_bits)
        self.assertIsNone(cpu.getOB(2))

    def test_code_download_ended_rejects_udt_with_nonzero_body(self):
        session = _ready_session()
        raw = _raw_code_payload(BlockType.UDT, block_number=4, mc7=b"\x01")
        req = _request_download_pdu(
            type_code=b"11", block_number=4,
            load_memory_length=len(raw), mc7_length=1)

        resp = _complete_download(session, req, raw)

        header, _param, _data = s7header.split(resp)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertIsNone(session.pending_download)


if __name__ == "__main__":
    unittest.main()
