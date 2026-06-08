# -*- coding: utf-8 -*-
#
# QuackS7 - S7comm code-block transfer gate tests.
#

import hashlib
import struct
import unittest

from quacks7.mc7.model import BlockType
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download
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
                          mc7_length=4, filesystem=b"P"):
    filename = (b"_" + type_code
                + ("%05d" % block_number).encode("ascii") + filesystem)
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


def _download_block_ack_data_pdu(pdu_ref, payload, parameter_status=0x00):
    param = bytes((block_download.DOWNLOAD_BLOCK_FUNCTION, parameter_status))
    data = struct.pack(">H", len(payload)) + b"\x00\xfb" + payload
    return s7header.encode_ack_data(
        pdu_ref, len(param), len(data)) + param + data


def _download_ended_ack_data_pdu(pdu_ref):
    param = bytes((block_download.DOWNLOAD_ENDED_FUNCTION,))
    return s7header.encode_ack_data(pdu_ref, len(param), 0) + param


def _udt_interface_bytes():
    return b"\x01\x03\x00\x08\x00\x0c\x00\x0c\x00\x02\x00\x00"


def _raw_code_payload(block_type, block_number, mc7):
    interface = _udt_interface_bytes() if block_type == BlockType.UDT else b""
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


def _complete_controlled_code_transfer(session, type_code, model_block_type,
                                       block_number, raw, mc7_length):
    req = _request_download_pdu(
        type_code=type_code,
        block_number=block_number,
        load_memory_length=len(raw),
        mc7_length=mc7_length)
    block_download.handle(session, req)
    block_download.encode_download_block_job(session, pdu_ref=0x4300)
    block_download.handle_download_block_ack_data(
        session, _download_block_ack_data_pdu(0x4300, raw))
    block_download.encode_download_ended_job(session, pdu_ref=0x4500)
    return block_download.handle_download_ended_ack_data(
        session, _download_ended_ack_data_pdu(0x4500))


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


class CodeBlockTransferGateTest(unittest.TestCase):

    CODE_BLOCK_CASES = (
        (b"08", block_download.BLOCK_TYPE_OB, BlockType.OB, 1, "pass"),
        (b"0D", block_download.BLOCK_TYPE_FC, BlockType.FC, 2, "pass"),
        (b"0F", block_download.BLOCK_TYPE_FB, BlockType.FB, 3, "pass"),
        (b"11", block_download.BLOCK_TYPE_UDT, BlockType.UDT, 4,
         "not_applicable"),
    )

    def test_completed_code_transfer_records_mc7_frame_validation_evidence(self):
        mc7 = b"\x00\x00\x65\x00"
        raw = _raw_code_payload(BlockType.OB, 1, mc7)
        session = _ready_session()

        resp = _complete_controlled_code_transfer(
            session, b"08", BlockType.OB, 1, raw, len(mc7))

        self.assertIsNone(resp)
        records = _transfer_records(session)
        record = records[-1]
        self.assertEqual(_record_value(record, "boundary"), "finish")
        self.assertEqual(_record_value(record, "completion_status"),
                         "activation_rejected")
        self.assertEqual(_record_value(record, "state"), "guard_blocked")
        self.assertEqual(_record_value(record, "mc7_gate_status"), "pass")
        self.assertEqual(_record_value(record, "activation_gate"), "blocked")
        self.assertIsNotNone(_record_value(record, "frame_ref"))

    def test_rejected_code_transfer_records_failed_mc7_gate_evidence(self):
        mc7 = b"\x00\x00\x65\x00"
        raw = bytearray(_raw_code_payload(BlockType.OB, 7, mc7))
        raw[32:36] = struct.pack(">I", len(mc7) + 1)
        session = _ready_session()

        resp = _complete_controlled_code_transfer(
            session, b"08", BlockType.OB, 7, bytes(raw), len(mc7))

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class,
            block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code,
            block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(session.pending_download)
        self.assertIsNone(session.active_block_transfer)
        self.assertEqual(session.pending_activations, {})

        records = _transfer_records(session)
        record = records[-1]
        self.assertEqual(_record_value(record, "boundary"), "finish")
        self.assertEqual(_record_value(record, "status"), "rejected")
        self.assertEqual(
            _record_value(record, "completion_status"),
            "activation_rejected")
        self.assertEqual(_record_value(record, "mc7_gate_status"), "fail")
        self.assertEqual(_record_value(record, "activation_gate"), "blocked")
        self.assertEqual(_record_value(record, "observed_length"), len(raw))
        self.assertEqual(
            _record_value(record, "payload_sha256"),
            hashlib.sha256(bytes(raw)).hexdigest())
        public = record.to_public_dict()
        for field in (
                "arrived_bytes", "body", "chunk", "chunks", "data",
                "decoded_data_bytes", "interface_bytes", "mc7_bytes",
                "payload", "payload_bytes", "raw_bytes", "raw_payload"):
            self.assertNotIn(field, public)

    def test_controlled_code_transfer_records_gate_without_activation(self):
        for (type_code, transfer_block_type, model_block_type,
             block_number, expected_gate_status) in self.CODE_BLOCK_CASES:
            with self.subTest(type_code=type_code):
                mc7 = (
                    b""
                    if model_block_type == BlockType.UDT
                    else b"\x00\x00\x65\x00")
                raw = _raw_code_payload(
                    model_block_type, block_number, mc7)
                session = _ready_session()

                resp = _complete_controlled_code_transfer(
                    session, type_code, model_block_type,
                    block_number, raw, len(mc7))

                self.assertIsNone(resp)
                self.assertIsNone(session.pending_download)
                self.assertEqual(session.pending_activations, {})
                records = _transfer_records(session)
                finish_records = [
                    record for record in records
                    if _record_value(record, "boundary") == "finish"
                ]
                self.assertEqual(len(finish_records), 1)
                record = finish_records[0]
                self.assertEqual(_record_value(record, "direction"), "download")
                self.assertEqual(_record_value(record, "state"), "guard_blocked")
                self.assertEqual(
                    _record_value(record, "filename"),
                    b"_" + type_code
                    + ("%05d" % block_number).encode("ascii") + b"P")
                self.assertEqual(
                    _record_value(record, "block_type"), transfer_block_type)
                self.assertEqual(
                    _record_value(record, "block_number"), block_number)
                self.assertEqual(_record_value(record, "destination"), b"P")
                self.assertEqual(
                    _record_value(record, "reported_length"), len(raw))
                self.assertEqual(
                    _record_value(record, "observed_length"), len(raw))
                self.assertEqual(
                    _record_value(record, "completion_status"),
                    "activation_rejected")
                self.assertEqual(
                    _record_value(record, "mc7_gate_status"),
                    expected_gate_status)
                self.assertIsNotNone(_record_value(record, "frame_ref"))

                chunk_sequence = _record_value(record, "chunk_sequence")
                self.assertEqual(len(chunk_sequence), 1)
                chunk = chunk_sequence[0]
                self.assertEqual(_record_value(chunk, "offset"), 0)
                self.assertEqual(_record_value(chunk, "length"), len(raw))
                self.assertEqual(
                    _record_value(chunk, "sha256"),
                    hashlib.sha256(raw).hexdigest())

    def test_default_server_rejects_code_request_and_records_gate_evidence(self):
        for (type_code, transfer_block_type, _model_block_type,
             block_number, _expected_gate_status) in self.CODE_BLOCK_CASES:
            with self.subTest(type_code=type_code):
                server = S7commServer()
                session = _ready_session()

                resp = server._dispatch_s7(
                    session,
                    _request_download_pdu(
                        type_code=type_code,
                        block_number=block_number))

                header, param, data = s7header.split(resp)
                self.assertEqual(
                    header.error_class, block_download.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    header.error_code,
                    block_download.S7_ERROR_CODE_UNSUPPORTED)
                self.assertEqual(param, b"")
                self.assertEqual(data, b"")
                self.assertIsNone(session.pending_download)
                self.assertEqual(session.pending_activations, {})

                records = _transfer_records(session)
                self.assertEqual(len(records), 1)
                record = records[0]
                self.assertEqual(_record_value(record, "direction"), "download")
                self.assertEqual(_record_value(record, "state"), "guard_blocked")
                self.assertEqual(
                    _record_value(record, "block_type"), transfer_block_type)
                self.assertEqual(
                    _record_value(record, "block_number"), block_number)
                self.assertEqual(
                    _record_value(record, "completion_status"),
                    "request_rejected")
                self.assertEqual(
                    _record_value(record, "mc7_gate_status"), "not_evaluated")
                self.assertIsNone(_record_value(record, "frame_ref"))
                self.assertEqual(_record_value(record, "chunk_sequence"), ())


if __name__ == "__main__":
    unittest.main()
