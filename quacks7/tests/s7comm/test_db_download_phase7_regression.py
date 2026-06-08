# -*- coding: utf-8 -*-
#
# QuackS7 -- Phase 7 DB-only S7comm download regression tests.
#

import struct
import unittest
from unittest.mock import patch

from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download
from quacks7.s7comm.session import S7Session


def _ready_session():
    session = S7Session(peer_address=("127.0.0.1", 12000))
    session.on_cotp_connected(
        local_ref=0x0100, remote_ref=1,
        local_tsap=b"\x01\x02", remote_tsap=b"\x01\x00")
    session.on_setup_comm(
        pdu_size=240, max_amq_calling=1, max_amq_called=1)
    return session


def _request_download_pdu(pdu_ref=0x2600, type_code=b"0A",
                          block_number=7, destination=b"P",
                          load_memory_length=88, mc7_length=2,
                          length_prefix=b"1"):
    filename = (
        b"_" + type_code
        + ("%05d" % block_number).encode("ascii")
        + destination)
    length_part = (
        length_prefix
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


def _raw_db_payload(load_memory_length=88, mc7_length=2, block_number=7,
                    data=None):
    if data is None:
        data = bytes((0xA5, 0x5A))[:mc7_length].ljust(mc7_length, b"\x00")
    interface = (
        b"\x5a\x00\x05\xe7\x03\x05\x00\x01"
        b"\x00\x11\x04\x01\x02\x0c")
    raw = bytearray(load_memory_length)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = 0x0A
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_memory_length)
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", mc7_length)
    data_start = 36 + len(interface)
    raw[36:data_start] = interface
    raw[data_start:data_start + len(data)] = data
    return bytes(raw)


class _MergedEvidenceRecord(object):

    def __init__(self, parent, child):
        self.parent = parent
        self.child = child


def _optional(record, names):
    for item in (getattr(record, "child", None), record,
                 getattr(record, "parent", None)):
        if item is None:
            continue
        for name in names:
            if isinstance(item, dict) and name in item:
                return item[name]
            if hasattr(item, name):
                return getattr(item, name)
    return None


def _required(record, names):
    value = _optional(record, names)
    if value is None:
        raise AssertionError(
            "transfer evidence record lacks %s: %r"
            % ("/".join(names), record))
    return value


def _as_text(value):
    if isinstance(value, bytes):
        return value.decode("ascii")
    return value


class DbDownloadPhase7RegressionTest(unittest.TestCase):

    def _transfer_records(self, session):
        accessors = (
            "get_transfer_evidence_records",
            "transfer_gate_evidence_records",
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
            if records:
                return list(records)
        self.fail(
            "S7Session must expose Phase 7 transfer gate evidence records")

    def _boundary_records(self, session):
        records = []
        for record in self._transfer_records(session):
            children = None
            for name in ("boundaries", "boundary_records", "events"):
                children = _optional(record, (name,))
                if children:
                    break
            if children:
                records.extend(
                    _MergedEvidenceRecord(record, child)
                    for child in children)
            else:
                records.append(record)
        return records

    def _find_boundary(self, session, boundary, filename, observed_length):
        for record in self._boundary_records(session):
            record_boundary = _optional(
                record, ("boundary", "event", "stage", "kind"))
            record_filename = _optional(record, ("filename",))
            record_observed = _optional(
                record,
                ("observed_length", "observed_load_memory_length",
                 "arrived_length"))
            if (_as_text(record_boundary) == boundary
                    and _as_text(record_filename) == _as_text(filename)
                    and record_observed == observed_length):
                return record
        self.fail(
            "missing %s boundary for %r observed_length=%d"
            % (boundary, filename, observed_length))

    def _assert_identity(self, record, filename, block_type, block_number,
                         destination, reported_length, observed_length):
        self.assertEqual(
            _as_text(_required(record, ("direction",))), "download")
        self.assertEqual(
            _as_text(_required(record, ("filename",))), _as_text(filename))
        self.assertEqual(
            _required(record, ("block_type",)), block_type)
        self.assertEqual(
            _required(record, ("block_number",)), block_number)
        self.assertEqual(
            _as_text(_required(record, ("destination", "filesystem"))),
            _as_text(destination))
        self.assertEqual(
            _required(
                record,
                ("reported_length", "expected_load_memory_length")),
            reported_length)
        self.assertEqual(
            _required(
                record,
                ("observed_length", "observed_load_memory_length",
                 "arrived_length")),
            observed_length)

    def _assert_db_only_gate(self, record):
        self.assertIn(
            _as_text(_required(
                record,
                ("db_download_path", "phase7_path",
                 "transfer_gate_status", "mc7_gate_status"))),
            ("db_only", "phase7_db_only"))
        self.assertIn(
            _as_text(_required(
                record,
                ("code_activation_gate", "activation_gate_status",
                 "mc7_code_gate_status", "activation_gate"))),
            ("not_applicable", "not_routed", "bypassed"))

    def test_db_and_sdb_request_records_request_boundary(self):
        cases = (
            (b"0A", block_download.BLOCK_TYPE_DB, 7, b"A",
             b"_0A00007A"),
            (b"0B", block_download.BLOCK_TYPE_SDB, 8, b"B",
             b"_0B00008B"),
        )
        for type_code, expected_type, block_number, destination, filename in (
                cases):
            with self.subTest(type_code=type_code):
                session = _ready_session()
                req = _request_download_pdu(
                    type_code=type_code,
                    block_number=block_number,
                    destination=destination,
                    load_memory_length=64,
                    mc7_length=4)

                resp = block_download.handle(session, req)

                header, param, data = s7header.split(resp)
                self.assertEqual(header.error_class, 0)
                self.assertEqual(header.error_code, 0)
                self.assertEqual(
                    param, bytes((block_download.REQUEST_DOWNLOAD_FUNCTION,)))
                self.assertEqual(data, b"")
                self.assertIsNotNone(session.pending_download)

                record = self._find_boundary(
                    session, "request", filename, observed_length=0)
                self._assert_identity(
                    record, filename, expected_type, block_number,
                    destination, reported_length=64, observed_length=0)
                self._assert_db_only_gate(record)

    def test_db_chunk_records_observed_length_without_code_gate(self):
        session = _ready_session()
        filename = b"_0A00007P"
        req = _request_download_pdu(
            type_code=b"0A",
            block_number=7,
            load_memory_length=8,
            mc7_length=2)
        block_download.handle(session, req)
        block_download.encode_download_block_job(session, pdu_ref=0x4300)

        with patch.object(
                block_download, "validate_live_code_load_memory") as gate:
            resp = block_download.handle_download_block_ack_data(
                session,
                _download_block_ack_data_pdu(
                    0x4300, b"ABC", parameter_status=0x01))

        self.assertIsNone(resp)
        gate.assert_not_called()
        record = self._find_boundary(
            session, "chunk", filename, observed_length=3)
        self._assert_identity(
            record, filename, block_download.BLOCK_TYPE_DB, 7, b"P",
            reported_length=8, observed_length=3)
        self._assert_db_only_gate(record)

    def test_db_completion_records_finish_boundary_outside_code_gate(self):
        session = _ready_session()
        raw = _raw_db_payload()
        filename = b"_0A00007P"
        req = _request_download_pdu(
            type_code=b"0A",
            block_number=7,
            load_memory_length=len(raw),
            mc7_length=2)
        block_download.handle(session, req)
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session, _download_block_ack_data_pdu(0x4300, raw))
        block_download.encode_download_ended_job(session, pdu_ref=0x4500)

        with patch.object(
                block_download, "validate_live_code_load_memory") as gate:
            resp = block_download.handle_download_ended_ack_data(
                session, _download_ended_ack_data_pdu(0x4500))

        self.assertIsNone(resp)
        gate.assert_not_called()
        self.assertIsNone(session.pending_download)
        staged = session.pending_activations[
            session.pending_activation_key(
                block_download.BLOCK_TYPE_DB, 7)]
        self.assertIsNone(staged.parsed_block)
        self.assertIsNone(staged.awl_text)
        self.assertIsNone(staged.parse_tree)

        record = self._find_boundary(
            session, "finish", filename, observed_length=len(raw))
        self._assert_identity(
            record, filename, block_download.BLOCK_TYPE_DB, 7, b"P",
            reported_length=len(raw), observed_length=len(raw))
        self._assert_db_only_gate(record)


if __name__ == "__main__":
    unittest.main()
