# -*- coding: utf-8 -*-
#
# QuackS7 -- S7comm block-transfer failure evidence tests.
#

import struct
import unittest

from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download
from quacks7.s7comm.session import S7Session


def _request_download_pdu(pdu_ref=0x2600, type_code=b"0A",
                          block_number=999, load_memory_length=88,
                          mc7_length=2, length_prefix=b"1"):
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


def _download_block_ack_data_pdu(pdu_ref, payload, parameter_status=0x00,
                                 declared_payload_length=None):
    if declared_payload_length is None:
        declared_payload_length = len(payload)
    param = bytes((block_download.DOWNLOAD_BLOCK_FUNCTION,
                   parameter_status))
    data = struct.pack(">H", declared_payload_length) + b"\x00\xfb" + payload
    header = s7header.encode_ack_data(pdu_ref, len(param), len(data))
    return header + param + data


def _download_ended_ack_data_pdu(pdu_ref):
    param = bytes((block_download.DOWNLOAD_ENDED_FUNCTION,))
    header = s7header.encode_ack_data(pdu_ref, len(param), 0)
    return header + param


def _ready_session():
    session = S7Session(peer_address=("127.0.0.1", 12000))
    session.on_cotp_connected(
        local_ref=0x0100, remote_ref=1,
        local_tsap=b"\x01\x02", remote_tsap=b"\x01\x00")
    session.on_setup_comm(
        pdu_size=240, max_amq_calling=1, max_amq_called=1)
    return session


def _field(record, name, default=None):
    if isinstance(record, dict):
        return record.get(name, default)
    return getattr(record, name, default)


def _record_diagnostic(record):
    nested_names = ("category", "diagnostic", "classification")
    for name in (
            "diagnostic",
            "failure_category",
            "category",
            "diagnostic_category",
            "classification",
            "failure_classification",
            "transfer_classification",
            "transfer_failure_category",
            "reason"):
        diagnostic = _field(record, name)
        if diagnostic is not None:
            if isinstance(diagnostic, dict):
                for nested_name in nested_names:
                    nested = diagnostic.get(nested_name)
                    if nested is not None:
                        return nested
            else:
                for nested_name in nested_names:
                    nested = getattr(diagnostic, nested_name, None)
                    if nested is not None:
                        return nested
            return diagnostic
    return None


def _transfer_records(session):
    accessors = (
        "get_transfer_evidence_records",
        "transfer_evidence_records",
        "s7comm_transfer_evidence",
        "block_transfer_evidence",
        "block_transfer_records",
        "transfer_evidence",
    )
    for accessor in accessors:
        if not hasattr(session, accessor):
            continue
        records = getattr(session, accessor)
        if callable(records):
            records = records()
        return list(records)
    raise AssertionError(
        "S7Session must expose retained S7comm transfer evidence records")


class BlockTransferFailureEvidenceTest(unittest.TestCase):

    def assertNoExecutableOrActivationState(self, session):
        self.assertIsNone(session.pending_download)
        self.assertEqual(session.pending_activations, {})
        self.assertIsNone(session.active_block_transfer)

    def assertFailureEvidence(self, session, diagnostic,
                              observed_length=None, reported_length=None,
                              block_number=999):
        records = _transfer_records(session)
        matches = [
            record for record in records
            if _record_diagnostic(record) == diagnostic
        ]
        self.assertEqual(
            len(matches), 1,
            "expected one %s transfer evidence record, got %r"
            % (diagnostic, records))
        record = matches[0]
        self.assertEqual(_field(record, "direction"), "download")
        self.assertEqual(_field(record, "status"), "rejected")
        self.assertEqual(_field(record, "block_number"), block_number)
        self.assertEqual(_field(record, "activation_gate"), "blocked")
        self.assertIsNotNone(_field(record, "transaction_boundaries"))
        if isinstance(record, dict):
            self.assertNotIn("raw_payload", record)
            self.assertNotIn("payload", record)
        else:
            self.assertFalse(hasattr(record, "raw_payload"))
            self.assertFalse(hasattr(record, "payload"))
        if observed_length is not None:
            self.assertEqual(_field(record, "observed_length"),
                             observed_length)
        if reported_length is not None:
            self.assertEqual(_field(record, "reported_length"),
                             reported_length)
        if observed_length:
            self.assertIsNotNone(_field(record, "payload_sha256"))

    def test_interrupted_transfer_records_diagnostic_without_activation(self):
        session = _ready_session()
        pending_out = bytearray(b"queued-download-job")
        block_download.handle(
            session,
            _request_download_pdu(load_memory_length=8, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(
                0x4300, b"ABC", parameter_status=0x01))

        block_download.clear_download_exchange(
            session, pending_out=pending_out,
            reason="interrupted_transfer")

        self.assertEqual(pending_out, bytearray())
        self.assertNoExecutableOrActivationState(session)
        self.assertFailureEvidence(
            session, "interrupted_transfer",
            observed_length=3, reported_length=8)

    def test_connection_closed_records_interrupted_transfer(self):
        session = _ready_session()
        pending_out = bytearray(b"queued-download-job")
        block_download.handle(
            session,
            _request_download_pdu(load_memory_length=8, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(
                0x4300, b"ABC", parameter_status=0x01))

        block_download.clear_download_exchange(
            session, pending_out=pending_out,
            reason="connection_closed")

        self.assertEqual(pending_out, bytearray())
        self.assertNoExecutableOrActivationState(session)
        self.assertFailureEvidence(
            session, "interrupted_transfer",
            observed_length=3, reported_length=8)

    def test_duplicated_chunk_records_diagnostic_without_activation(self):
        session = _ready_session()
        block_download.handle(
            session,
            _request_download_pdu(load_memory_length=8, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        duplicate = _download_block_ack_data_pdu(
            0x4300, b"ABCD", parameter_status=0x01)
        self.assertIsNone(
            block_download.handle_download_block_ack_data(
                session, duplicate))

        resp = block_download.handle_download_block_ack_data(
            session, duplicate)

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertNoExecutableOrActivationState(session)
        self.assertFailureEvidence(
            session, "duplicated_transfer",
            observed_length=4, reported_length=8)

    def test_out_of_order_chunk_records_diagnostic_without_activation(self):
        session = _ready_session()
        block_download.handle(
            session,
            _request_download_pdu(load_memory_length=8, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)

        resp = block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(
                0x4301, b"ABCD", parameter_status=0x01))

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertNoExecutableOrActivationState(session)
        self.assertFailureEvidence(
            session, "out_of_order_transfer",
            observed_length=0, reported_length=8)

    def test_oversized_transfer_records_diagnostic_without_activation(self):
        session = _ready_session()
        block_download.handle(
            session,
            _request_download_pdu(load_memory_length=3, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)

        resp = block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(0x4300, b"ABCD"))

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_INVALID_STATE)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertNoExecutableOrActivationState(session)
        self.assertFailureEvidence(
            session, "oversized_transfer",
            observed_length=4, reported_length=3)

    def test_unsupported_transfer_records_diagnostic_without_activation(self):
        session = _ready_session()

        resp = block_download.handle(
            session,
            _request_download_pdu(
                type_code=b"10", block_number=1,
                load_memory_length=88, mc7_length=2))

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_APP)
        self.assertEqual(
            header.error_code, block_download.S7_ERROR_CODE_UNSUPPORTED)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertNoExecutableOrActivationState(session)
        self.assertFailureEvidence(
            session, "unsupported_transfer",
            observed_length=0, reported_length=88, block_number=1)

    def test_incomplete_transfer_records_diagnostic_without_activation(self):
        session = _ready_session()
        block_download.handle(
            session,
            _request_download_pdu(load_memory_length=8, mc7_length=2))
        block_download.encode_download_block_job(session, pdu_ref=0x4300)
        block_download.handle_download_block_ack_data(
            session,
            _download_block_ack_data_pdu(
                0x4300, b"ABC", parameter_status=0x01))
        session.pending_download.outstanding_download_ended_pdu_ref = 0x4500

        resp = block_download.handle_download_ended_ack_data(
            session, _download_ended_ack_data_pdu(0x4500))

        header, param, data = s7header.split(resp)
        self.assertEqual(
            header.error_class, block_download.S7_ERROR_CLASS_SESSION)
        self.assertEqual(
            header.error_code,
            block_download.S7_ERROR_CODE_BLOCK_CONSISTENCY)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertNoExecutableOrActivationState(session)
        self.assertFailureEvidence(
            session, "incomplete_transfer",
            observed_length=3, reported_length=8)


if __name__ == "__main__":
    unittest.main()
