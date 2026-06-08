# -*- coding: utf-8 -*-
"""RED tests for offline STEP 7 payload-to-frame validation.

Fixtures in this module are synthetic in-memory index records and block
frames. They intentionally avoid retained project bytes, AWL/STL, plant
identifiers, raw corpus payloads, and copied opcode tables.
"""

from __future__ import annotations

import struct
import unittest

from quacks7.mc7 import container
from quacks7.mc7.model import (
    BLOCK_FRAME_SOURCE_OFFLINE_STEP7,
    BLOCK_FRAME_VALIDATION_REJECTED,
    BLOCK_FRAME_VALIDATION_VALIDATED,
    BlockFrameSource,
    BlockFrameValidation,
    BlockType,
)
from quacks7.mc7.reject_log import DIAG_MALFORMED_INDEX


_HEADER_LENGTH = 36
_FOOTER_LENGTH = 36
_FOOTER_RESERVED = b"\x00\x00"
_LANG_CODE = 1
_LANG_DB = 5
_LANG_UDT = 5


def _require_callable(module, name):
    candidate = getattr(module, name, None)
    if candidate is None:
        raise AssertionError(
            "%s.%s is not implemented" % (module.__name__, name)
        )
    if not callable(candidate):
        raise AssertionError(
            "%s.%s must be callable" % (module.__name__, name)
        )
    return candidate


def _require_type(module, name):
    candidate = getattr(module, name, None)
    if candidate is None:
        raise AssertionError(
            "%s.%s is not implemented" % (module.__name__, name)
        )
    if not isinstance(candidate, type):
        raise AssertionError(
            "%s.%s must be a type" % (module.__name__, name)
        )
    return candidate


def _index_record(record_ref, block_type, block_number, active_state,
                  memo_payload_ref, version=1):
    return {
        "record_ref": record_ref,
        "block_type": block_type,
        "block_number": block_number,
        "version": version,
        "active_state": active_state,
        "memo_payload_ref": memo_payload_ref,
    }


def _memo_payload(payload_ref, frame_payload):
    return {
        "payload_ref": payload_ref,
        "fixture_kind": "synthetic-public-safe-frame",
        "compiled_payload": frame_payload,
    }


def _project_ref(records, memo_payloads):
    return {
        "index_records": tuple(records),
        "memo_payloads": dict(memo_payloads),
        "sequential_memo_payloads": (),
    }


def _value(item, name):
    if isinstance(item, dict):
        return item[name]
    return getattr(item, name)


def _maybe_value(item, name, default=None):
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def _identity(record):
    return (_value(record, "block_type"), _value(record, "block_number"))


def _diagnostic_category(record):
    diagnostic = _value(record, "diagnostic")
    if isinstance(diagnostic, dict):
        return diagnostic["category"]
    if isinstance(diagnostic, str):
        return diagnostic
    return getattr(diagnostic, "category")


def _frame_source(record):
    source = _value(record, "frame_source")
    if not isinstance(source, BlockFrameSource):
        raise AssertionError("OfflineBlockRecord.frame_source must be "
                             "a BlockFrameSource")
    return source


def _frame_validation(record):
    validation = _value(record, "frame_validation")
    if not isinstance(validation, BlockFrameValidation):
        raise AssertionError("OfflineBlockRecord.frame_validation must be "
                             "a BlockFrameValidation")
    return validation


def _code_frame(block_type=BlockType.FC, block_number=12,
                body=b"\x00\x00", language_marker=_LANG_CODE,
                properties=0x05, version=1, local_data_size=8):
    body = bytes(body)
    total_length = _HEADER_LENGTH + len(body) + _FOOTER_LENGTH
    raw = bytearray(total_length)
    raw[0:2] = b"pp"
    raw[2] = version
    raw[3] = language_marker
    raw[4] = properties
    raw[5] = int(block_type)
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", total_length)
    raw[12] = language_marker
    raw[24:26] = struct.pack(">H", local_data_size)
    raw[34:36] = struct.pack(">H", len(body))
    raw[_HEADER_LENGTH:_HEADER_LENGTH + len(body)] = body
    footer_start = total_length - _FOOTER_LENGTH
    raw[footer_start:footer_start + 2] = _FOOTER_RESERVED
    raw[footer_start + 2:footer_start + 4] = struct.pack(">H", block_number)
    raw[footer_start + 4] = int(block_type)
    raw[footer_start + 5] = version
    return bytes(raw)


def _db_frame(block_number=5, data=b"\x11\x22", interface=b"\x01\x02DB"):
    total_length = _HEADER_LENGTH + len(interface) + len(data) + _FOOTER_LENGTH
    raw = bytearray(total_length)
    raw[0:2] = b"pp"
    raw[2] = 1
    raw[3] = _LANG_DB
    raw[4] = 0x00
    raw[5] = int(BlockType.DB)
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", total_length)
    raw[12] = _LANG_DB
    raw[13] = 1
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", len(data))
    data_start = _HEADER_LENGTH + len(interface)
    raw[_HEADER_LENGTH:data_start] = interface
    raw[data_start:data_start + len(data)] = data
    raw[-_FOOTER_LENGTH:-_FOOTER_LENGTH + 4] = b"DBFT"
    return bytes(raw)


def _udt_frame(block_number=6, layout=b"\x01\x02UDT"):
    total_length = _HEADER_LENGTH + len(layout) + _FOOTER_LENGTH
    raw = bytearray(total_length)
    raw[0:2] = b"pp"
    raw[2] = 1
    raw[3] = _LANG_UDT
    raw[4] = 0x00
    raw[5] = int(BlockType.UDT)
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", total_length)
    raw[12] = _LANG_UDT
    raw[13] = 1
    raw[28:30] = struct.pack(">H", len(layout))
    raw[34:36] = struct.pack(">H", 0)
    raw[_HEADER_LENGTH:_HEADER_LENGTH + len(layout)] = layout
    raw[-_FOOTER_LENGTH:-_FOOTER_LENGTH + 4] = b"UDTF"
    return bytes(raw)


class TestOfflinePayloadFrameValidation(unittest.TestCase):
    """Offline active records must validate compiled payload frames."""

    def _scan(self, project_ref, corpus_id):
        OfflineProjectInput = _require_type(container, "OfflineProjectInput")
        OfflineIngestionReport = _require_type(
            container,
            "OfflineIngestionReport",
        )
        OfflineBlockRecord = _require_type(container, "OfflineBlockRecord")
        scan_offline_project = _require_callable(
            container,
            "scan_offline_project",
        )

        request = OfflineProjectInput(
            project_ref=project_ref,
            corpus_id=corpus_id,
            diagnostic_mode=False,
        )
        report = scan_offline_project(request)

        self.assertIsInstance(report, OfflineIngestionReport)
        for record in _value(report, "records"):
            self.assertIsInstance(record, OfflineBlockRecord)
        return report

    def test_active_memo_payload_becomes_offline_block_frame_source(self):
        payload = _code_frame(
            block_type=BlockType.FC,
            block_number=12,
            body=b"\x00\x01\x02\x03",
            version=7,
            local_data_size=16,
        )
        project_ref = _project_ref(
            records=(
                _index_record(
                    "synthetic-fc12-active-frame",
                    "FC",
                    12,
                    "active",
                    "memo-fc12-frame",
                ),
            ),
            memo_payloads={
                "memo-fc12-frame": _memo_payload("memo-fc12-frame", payload),
            },
        )

        report = self._scan(project_ref, "synthetic-offline-frame-selected")

        self.assertEqual(
            _value(report, "corpus_id"),
            "synthetic-offline-frame-selected",
        )
        self.assertEqual(_value(report, "indexed_count"), 1)
        self.assertEqual(_value(report, "selected_count"), 1)
        self.assertEqual(_value(report, "stale_ignored_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 0)

        records = tuple(_value(report, "records"))
        self.assertEqual(len(records), 1)
        selected = records[0]
        self.assertEqual(_identity(selected), ("FC", 12))
        self.assertEqual(_value(selected, "record_ref"),
                         "synthetic-fc12-active-frame")
        self.assertEqual(_value(selected, "memo_payload_ref"), "memo-fc12-frame")
        self.assertEqual(_value(selected, "ingestion_state"), "selected")
        self.assertIsNone(_value(selected, "diagnostic"))

        source = _frame_source(selected)
        self.assertEqual(source.source_kind, BLOCK_FRAME_SOURCE_OFFLINE_STEP7)
        self.assertEqual(source.source_ref, "memo-fc12-frame")
        self.assertEqual(source.payload_ref, payload)
        self.assertEqual(source.offline_record_ref,
                         "synthetic-fc12-active-frame")

        validation = _frame_validation(selected)
        self.assertEqual(validation.status, BLOCK_FRAME_VALIDATION_VALIDATED)
        self.assertEqual(validation.block_type, BlockType.FC)
        self.assertEqual(validation.block_number, 12)
        self.assertEqual(validation.language_marker, _LANG_CODE)
        self.assertEqual(validation.version, 7)
        self.assertEqual(validation.declared_block_length, len(payload))
        self.assertEqual(validation.declared_body_length, 4)
        self.assertEqual(validation.observed_body_length, 4)
        self.assertEqual(validation.local_data_size, 16)
        self.assertTrue(validation.properties["executable"])
        self.assertIsNone(validation.diagnostic)

    def test_payload_identity_mismatch_rejects_record_without_selection(self):
        payload = _code_frame(block_type=BlockType.FC, block_number=13)
        project_ref = _project_ref(
            records=(
                _index_record(
                    "synthetic-fc12-payload-fc13",
                    "FC",
                    12,
                    "active",
                    "memo-fc12-payload-fc13",
                ),
            ),
            memo_payloads={
                "memo-fc12-payload-fc13": _memo_payload(
                    "memo-fc12-payload-fc13",
                    payload,
                ),
            },
        )

        report = self._scan(project_ref, "synthetic-offline-identity-mismatch")

        self.assertEqual(_value(report, "indexed_count"), 1)
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 1)
        self.assertEqual(_value(report, "malformed_diagnostic_count"), 1)

        records = tuple(_value(report, "records"))
        self.assertEqual(len(records), 1)
        rejected = records[0]
        self.assertEqual(_identity(rejected), ("FC", 12))
        self.assertEqual(_value(rejected, "ingestion_state"), "rejected")
        self.assertEqual(
            _diagnostic_category(rejected),
            DIAG_MALFORMED_INDEX,
        )
        self.assertIn("identity", _value(rejected, "selection_reason"))
        self.assertIn("mismatch", _value(rejected, "selection_reason"))

        validation = _frame_validation(rejected)
        self.assertEqual(validation.status, BLOCK_FRAME_VALIDATION_VALIDATED)
        self.assertEqual(validation.block_type, BlockType.FC)
        self.assertEqual(validation.block_number, 13)
        self.assertTrue(validation.properties["executable"])
        self.assertFalse(
            any(_value(record, "ingestion_state") == "selected"
                for record in records)
        )

    def test_malformed_active_frame_rejects_before_load_decode_or_runtime(self):
        malformed_payload = bytearray(_code_frame(block_number=14))
        malformed_payload[0:2] = b"NO"
        project_ref = _project_ref(
            records=(
                _index_record(
                    "synthetic-fc14-malformed-frame",
                    "FC",
                    14,
                    "active",
                    "memo-fc14-malformed-frame",
                ),
            ),
            memo_payloads={
                "memo-fc14-malformed-frame": _memo_payload(
                    "memo-fc14-malformed-frame",
                    bytes(malformed_payload),
                ),
            },
        )

        report = self._scan(project_ref, "synthetic-offline-malformed-frame")

        self.assertEqual(_value(report, "indexed_count"), 1)
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 1)
        self.assertEqual(_value(report, "malformed_diagnostic_count"), 1)

        rejected = tuple(_value(report, "records"))[0]
        self.assertEqual(_identity(rejected), ("FC", 14))
        self.assertEqual(_value(rejected, "ingestion_state"), "rejected")
        self.assertEqual(
            _diagnostic_category(rejected),
            DIAG_MALFORMED_INDEX,
        )
        self.assertIn("frame", _value(rejected, "selection_reason"))

        validation = _frame_validation(rejected)
        self.assertEqual(validation.status, BLOCK_FRAME_VALIDATION_REJECTED)
        self.assertIsNone(validation.block_type)
        self.assertIsNone(validation.body_ref)
        self.assertIn("marker", validation.diagnostic)
        self.assertIsNone(_maybe_value(rejected, "decode_report"))
        self.assertIsNone(_maybe_value(rejected, "runtime_result"))

    def test_db_and_udt_payloads_validate_without_execution_role(self):
        db_payload = _db_frame(block_number=5, data=b"\x11\x22\x33\x44")
        udt_payload = _udt_frame(block_number=6)
        project_ref = _project_ref(
            records=(
                _index_record(
                    "synthetic-db5-active-frame",
                    "DB",
                    5,
                    "active",
                    "memo-db5-frame",
                ),
                _index_record(
                    "synthetic-udt6-active-frame",
                    "UDT",
                    6,
                    "active",
                    "memo-udt6-frame",
                ),
            ),
            memo_payloads={
                "memo-db5-frame": _memo_payload("memo-db5-frame", db_payload),
                "memo-udt6-frame": _memo_payload("memo-udt6-frame", udt_payload),
            },
        )

        report = self._scan(project_ref, "synthetic-offline-data-layout-frames")

        self.assertEqual(_value(report, "indexed_count"), 2)
        self.assertEqual(_value(report, "selected_count"), 2)
        self.assertEqual(_value(report, "stale_ignored_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 0)

        records = {
            _value(record, "record_ref"): record
            for record in _value(report, "records")
        }
        self.assertEqual(
            set(records),
            {
                "synthetic-db5-active-frame",
                "synthetic-udt6-active-frame",
            },
        )

        db_record = records["synthetic-db5-active-frame"]
        db_validation = _frame_validation(db_record)
        self.assertEqual(_identity(db_record), ("DB", 5))
        self.assertEqual(_value(db_record, "ingestion_state"), "selected")
        self.assertIsNone(_value(db_record, "diagnostic"))
        self.assertIsNone(_maybe_value(db_record, "execution_role"))
        self.assertEqual(db_validation.status, BLOCK_FRAME_VALIDATION_VALIDATED)
        self.assertEqual(db_validation.block_type, BlockType.DB)
        self.assertEqual(db_validation.block_number, 5)
        self.assertEqual(db_validation.declared_body_length, 4)
        self.assertFalse(db_validation.properties["executable"])
        self.assertEqual(db_validation.properties["db_kind"], "shared")
        self.assertEqual(db_validation.footer_metadata["layout_length"],
                         len(b"\x01\x02DB"))

        udt_record = records["synthetic-udt6-active-frame"]
        udt_validation = _frame_validation(udt_record)
        self.assertEqual(_identity(udt_record), ("UDT", 6))
        self.assertEqual(_value(udt_record, "ingestion_state"), "selected")
        self.assertIsNone(_value(udt_record, "diagnostic"))
        self.assertIsNone(_maybe_value(udt_record, "execution_role"))
        self.assertEqual(udt_validation.status, BLOCK_FRAME_VALIDATION_VALIDATED)
        self.assertEqual(udt_validation.block_type, BlockType.UDT)
        self.assertEqual(udt_validation.block_number, 6)
        self.assertEqual(udt_validation.declared_body_length, 0)
        self.assertEqual(udt_validation.observed_body_length, 0)
        self.assertFalse(udt_validation.properties["executable"])
        self.assertEqual(
            udt_validation.properties["db_kind"],
            "udt_layout_source",
        )
        self.assertEqual(udt_validation.footer_metadata["layout_length"],
                         len(b"\x01\x02UDT"))


if __name__ == "__main__":
    unittest.main()
