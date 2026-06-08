# -*- coding: utf-8 -*-
"""RED tests for offline STEP 7 active-record selection.

Fixtures in this module are synthetic in-memory index records and payload
references only. They intentionally avoid retained project bytes, AWL/STL,
plant identifiers, raw MC7 payloads, and copied opcode tables.
"""

from __future__ import annotations

import os
import struct
import tempfile
import unittest

from quacks7.mc7 import container
from quacks7.mc7.reject_log import DIAG_MISSING_MEMO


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


def _project_ref(records, memo_payloads=None, sequential_memo_payloads=()):
    if memo_payloads is None:
        memo_payloads = {
            record["memo_payload_ref"]: {
                "payload_ref": record["memo_payload_ref"],
                "fixture_kind": "synthetic-public-safe-memo-ref",
            }
            for record in records
            if record.get("memo_payload_ref") is not None
        }
    return {
        "index_records": tuple(records),
        "memo_payloads": dict(memo_payloads),
        "sequential_memo_payloads": tuple(sequential_memo_payloads),
    }


def _make_dbf(fields, records):
    record_length = 1 + sum(length for _name, _type, length in fields)
    header_length = 32 + (len(fields) * 32) + 1
    header = bytearray(32)
    header[0] = 0x8B
    header[1], header[2], header[3] = 26, 1, 15
    struct.pack_into("<I", header, 4, len(records))
    struct.pack_into("<H", header, 8, header_length)
    struct.pack_into("<H", header, 10, record_length)

    field_descriptors = bytearray()
    for name, field_type, length in fields:
        descriptor = bytearray(32)
        name_bytes = name.encode("ascii")[:11]
        descriptor[:len(name_bytes)] = name_bytes
        descriptor[11] = ord(field_type)
        descriptor[16] = length
        field_descriptors += descriptor
    field_descriptors += b"\x0d"

    record_data = bytearray()
    for record_values in records:
        record_data += b" "
        for value in record_values:
            record_data += value
    return bytes(header + field_descriptors + record_data)


def _make_dbt(block_size, memo_blocks):
    next_free = 1
    offsets = {}
    for logical_id in sorted(memo_blocks):
        offsets[logical_id] = next_free
        total_length = 8 + len(memo_blocks[logical_id])
        next_free += (total_length + block_size - 1) // block_size

    data = bytearray(block_size)
    struct.pack_into("<I", data, 0, next_free)
    data[8:14] = b"BAUSTN"
    struct.pack_into("<H", data, 20, block_size)
    data.extend(b"\x00" * (next_free * block_size - len(data)))

    for logical_id in sorted(memo_blocks):
        offset = offsets[logical_id] * block_size
        payload = memo_blocks[logical_id]
        data[offset:offset + 8] = struct.pack("<II", 0x0008FFFF, len(payload))
        data[offset + 8:offset + 8 + len(payload)] = payload
    return bytes(data), offsets


def _pad(value, length):
    return value.encode("latin-1").ljust(length)[:length]


def _value(item, name):
    if isinstance(item, dict):
        return item[name]
    return getattr(item, name)


def _identity(record):
    return (_value(record, "block_type"), _value(record, "block_number"))


def _diagnostic_category(record):
    diagnostic = _value(record, "diagnostic")
    if isinstance(diagnostic, dict):
        return diagnostic["category"]
    if isinstance(diagnostic, str):
        return diagnostic
    return getattr(diagnostic, "category")


def _record_refs(records):
    return {_value(record, "record_ref") for record in records}


class TestOfflineActiveRecordSelection(unittest.TestCase):
    """Offline ingestion selects only index-evidenced active records."""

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

    def _assert_plain_memo_selected(self, record, memo_payload_ref):
        self.assertEqual(_value(record, "ingestion_state"), "selected")

        metadata = _value(record, "record_metadata")
        self.assertIs(metadata["memo_payload_present"], True)
        self.assertEqual(
            metadata["memo_payload_payload_ref"],
            memo_payload_ref,
        )
        self.assertEqual(
            metadata["memo_payload_fixture_kind"],
            "synthetic-public-safe-memo-ref",
        )
        self.assertIs(metadata["memo_payload_has_compiled_payload"], False)

        self.assertIsNone(_value(record, "frame_source"))
        self.assertIsNone(_value(record, "frame_validation"))
        self.assertIsNone(_value(record, "decode_report"))
        self.assertIsNone(_value(record, "runtime_result"))
        self.assertIsNone(_value(record, "execution_role"))

    def test_active_current_record_wins_for_duplicate_block_identity(self):
        project_ref = _project_ref((
            _index_record(
                "synthetic-fc12-obsolete",
                "FC",
                12,
                "obsolete",
                "memo-fc12-obsolete",
                version=1,
            ),
            _index_record(
                "synthetic-fc12-active",
                "FC",
                12,
                "active",
                "memo-fc12-active",
                version=2,
            ),
            _index_record(
                "synthetic-fc12-deleted",
                "FC",
                12,
                "deleted",
                "memo-fc12-deleted",
                version=3,
            ),
            _index_record(
                "synthetic-fc12-superseded",
                "FC",
                12,
                "superseded",
                "memo-fc12-superseded",
                version=4,
            ),
        ))

        report = self._scan(project_ref, "synthetic-active-current")

        self.assertEqual(_value(report, "corpus_id"), "synthetic-active-current")
        self.assertEqual(_value(report, "indexed_count"), 4)
        self.assertEqual(_value(report, "selected_count"), 1)
        self.assertEqual(_value(report, "stale_ignored_count"), 3)
        self.assertEqual(_value(report, "rejected_count"), 0)
        self.assertEqual(_value(report, "payload_read_count"), 1)
        self.assertEqual(_value(report, "malformed_diagnostic_count"), 0)
        self.assertEqual(_value(report, "missing_memo_diagnostic_count"), 0)
        self.assertIs(
            _value(report, "metadata")["sequential_memo_payloads_scanned"],
            False,
        )
        evidence = _value(report, "metadata")["offline_ingestion_evidence"]
        self.assertEqual(evidence["payload_read_count"], 1)
        self.assertEqual(evidence["malformed_diagnostic_count"], 0)
        self.assertEqual(evidence["missing_memo_diagnostic_count"], 0)
        self.assertEqual(evidence["redaction_status"], "public_safe_counts_only")
        self.assertEqual(evidence["evidence_scope"], "counts_and_categories_only")
        self.assertIs(evidence["off_host_approval_claimed"], False)

        records = tuple(_value(report, "records"))
        self.assertEqual(len(records), 1)
        self.assertEqual(_record_refs(records), {"synthetic-fc12-active"})
        selected = records[0]
        self.assertEqual(_identity(selected), ("FC", 12))
        self.assertEqual(_value(selected, "active_state"), "active")
        self.assertEqual(_value(selected, "memo_payload_ref"), "memo-fc12-active")
        self._assert_plain_memo_selected(selected, "memo-fc12-active")
        self.assertIsNone(_value(selected, "diagnostic"))
        self.assertIn("active", _value(selected, "selection_reason"))
        self.assertIn("current", _value(selected, "selection_reason"))

    def test_distinct_active_block_identities_are_selected_independently(self):
        project_ref = _project_ref((
            _index_record("synthetic-ob7-active", "OB", 7, "active", "memo-ob7"),
            _index_record("synthetic-fc7-active", "FC", 7, "active", "memo-fc7"),
            _index_record("synthetic-fb7-active", "FB", 7, "active", "memo-fb7"),
            _index_record(
                "synthetic-fb7-superseded",
                "FB",
                7,
                "superseded",
                "memo-fb7-superseded",
            ),
        ))

        report = self._scan(project_ref, "synthetic-multi-block-active")

        self.assertEqual(_value(report, "corpus_id"), "synthetic-multi-block-active")
        self.assertEqual(_value(report, "indexed_count"), 4)
        self.assertEqual(_value(report, "selected_count"), 3)
        self.assertEqual(_value(report, "stale_ignored_count"), 1)
        self.assertEqual(_value(report, "rejected_count"), 0)
        self.assertIs(
            _value(report, "metadata")["sequential_memo_payloads_scanned"],
            False,
        )

        selected = tuple(_value(report, "records"))
        self.assertEqual(len(selected), 3)
        self.assertEqual(
            _record_refs(selected),
            {
                "synthetic-ob7-active",
                "synthetic-fc7-active",
                "synthetic-fb7-active",
            },
        )
        self.assertEqual(
            {_identity(record) for record in selected},
            {("OB", 7), ("FC", 7), ("FB", 7)},
        )
        self.assertEqual(
            {
                _value(record, "memo_payload_ref")
                for record in selected
            },
            {"memo-ob7", "memo-fc7", "memo-fb7"},
        )
        self.assertTrue(
            all(_value(record, "active_state") == "active" for record in selected)
        )
        for record in selected:
            self._assert_plain_memo_selected(
                record,
                _value(record, "memo_payload_ref"),
            )

    def test_memo_payload_scan_without_active_index_record_selects_nothing(self):
        project_ref = _project_ref(
            records=(),
            memo_payloads={
                "stray-memo-fc99": {
                    "payload_ref": "stray-memo-fc99",
                    "fixture_kind": "synthetic-public-safe-memo-ref",
                    "claimed_block_type": "FC",
                    "claimed_block_number": 99,
                },
            },
            sequential_memo_payloads=("stray-memo-fc99",),
        )

        report = self._scan(project_ref, "synthetic-no-active-index")

        self.assertEqual(_value(report, "corpus_id"), "synthetic-no-active-index")
        self.assertEqual(_value(report, "indexed_count"), 0)
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "stale_ignored_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 0)
        self.assertEqual(_value(report, "payload_read_count"), 0)
        self.assertIs(
            _value(report, "metadata")["sequential_memo_payloads_scanned"],
            False,
        )
        self.assertEqual(
            _value(report, "metadata")["offline_ingestion_evidence"][
                "payload_read_count"
            ],
            0,
        )
        self.assertEqual(tuple(_value(report, "records")), ())

    def test_path_scan_counts_resolved_memo_payload_without_exposing_bytes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            container_dir = os.path.join(tmpdir, "ombstx", "offline", "C001")
            os.makedirs(container_dir)

            dbt_bytes, memo_offsets = _make_dbt(
                512,
                {1: b"synthetic-public-safe-retained-memo"},
            )
            with open(os.path.join(container_dir, "BAUSTEIN.DBT"), "wb") as f:
                f.write(dbt_bytes)

            dbf_bytes = _make_dbf(
                (
                    ("TYP", "C", 5),
                    ("NUMMER", "C", 5),
                    ("SUBBLOCKS", "M", 10),
                ),
                ((
                    _pad("FC", 5),
                    _pad("24", 5),
                    _pad(str(memo_offsets[1]), 10),
                ),),
            )
            with open(os.path.join(container_dir, "BAUSTEIN.DBF"), "wb") as f:
                f.write(dbf_bytes)

            report = self._scan(tmpdir, "synthetic-path-memo-evidence")

        self.assertEqual(_value(report, "indexed_count"), 1)
        self.assertEqual(_value(report, "selected_count"), 1)
        self.assertEqual(_value(report, "payload_read_count"), 1)
        self.assertEqual(_value(report, "malformed_diagnostic_count"), 0)
        self.assertEqual(_value(report, "missing_memo_diagnostic_count"), 0)
        self.assertIs(
            _value(report, "metadata")["sequential_memo_payloads_scanned"],
            False,
        )
        evidence = _value(report, "metadata")["offline_ingestion_evidence"]
        self.assertEqual(evidence["payload_read_count"], 1)
        self.assertNotIn("synthetic-public-safe-retained-memo", repr(evidence))

        selected = tuple(_value(report, "records"))[0]
        self.assertEqual(_identity(selected), ("FC", 24))
        self.assertIs(
            _value(selected, "record_metadata")["memo_payload_present"],
            True,
        )
        self.assertIsNone(_value(selected, "frame_source"))
        self.assertIsNone(_value(selected, "frame_validation"))

    def test_path_scan_rejects_active_record_when_memo_payload_is_unreadable(
            self):
        with tempfile.TemporaryDirectory() as tmpdir:
            container_dir = os.path.join(tmpdir, "ombstx", "offline", "C001")
            os.makedirs(container_dir)

            dbf_bytes = _make_dbf(
                (
                    ("TYP", "C", 5),
                    ("NUMMER", "C", 5),
                    ("SUBBLOCKS", "M", 10),
                ),
                ((
                    _pad("FC", 5),
                    _pad("25", 5),
                    _pad("1", 10),
                ),),
            )
            with open(os.path.join(container_dir, "BAUSTEIN.DBF"), "wb") as f:
                f.write(dbf_bytes)

            report = self._scan(tmpdir, "synthetic-path-missing-memo")

        self.assertEqual(_value(report, "indexed_count"), 1)
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 1)
        self.assertEqual(_value(report, "payload_read_count"), 0)
        self.assertEqual(_value(report, "malformed_diagnostic_count"), 0)
        self.assertEqual(_value(report, "missing_memo_diagnostic_count"), 1)
        evidence = _value(report, "metadata")["offline_ingestion_evidence"]
        self.assertEqual(evidence["payload_read_count"], 0)
        self.assertEqual(evidence["missing_memo_diagnostic_count"], 1)

        rejected = tuple(_value(report, "records"))[0]
        self.assertEqual(_identity(rejected), ("FC", 25))
        self.assertEqual(_value(rejected, "ingestion_state"), "rejected")
        self.assertEqual(_diagnostic_category(rejected), DIAG_MISSING_MEMO)

    def test_path_scan_rejects_truncated_memo_body_after_valid_header(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            container_dir = os.path.join(tmpdir, "ombstx", "offline", "C001")
            os.makedirs(container_dir)

            declared_payload = b"synthetic-public-safe-truncated-memo"
            dbt_bytes, memo_offsets = _make_dbt(512, {1: declared_payload})
            memo_start = memo_offsets[1] * 512
            truncated_body_length = len(declared_payload) - 7
            truncated_dbt_bytes = dbt_bytes[
                :memo_start + 8 + truncated_body_length
            ]
            with open(os.path.join(container_dir, "BAUSTEIN.DBT"), "wb") as f:
                f.write(truncated_dbt_bytes)

            dbf_bytes = _make_dbf(
                (
                    ("TYP", "C", 5),
                    ("NUMMER", "C", 5),
                    ("SUBBLOCKS", "M", 10),
                ),
                ((
                    _pad("FC", 5),
                    _pad("28", 5),
                    _pad(str(memo_offsets[1]), 10),
                ),),
            )
            with open(os.path.join(container_dir, "BAUSTEIN.DBF"), "wb") as f:
                f.write(dbf_bytes)

            report = self._scan(tmpdir, "synthetic-path-truncated-memo-body")

        self.assertEqual(_value(report, "indexed_count"), 1)
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 1)
        self.assertEqual(_value(report, "payload_read_count"), 0)
        self.assertEqual(_value(report, "malformed_diagnostic_count"), 0)
        self.assertEqual(_value(report, "missing_memo_diagnostic_count"), 1)
        evidence = _value(report, "metadata")["offline_ingestion_evidence"]
        self.assertEqual(evidence["payload_read_count"], 0)
        self.assertEqual(evidence["missing_memo_diagnostic_count"], 1)
        self.assertEqual(evidence["redaction_status"], "public_safe_counts_only")
        self.assertEqual(evidence["evidence_scope"], "counts_and_categories_only")

        rejected = tuple(_value(report, "records"))[0]
        self.assertEqual(_identity(rejected), ("FC", 28))
        self.assertEqual(_value(rejected, "ingestion_state"), "rejected")
        self.assertEqual(_diagnostic_category(rejected), DIAG_MISSING_MEMO)
        self.assertNotIn("synthetic-public-safe-truncated-memo", repr(evidence))

    def test_path_scan_rejects_active_record_when_memo_reader_cannot_open(
            self):
        with tempfile.TemporaryDirectory() as tmpdir:
            container_dir = os.path.join(tmpdir, "ombstx", "offline", "C001")
            os.makedirs(container_dir)

            with open(os.path.join(container_dir, "BAUSTEIN.DBT"), "wb") as f:
                f.write(b"short")

            dbf_bytes = _make_dbf(
                (
                    ("TYP", "C", 5),
                    ("NUMMER", "C", 5),
                    ("SUBBLOCKS", "M", 10),
                ),
                ((
                    _pad("FC", 5),
                    _pad("27", 5),
                    _pad("1", 10),
                ),),
            )
            with open(os.path.join(container_dir, "BAUSTEIN.DBF"), "wb") as f:
                f.write(dbf_bytes)

            report = self._scan(tmpdir, "synthetic-path-corrupt-memo")

        self.assertEqual(_value(report, "indexed_count"), 1)
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 1)
        self.assertEqual(_value(report, "payload_read_count"), 0)
        self.assertEqual(_value(report, "malformed_diagnostic_count"), 0)
        self.assertEqual(_value(report, "missing_memo_diagnostic_count"), 1)

        rejected = tuple(_value(report, "records"))[0]
        self.assertEqual(_identity(rejected), ("FC", 27))
        self.assertEqual(_value(rejected, "ingestion_state"), "rejected")
        self.assertEqual(_diagnostic_category(rejected), DIAG_MISSING_MEMO)

    def test_path_scan_report_metadata_omits_absolute_paths(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            container_dir = os.path.join(tmpdir, "ombstx", "offline", "C001")
            os.makedirs(container_dir)

            dbt_bytes, memo_offsets = _make_dbt(
                512,
                {1: b"synthetic-public-safe-retained-memo"},
            )
            with open(os.path.join(container_dir, "BAUSTEIN.DBT"), "wb") as f:
                f.write(dbt_bytes)

            dbf_path = os.path.join(container_dir, "BAUSTEIN.DBF")
            dbf_bytes = _make_dbf(
                (
                    ("TYP", "C", 5),
                    ("NUMMER", "C", 5),
                    ("SUBBLOCKS", "M", 10),
                ),
                ((
                    _pad("FC", 5),
                    _pad("26", 5),
                    _pad(str(memo_offsets[1]), 10),
                ),),
            )
            with open(dbf_path, "wb") as f:
                f.write(dbf_bytes)

            report = self._scan(tmpdir, "synthetic-path-safe-metadata")
            metadata_repr = repr(_value(report, "metadata"))
            self.assertNotIn(tmpdir, metadata_repr)
            self.assertNotIn(container_dir, metadata_repr)
            self.assertNotIn(dbf_path, metadata_repr)


if __name__ == "__main__":
    unittest.main()
