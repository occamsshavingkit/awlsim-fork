# -*- coding: utf-8 -*-
"""RED tests for malformed offline STEP 7 index and memo records.

Fixtures in this module are synthetic in-memory index records and payload
references only. They intentionally avoid retained project bytes, AWL/STL,
plant identifiers, raw MC7 payloads, and copied opcode tables.
"""

from __future__ import annotations

import unittest

from quacks7.mc7 import container
from quacks7.mc7.reject_log import (
    DIAG_MALFORMED_INDEX,
    DIAG_MISSING_MEMO,
)


_MISSING = object()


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


def _index_record(record_ref=_MISSING, block_type=_MISSING,
                  block_number=_MISSING, active_state=_MISSING,
                  memo_payload_ref=_MISSING, version=1):
    record = {"version": version}
    fields = (
        ("record_ref", record_ref),
        ("block_type", block_type),
        ("block_number", block_number),
        ("active_state", active_state),
        ("memo_payload_ref", memo_payload_ref),
    )
    for name, value in fields:
        if value is not _MISSING:
            record[name] = value
    return record


def _memo_payload(payload_ref):
    return {
        "payload_ref": payload_ref,
        "fixture_kind": "synthetic-public-safe-memo-ref",
    }


def _project_ref(records, memo_payloads=None):
    if memo_payloads is None:
        memo_payloads = {
            record["memo_payload_ref"]: _memo_payload(record["memo_payload_ref"])
            for record in records
            if isinstance(record.get("memo_payload_ref"), str)
        }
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


class TestOfflineMalformedRecordHandling(unittest.TestCase):
    """Offline ingestion rejects malformed index and missing memo records."""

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

    def test_malformed_index_records_are_rejected_with_deterministic_diagnostic(
            self):
        malformed_records = (
            _index_record(
                record_ref="synthetic-missing-block-type",
                block_number=1,
                active_state="active",
                memo_payload_ref="memo-missing-block-type",
            ),
            _index_record(
                record_ref="synthetic-invalid-block-type",
                block_type="INVALID",
                block_number=2,
                active_state="active",
                memo_payload_ref="memo-invalid-block-type",
            ),
            _index_record(
                record_ref="synthetic-missing-block-number",
                block_type="FC",
                active_state="active",
                memo_payload_ref="memo-missing-block-number",
            ),
            _index_record(
                record_ref="synthetic-invalid-block-number",
                block_type="FC",
                block_number="three",
                active_state="active",
                memo_payload_ref="memo-invalid-block-number",
            ),
            _index_record(
                record_ref="synthetic-invalid-active-state",
                block_type="FC",
                block_number=4,
                active_state="current",
                memo_payload_ref="memo-invalid-active-state",
            ),
            _index_record(
                block_type="FC",
                block_number=5,
                active_state="active",
                memo_payload_ref="memo-missing-record-ref",
            ),
            _index_record(
                record_ref="synthetic-malformed-memo-ref",
                block_type="FC",
                block_number=6,
                active_state="active",
                memo_payload_ref={"payload_ref": "memo-fc6"},
            ),
        )
        project_ref = _project_ref(malformed_records)

        report = self._scan(project_ref, "synthetic-malformed-index")

        self.assertEqual(_value(report, "corpus_id"), "synthetic-malformed-index")
        self.assertEqual(_value(report, "indexed_count"), len(malformed_records))
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "stale_ignored_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), len(malformed_records))
        self.assertEqual(_value(report, "payload_read_count"), 0)
        self.assertEqual(
            _value(report, "malformed_diagnostic_count"),
            len(malformed_records),
        )
        self.assertEqual(_value(report, "missing_memo_diagnostic_count"), 0)
        evidence = _value(report, "metadata")["offline_ingestion_evidence"]
        self.assertEqual(
            evidence["malformed_diagnostic_count"],
            len(malformed_records),
        )
        self.assertEqual(evidence["missing_memo_diagnostic_count"], 0)
        self.assertEqual(evidence["redaction_status"], "public_safe_counts_only")
        self.assertIs(evidence["off_host_approval_claimed"], False)

        rejected = tuple(_value(report, "records"))
        self.assertEqual(len(rejected), len(malformed_records))
        self.assertTrue(
            all(_value(record, "ingestion_state") == "rejected"
                for record in rejected)
        )
        self.assertTrue(
            all(_diagnostic_category(record) == DIAG_MALFORMED_INDEX
                for record in rejected)
        )
        self.assertTrue(
            all("malformed" in _value(record, "selection_reason")
                for record in rejected)
        )
        self.assertFalse(
            any(_value(record, "ingestion_state") == "selected"
                for record in rejected)
        )
        self.assertTrue(
            {
                "synthetic-missing-block-type",
                "synthetic-invalid-block-type",
                "synthetic-missing-block-number",
                "synthetic-invalid-block-number",
                "synthetic-invalid-active-state",
                "synthetic-malformed-memo-ref",
            }.issubset({
                _maybe_value(record, "record_ref")
                for record in rejected
            })
        )

    def test_active_record_with_missing_memo_payload_is_rejected(self):
        project_ref = _project_ref(
            records=(
                _index_record(
                    record_ref="synthetic-fc17-missing-memo",
                    block_type="FC",
                    block_number=17,
                    active_state="active",
                    memo_payload_ref="memo-fc17-absent",
                ),
            ),
            memo_payloads={},
        )

        report = self._scan(project_ref, "synthetic-missing-memo")

        self.assertEqual(_value(report, "corpus_id"), "synthetic-missing-memo")
        self.assertEqual(_value(report, "indexed_count"), 1)
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "stale_ignored_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 1)
        self.assertEqual(_value(report, "payload_read_count"), 0)
        self.assertEqual(_value(report, "malformed_diagnostic_count"), 0)
        self.assertEqual(_value(report, "missing_memo_diagnostic_count"), 1)
        evidence = _value(report, "metadata")["offline_ingestion_evidence"]
        self.assertEqual(evidence["payload_read_count"], 0)
        self.assertEqual(evidence["missing_memo_diagnostic_count"], 1)

        records = tuple(_value(report, "records"))
        self.assertEqual(len(records), 1)
        rejected = records[0]
        self.assertEqual(_value(rejected, "record_ref"), "synthetic-fc17-missing-memo")
        self.assertEqual(_identity(rejected), ("FC", 17))
        self.assertEqual(_value(rejected, "active_state"), "active")
        self.assertEqual(_value(rejected, "memo_payload_ref"), "memo-fc17-absent")
        self.assertEqual(_value(rejected, "ingestion_state"), "rejected")
        self.assertEqual(_diagnostic_category(rejected), DIAG_MISSING_MEMO)
        self.assertIn("missing", _value(rejected, "selection_reason"))
        self.assertIn("memo", _value(rejected, "selection_reason"))

    def test_rejected_records_do_not_block_independent_active_selection(self):
        project_ref = _project_ref(
            records=(
                _index_record(
                    record_ref="synthetic-invalid-type-independent",
                    block_type="INVALID",
                    block_number=21,
                    active_state="active",
                    memo_payload_ref="memo-invalid-type-independent",
                ),
                _index_record(
                    record_ref="synthetic-fc22-missing-memo",
                    block_type="FC",
                    block_number=22,
                    active_state="active",
                    memo_payload_ref="memo-fc22-absent",
                ),
                _index_record(
                    record_ref="synthetic-fc23-active",
                    block_type="FC",
                    block_number=23,
                    active_state="active",
                    memo_payload_ref="memo-fc23-active",
                ),
            ),
            memo_payloads={
                "memo-fc23-active": _memo_payload("memo-fc23-active"),
            },
        )

        report = self._scan(project_ref, "synthetic-rejects-plus-active")

        self.assertEqual(
            _value(report, "corpus_id"),
            "synthetic-rejects-plus-active",
        )
        self.assertEqual(_value(report, "indexed_count"), 3)
        self.assertEqual(_value(report, "selected_count"), 1)
        self.assertEqual(_value(report, "stale_ignored_count"), 0)
        self.assertEqual(_value(report, "rejected_count"), 2)
        self.assertEqual(_value(report, "payload_read_count"), 1)
        self.assertEqual(_value(report, "malformed_diagnostic_count"), 1)
        self.assertEqual(_value(report, "missing_memo_diagnostic_count"), 1)

        records = tuple(_value(report, "records"))
        self.assertEqual(len(records), 3)

        selected = tuple(
            record
            for record in records
            if _value(record, "ingestion_state") == "selected"
        )
        self.assertEqual(len(selected), 1)
        self.assertEqual(_value(selected[0], "record_ref"), "synthetic-fc23-active")
        self.assertEqual(_identity(selected[0]), ("FC", 23))
        self.assertEqual(_value(selected[0], "active_state"), "active")
        self.assertEqual(_value(selected[0], "memo_payload_ref"), "memo-fc23-active")
        self.assertIsNone(_value(selected[0], "diagnostic"))
        self.assertIn("active", _value(selected[0], "selection_reason"))
        self.assertIn("current", _value(selected[0], "selection_reason"))

        rejected = {
            _value(record, "record_ref"): record
            for record in records
            if _value(record, "ingestion_state") == "rejected"
        }
        self.assertEqual(
            set(rejected),
            {
                "synthetic-invalid-type-independent",
                "synthetic-fc22-missing-memo",
            },
        )
        self.assertEqual(
            _diagnostic_category(rejected["synthetic-invalid-type-independent"]),
            DIAG_MALFORMED_INDEX,
        )
        self.assertEqual(
            _diagnostic_category(rejected["synthetic-fc22-missing-memo"]),
            DIAG_MISSING_MEMO,
        )


if __name__ == "__main__":
    unittest.main()
