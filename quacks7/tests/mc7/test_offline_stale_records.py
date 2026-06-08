# -*- coding: utf-8 -*-
"""RED tests for stale offline STEP 7 record handling.

Fixtures in this module are synthetic in-memory index records and payload
references only. They intentionally avoid retained project bytes, AWL/STL,
plant identifiers, raw MC7 payloads, and copied opcode tables.
"""

from __future__ import annotations

import unittest

from quacks7.mc7 import container
from quacks7.mc7.reject_log import (
    DIAG_DELETED_RECORD,
    DIAG_STALE_RECORD,
    DIAG_SUPERSEDED_RECORD,
)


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


def _project_ref(records, memo_payloads=None):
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
        "sequential_memo_payloads": (),
    }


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


class TestOfflineStaleRecordHandling(unittest.TestCase):
    """Offline ingestion excludes stale records from executable selection."""

    def _scan(self, project_ref, corpus_id, diagnostic_mode=False):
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
            diagnostic_mode=diagnostic_mode,
        )
        report = scan_offline_project(request)

        self.assertIsInstance(report, OfflineIngestionReport)
        for record in _value(report, "records"):
            self.assertIsInstance(record, OfflineBlockRecord)
        return report

    def test_default_mode_excludes_deleted_obsolete_and_superseded_records(self):
        project_ref = _project_ref((
            _index_record(
                "synthetic-fc8-deleted",
                "FC",
                8,
                "deleted",
                "memo-fc8-deleted",
                version=1,
            ),
            _index_record(
                "synthetic-fc9-obsolete",
                "FC",
                9,
                "obsolete",
                "memo-fc9-obsolete",
                version=1,
            ),
            _index_record(
                "synthetic-fc10-superseded",
                "FC",
                10,
                "superseded",
                "memo-fc10-superseded",
                version=1,
            ),
        ))

        report = self._scan(project_ref, "synthetic-stale-default")

        self.assertEqual(_value(report, "corpus_id"), "synthetic-stale-default")
        self.assertEqual(_value(report, "indexed_count"), 3)
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "stale_ignored_count"), 3)
        self.assertEqual(_value(report, "rejected_count"), 0)
        self.assertEqual(tuple(_value(report, "records")), ())

    def test_default_mode_selects_active_current_record_not_history(self):
        project_ref = _project_ref((
            _index_record(
                "synthetic-fb4-obsolete",
                "FB",
                4,
                "obsolete",
                "memo-fb4-obsolete",
                version=1,
            ),
            _index_record(
                "synthetic-fb4-superseded",
                "FB",
                4,
                "superseded",
                "memo-fb4-superseded",
                version=2,
            ),
            _index_record(
                "synthetic-fb4-deleted",
                "FB",
                4,
                "deleted",
                "memo-fb4-deleted",
                version=3,
            ),
            _index_record(
                "synthetic-fb4-active-current",
                "FB",
                4,
                "active",
                "memo-fb4-active-current",
                version=4,
            ),
        ))

        report = self._scan(project_ref, "synthetic-active-over-history")

        self.assertEqual(_value(report, "corpus_id"), "synthetic-active-over-history")
        self.assertEqual(_value(report, "indexed_count"), 4)
        self.assertEqual(_value(report, "selected_count"), 1)
        self.assertEqual(_value(report, "stale_ignored_count"), 3)
        self.assertEqual(_value(report, "rejected_count"), 0)

        records = tuple(_value(report, "records"))
        self.assertEqual(len(records), 1)
        selected = records[0]
        self.assertEqual(_identity(selected), ("FB", 4))
        self.assertEqual(_value(selected, "active_state"), "active")
        self.assertEqual(
            _value(selected, "memo_payload_ref"),
            "memo-fb4-active-current",
        )
        self.assertEqual(_value(selected, "ingestion_state"), "selected")
        self.assertIsNone(_value(selected, "diagnostic"))
        self.assertIn("active", _value(selected, "selection_reason"))
        self.assertIn("current", _value(selected, "selection_reason"))

    def test_diagnostic_mode_returns_stale_records_as_non_executable_records(self):
        project_ref = _project_ref((
            _index_record(
                "synthetic-ob1-deleted",
                "OB",
                1,
                "deleted",
                "memo-ob1-deleted",
                version=1,
            ),
            _index_record(
                "synthetic-ob1-obsolete",
                "OB",
                1,
                "obsolete",
                "memo-ob1-obsolete",
                version=2,
            ),
            _index_record(
                "synthetic-ob1-superseded",
                "OB",
                1,
                "superseded",
                "memo-ob1-superseded",
                version=3,
            ),
        ))

        report = self._scan(
            project_ref,
            "synthetic-stale-diagnostic",
            diagnostic_mode=True,
        )

        self.assertEqual(_value(report, "corpus_id"), "synthetic-stale-diagnostic")
        self.assertEqual(_value(report, "indexed_count"), 3)
        self.assertEqual(_value(report, "selected_count"), 0)
        self.assertEqual(_value(report, "stale_ignored_count"), 3)
        self.assertEqual(_value(report, "rejected_count"), 0)

        records = tuple(_value(report, "records"))
        self.assertEqual(len(records), 3)
        self.assertEqual(
            {_value(record, "record_ref") for record in records},
            {
                "synthetic-ob1-deleted",
                "synthetic-ob1-obsolete",
                "synthetic-ob1-superseded",
            },
        )
        self.assertEqual(
            {_value(record, "active_state") for record in records},
            {"deleted", "obsolete", "superseded"},
        )
        self.assertTrue(
            all(_identity(record) == ("OB", 1) for record in records)
        )
        self.assertTrue(
            all(_value(record, "ingestion_state") == "excluded"
                for record in records)
        )
        self.assertTrue(
            all("diagnostic" in _value(record, "selection_reason")
                for record in records)
        )
        self.assertEqual(
            {
                _value(record, "record_ref"): _diagnostic_category(record)
                for record in records
            },
            {
                "synthetic-ob1-deleted": DIAG_DELETED_RECORD,
                "synthetic-ob1-obsolete": DIAG_STALE_RECORD,
                "synthetic-ob1-superseded": DIAG_SUPERSEDED_RECORD,
            },
        )

    def test_diagnostic_mode_keeps_history_out_of_selected_executable_count(self):
        project_ref = _project_ref((
            _index_record(
                "synthetic-fc21-active",
                "FC",
                21,
                "active",
                "memo-fc21-active",
                version=4,
            ),
            _index_record(
                "synthetic-fc21-deleted",
                "FC",
                21,
                "deleted",
                "memo-fc21-deleted",
                version=1,
            ),
            _index_record(
                "synthetic-fc21-obsolete",
                "FC",
                21,
                "obsolete",
                "memo-fc21-obsolete",
                version=2,
            ),
            _index_record(
                "synthetic-fc21-superseded",
                "FC",
                21,
                "superseded",
                "memo-fc21-superseded",
                version=3,
            ),
        ))

        report = self._scan(
            project_ref,
            "synthetic-active-plus-diagnostics",
            diagnostic_mode=True,
        )

        self.assertEqual(
            _value(report, "corpus_id"),
            "synthetic-active-plus-diagnostics",
        )
        self.assertEqual(_value(report, "indexed_count"), 4)
        self.assertEqual(_value(report, "selected_count"), 1)
        self.assertEqual(_value(report, "stale_ignored_count"), 3)
        self.assertEqual(_value(report, "rejected_count"), 0)

        records = tuple(_value(report, "records"))
        self.assertEqual(len(records), 4)

        executable_records = tuple(
            record
            for record in records
            if _value(record, "diagnostic") is None
        )
        diagnostic_records = tuple(
            record
            for record in records
            if _value(record, "diagnostic") is not None
        )

        self.assertEqual(len(executable_records), 1)
        selected = executable_records[0]
        self.assertEqual(_identity(selected), ("FC", 21))
        self.assertEqual(_value(selected, "record_ref"), "synthetic-fc21-active")
        self.assertEqual(_value(selected, "active_state"), "active")
        self.assertEqual(_value(selected, "ingestion_state"), "selected")
        self.assertIn("active", _value(selected, "selection_reason"))
        self.assertIn("current", _value(selected, "selection_reason"))

        self.assertEqual(len(diagnostic_records), 3)
        self.assertTrue(
            all(_identity(record) == ("FC", 21) for record in diagnostic_records)
        )
        self.assertTrue(
            all(_value(record, "ingestion_state") == "excluded"
                for record in diagnostic_records)
        )
        self.assertEqual(
            {
                _value(record, "record_ref"): _diagnostic_category(record)
                for record in diagnostic_records
            },
            {
                "synthetic-fc21-deleted": DIAG_DELETED_RECORD,
                "synthetic-fc21-obsolete": DIAG_STALE_RECORD,
                "synthetic-fc21-superseded": DIAG_SUPERSEDED_RECORD,
            },
        )


if __name__ == "__main__":
    unittest.main()
