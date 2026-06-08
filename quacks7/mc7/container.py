# -*- coding: utf-8 -*-
"""
S7 project directory walker -- locates block containers, symbol tables,
HW Config, and NetPro files within a Step 7 v5.x project tree.

Typical Step 7 project layout (as seen in ProLeiT S7-400 projects):

    <project>/
        ombstx/
            offline/
                BSTCNTOF.DBF        -- container registry
                BSTCNTOF.MDX
                <hex-id>/           -- one per S7 program
                    BAUSTEIN.DBF/DBT/MDX  -- block catalog
                    SUBBLK.DBF/DBT        -- per-block sections
                    links.lnk
            online/
                BSTCNTON.DBF/MDX    -- online container registry
        YDBs/
            SYMLISTS.DBF/MDX        -- symbol-table registry
            <numeric-id>/           -- per-program symbol table
                SYMLIST.DBF/MDX
        hOmSave7/                   -- HW Config / NetPro data
            <module-dirs>/          -- one per hardware module
                HOBJECT1.DBF, HATTRIB1.DBF, ...

References:
    - Stp7Toolbox (GitHub) -- project structure documentation
    - Reverse-engineered from ProLeiT Plant iT S7-400 corpus
"""

from __future__ import annotations

import os
import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import List, Optional

from quacks7.mc7.blockparse import (
    DBaseReader,
    parse_block_frame,
    parse_container_blocks,
    _find_file_icase,
    _int_field,
)
from quacks7.mc7.model import (
    BLOCK_FRAME_SOURCE_OFFLINE_STEP7,
    BLOCK_FRAME_VALIDATION_REJECTED,
    BLOCK_FRAME_VALIDATION_VALIDATED,
    BlockContainer,
    BlockFrameValidation,
    BlockFrameSource,
    BlockType,
    S7Project,
)
from quacks7.mc7.reject_log import (
    DIAG_DELETED_RECORD,
    DIAG_MALFORMED_INDEX,
    DIAG_MISSING_MEMO,
    DIAG_STALE_RECORD,
    DIAG_SUPERSEDED_RECORD,
)


# ---------------------------------------------------------------------------
# Offline STEP 7 ingestion model
# ---------------------------------------------------------------------------

OFFLINE_ACTIVE_STATE_ACTIVE = "active"
OFFLINE_ACTIVE_STATE_DELETED = "deleted"
OFFLINE_ACTIVE_STATE_OBSOLETE = "obsolete"
OFFLINE_ACTIVE_STATE_SUPERSEDED = "superseded"
OFFLINE_ACTIVE_STATE_MALFORMED = "malformed"
OFFLINE_ACTIVE_STATE_DIAGNOSTIC_ONLY = "diagnostic_only"

OFFLINE_ACTIVE_STATES = frozenset((
    OFFLINE_ACTIVE_STATE_ACTIVE,
    OFFLINE_ACTIVE_STATE_DELETED,
    OFFLINE_ACTIVE_STATE_OBSOLETE,
    OFFLINE_ACTIVE_STATE_SUPERSEDED,
    OFFLINE_ACTIVE_STATE_MALFORMED,
    OFFLINE_ACTIVE_STATE_DIAGNOSTIC_ONLY,
))

OFFLINE_INGESTION_INDEXED = "indexed"
OFFLINE_INGESTION_SELECTED = "selected"
OFFLINE_INGESTION_PAYLOAD_READ = "payload_read"
OFFLINE_INGESTION_FRAME_VALIDATED = "frame_validated"
OFFLINE_INGESTION_REJECTED = "rejected"
OFFLINE_INGESTION_EXCLUDED = "excluded"

OFFLINE_INGESTION_STATES = frozenset((
    OFFLINE_INGESTION_INDEXED,
    OFFLINE_INGESTION_SELECTED,
    OFFLINE_INGESTION_PAYLOAD_READ,
    OFFLINE_INGESTION_FRAME_VALIDATED,
    OFFLINE_INGESTION_REJECTED,
    OFFLINE_INGESTION_EXCLUDED,
))

_OFFLINE_SELECTABLE_BLOCK_TYPES = {
    BlockType.OB.name,
    BlockType.FB.name,
    BlockType.FC.name,
    BlockType.DB.name,
    BlockType.UDT.name,
}

_OFFLINE_STALE_ACTIVE_STATES = frozenset((
    OFFLINE_ACTIVE_STATE_DELETED,
    OFFLINE_ACTIVE_STATE_OBSOLETE,
    OFFLINE_ACTIVE_STATE_SUPERSEDED,
))

_OFFLINE_RECORD_PRIMARY_FIELDS = frozenset((
    "record_ref",
    "block_type",
    "block_number",
    "active_state",
    "memo_payload_ref",
    "version",
))


def _immutable_mapping_copy(value):
    if value is None:
        value = {}
    if not isinstance(value, Mapping):
        raise TypeError("expected mapping, got %s" % type(value).__name__)
    return MappingProxyType(dict(value))


def _validate_non_negative_count(name, value):
    if not isinstance(value, int) or value < 0:
        raise ValueError("invalid %s: %r" % (name, value))


@dataclass(frozen=True, slots=True)
class OfflineProjectInput:
    """Request describing a local offline STEP 7 project scan."""
    __hash__ = None

    project_ref: object
    corpus_id: str
    diagnostic_mode: bool = False
    evidence_ref: object = None
    options: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self):
        if not isinstance(self.corpus_id, str) or not self.corpus_id:
            raise ValueError("corpus_id must be a non-empty string")
        object.__setattr__(self, "diagnostic_mode", bool(self.diagnostic_mode))
        object.__setattr__(
            self,
            "options",
            _immutable_mapping_copy(self.options),
        )


@dataclass(frozen=True, slots=True)
class OfflineBlockRecord:
    """Redacted record for one offline STEP 7 block index entry."""
    __hash__ = None

    record_ref: object
    block_type: object
    block_number: object
    active_state: str
    memo_payload_ref: object
    selection_reason: str
    diagnostic: object = None
    version: object = None
    record_metadata: Mapping[str, object] = field(default_factory=dict)
    ingestion_state: str = OFFLINE_INGESTION_INDEXED
    frame_source: object = None
    frame_validation: object = None
    decode_report: object = None
    runtime_result: object = None
    execution_role: object = None
    evidence_ref: object = None

    def __post_init__(self):
        if self.active_state not in OFFLINE_ACTIVE_STATES:
            raise ValueError(
                "invalid offline active_state: %r" % (self.active_state,)
            )
        if self.ingestion_state not in OFFLINE_INGESTION_STATES:
            raise ValueError(
                "invalid offline ingestion_state: %r" %
                (self.ingestion_state,)
            )
        if not isinstance(self.selection_reason, str):
            raise TypeError("selection_reason must be a string")
        object.__setattr__(
            self,
            "record_metadata",
            _immutable_mapping_copy(self.record_metadata),
        )


@dataclass(frozen=True, slots=True)
class OfflineIngestionReport:
    """Summary of an offline STEP 7 project ingestion pass."""
    __hash__ = None

    corpus_id: str
    indexed_count: int
    selected_count: int
    stale_ignored_count: int
    rejected_count: int
    payload_read_count: int = 0
    malformed_diagnostic_count: int = 0
    missing_memo_diagnostic_count: int = 0
    records: tuple = ()
    evidence_ref: object = None
    metadata: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self):
        if not isinstance(self.corpus_id, str) or not self.corpus_id:
            raise ValueError("corpus_id must be a non-empty string")
        for name in (
                "indexed_count",
                "selected_count",
                "stale_ignored_count",
                "rejected_count",
                "payload_read_count",
                "malformed_diagnostic_count",
                "missing_memo_diagnostic_count",
        ):
            _validate_non_negative_count(name, getattr(self, name))
        object.__setattr__(self, "records", tuple(self.records))
        object.__setattr__(
            self,
            "metadata",
            _immutable_mapping_copy(self.metadata),
        )


def scan_offline_project(input):
    """Select current active offline index records for a STEP 7 project."""
    if not isinstance(input, OfflineProjectInput):
        raise TypeError("input must be OfflineProjectInput")

    index_records, metadata = _read_offline_index_records(input.project_ref)
    records, stale_ignored_count, rejected_count = _select_offline_active_records(
        index_records,
        input.evidence_ref,
        input.project_ref,
        input.diagnostic_mode,
    )
    evidence = _offline_ingestion_evidence(records)
    return OfflineIngestionReport(
        corpus_id=input.corpus_id,
        indexed_count=len(index_records),
        selected_count=sum(
            1
            for record in records
            if record.ingestion_state == OFFLINE_INGESTION_SELECTED
        ),
        stale_ignored_count=stale_ignored_count,
        rejected_count=rejected_count,
        payload_read_count=evidence["payload_read_count"],
        malformed_diagnostic_count=evidence["malformed_diagnostic_count"],
        missing_memo_diagnostic_count=evidence[
            "missing_memo_diagnostic_count"
        ],
        records=records,
        evidence_ref=input.evidence_ref,
        metadata=_offline_report_metadata(metadata, evidence),
    )


def _offline_ingestion_evidence(records):
    payload_read_count = 0
    malformed_diagnostic_count = 0
    missing_memo_diagnostic_count = 0

    for record in records:
        diagnostic_category = _offline_diagnostic_category(record.diagnostic)
        if diagnostic_category == DIAG_MALFORMED_INDEX:
            malformed_diagnostic_count += 1
        elif diagnostic_category == DIAG_MISSING_MEMO:
            missing_memo_diagnostic_count += 1

        if (
                record.ingestion_state == OFFLINE_INGESTION_SELECTED
                and record.record_metadata.get("memo_payload_present") is True):
            payload_read_count += 1

    return {
        "payload_read_count": payload_read_count,
        "malformed_diagnostic_count": malformed_diagnostic_count,
        "missing_memo_diagnostic_count": missing_memo_diagnostic_count,
        "redaction_status": "public_safe_counts_only",
        "evidence_scope": "counts_and_categories_only",
        "off_host_approval_claimed": False,
    }


def _offline_report_metadata(metadata, evidence):
    report_metadata = dict(metadata)
    report_metadata["offline_ingestion_evidence"] = dict(evidence)
    return report_metadata


def _offline_diagnostic_category(diagnostic):
    if isinstance(diagnostic, Mapping):
        return diagnostic.get("category")
    if isinstance(diagnostic, str):
        return diagnostic
    return getattr(diagnostic, "category", None)


def _select_offline_active_records(
        index_records,
        evidence_ref,
        project_ref=None,
        diagnostic_mode=False):
    active_winners = {}
    active_loser_count = 0
    stale_ignored_count = 0
    diagnostic_candidates = []
    malformed_candidates = []

    for record in index_records:
        candidate = _normalize_offline_selection_candidate(record)
        if candidate is None:
            malformed_candidates.append(
                _malformed_offline_selection_candidate(record),
            )
            continue

        active_state = candidate["active_state"]
        if active_state in _OFFLINE_STALE_ACTIVE_STATES:
            stale_ignored_count += 1
            if diagnostic_mode:
                diagnostic_candidates.append(candidate)
            continue
        if active_state != OFFLINE_ACTIVE_STATE_ACTIVE:
            continue

        identity = (candidate["block_type"], candidate["block_number"])
        winner = active_winners.get(identity)
        if winner is None:
            active_winners[identity] = candidate
            continue

        candidate_key = _offline_candidate_sort_key(candidate)
        winner_key = _offline_candidate_sort_key(winner)
        if candidate_key > winner_key:
            active_winners[identity] = candidate
        active_loser_count += 1

    records = []
    rejected_count = 0
    memo_payloads = _offline_memo_payloads(project_ref)

    for candidate in sorted(
            malformed_candidates,
            key=lambda item: item["ordinal"],
    ):
        records.append(
            _offline_malformed_record_from_candidate(
                candidate,
                evidence_ref,
            ),
        )
        rejected_count += 1

    for candidate in sorted(
            active_winners.values(),
            key=lambda item: item["ordinal"],
    ):
        memo_payload_ref = candidate["memo_payload_ref"]
        if _offline_path_candidate_missing_memo(candidate):
            records.append(
                _offline_missing_memo_record_from_candidate(
                    candidate,
                    evidence_ref,
                ),
            )
            rejected_count += 1
            continue
        if memo_payloads is not None and memo_payload_ref not in memo_payloads:
            records.append(
                _offline_missing_memo_record_from_candidate(
                    candidate,
                    evidence_ref,
                ),
            )
            rejected_count += 1
            continue
        memo_payload = None
        if memo_payloads is not None:
            memo_payload = memo_payloads[memo_payload_ref]
        record = _offline_block_record_from_candidate(
            candidate,
            evidence_ref,
            memo_payload,
        )
        if record.ingestion_state == OFFLINE_INGESTION_REJECTED:
            rejected_count += 1
        records.append(record)

    if diagnostic_mode:
        for candidate in sorted(
                diagnostic_candidates,
                key=lambda item: item["ordinal"],
        ):
            records.append(
                _offline_diagnostic_record_from_candidate(
                    candidate,
                    evidence_ref,
                ),
            )

    return (
        tuple(records),
        stale_ignored_count + active_loser_count,
        rejected_count,
    )


def _normalize_offline_selection_candidate(record):
    active_state = _normalize_offline_active_state(
        _record_value(record, "active_state", None),
    )
    block_type = _normalize_offline_block_type(
        _record_value(record, "block_type", None),
    )
    block_number = _normalize_non_negative_int(
        _record_value(record, "block_number", None),
    )
    memo_payload_ref = _record_value(record, "memo_payload_ref", None)
    record_ref = _record_value(record, "record_ref", None)
    ordinal = _normalize_non_negative_int(_record_value(record, "ordinal", 0))

    if (
            active_state is None
            or block_type is None
            or block_number is None
            or not isinstance(record_ref, str)
            or not record_ref
            or not isinstance(memo_payload_ref, str)
            or not memo_payload_ref):
        return None

    return {
        "record_ref": record_ref,
        "block_type": block_type,
        "block_number": block_number,
        "active_state": active_state,
        "memo_payload_ref": memo_payload_ref,
        "version": _record_value(record, "version", None),
        "ordinal": 0 if ordinal is None else ordinal,
        "metadata": _offline_record_metadata(record),
    }


def _malformed_offline_selection_candidate(record):
    raw_active_state = _record_value(record, "active_state", None)
    raw_block_type = _record_value(record, "block_type", None)
    raw_block_number = _record_value(record, "block_number", None)
    raw_memo_payload_ref = _record_value(record, "memo_payload_ref", None)
    raw_record_ref = _record_value(record, "record_ref", None)
    ordinal = _normalize_non_negative_int(_record_value(record, "ordinal", 0))
    if ordinal is None:
        ordinal = 0

    malformed_fields = []
    active_state = _normalize_offline_active_state(raw_active_state)
    block_type = _normalize_offline_block_type(raw_block_type)
    block_number = _normalize_non_negative_int(raw_block_number)

    if active_state is None:
        malformed_fields.append("active_state")
        active_state = OFFLINE_ACTIVE_STATE_MALFORMED
    if block_type is None:
        malformed_fields.append("block_type")
        block_type = raw_block_type
    if block_number is None:
        malformed_fields.append("block_number")
        block_number = raw_block_number
    if not isinstance(raw_record_ref, str) or not raw_record_ref:
        malformed_fields.append("record_ref")
        record_ref = "malformed-index-record-%d" % ordinal
    else:
        record_ref = raw_record_ref
    if not isinstance(raw_memo_payload_ref, str) or not raw_memo_payload_ref:
        malformed_fields.append("memo_payload_ref")

    return {
        "record_ref": record_ref,
        "block_type": block_type,
        "block_number": block_number,
        "active_state": active_state,
        "memo_payload_ref": raw_memo_payload_ref,
        "version": _record_value(record, "version", None),
        "ordinal": ordinal,
        "metadata": _offline_record_metadata(record),
        "malformed_fields": tuple(malformed_fields),
    }


def _normalize_offline_active_state(value):
    if not isinstance(value, str):
        return None
    active_state = value.strip().lower()
    if active_state not in OFFLINE_ACTIVE_STATES:
        return None
    return active_state


def _normalize_offline_block_type(value):
    if isinstance(value, BlockType):
        block_type = value.name
    elif isinstance(value, str):
        value = value.strip()
        if not value:
            return None
        if value.isdigit():
            try:
                block_type = BlockType(int(value)).name
            except ValueError:
                return None
        else:
            block_type = value.upper()
    elif isinstance(value, int) and not isinstance(value, bool):
        try:
            block_type = BlockType(value).name
        except ValueError:
            return None
    else:
        return None

    if block_type not in _OFFLINE_SELECTABLE_BLOCK_TYPES:
        return None
    return block_type


def _normalize_non_negative_int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        value = value.strip()
        if not value.isdigit():
            return None
        number = int(value)
    else:
        return None
    if number < 0:
        return None
    return number


def _normalize_offline_version(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        value = value.strip()
        if value.isdigit():
            return int(value)
    return None


def _offline_candidate_sort_key(candidate):
    version = _normalize_offline_version(candidate["version"])
    if version is not None:
        return (1, version, candidate["ordinal"])
    return (0, candidate["ordinal"], candidate["ordinal"])


def _offline_block_record_from_candidate(
        candidate,
        evidence_ref,
        memo_payload=None):
    frame_source, frame_validation = _offline_payload_frame(
        candidate,
        memo_payload,
    )
    frame_rejection = _offline_payload_frame_rejection(
        candidate,
        frame_validation,
    )
    if frame_rejection is not None:
        return OfflineBlockRecord(
            record_ref=candidate["record_ref"],
            block_type=candidate["block_type"],
            block_number=candidate["block_number"],
            active_state=candidate["active_state"],
            memo_payload_ref=candidate["memo_payload_ref"],
            selection_reason=frame_rejection,
            diagnostic={"category": DIAG_MALFORMED_INDEX},
            version=candidate["version"],
            record_metadata=_offline_selected_record_metadata(
                candidate,
                memo_payload,
            ),
            ingestion_state=OFFLINE_INGESTION_REJECTED,
            frame_source=frame_source,
            frame_validation=frame_validation,
            evidence_ref=evidence_ref,
        )

    return OfflineBlockRecord(
        record_ref=candidate["record_ref"],
        block_type=candidate["block_type"],
        block_number=candidate["block_number"],
        active_state=candidate["active_state"],
        memo_payload_ref=candidate["memo_payload_ref"],
        selection_reason="active current index record",
        diagnostic=None,
        version=candidate["version"],
        record_metadata=_offline_selected_record_metadata(
            candidate,
            memo_payload,
        ),
        ingestion_state=OFFLINE_INGESTION_SELECTED,
        frame_source=frame_source,
        frame_validation=frame_validation,
        evidence_ref=evidence_ref,
    )


def _offline_payload_frame(candidate, memo_payload):
    if not isinstance(memo_payload, Mapping):
        return None, None
    if "compiled_payload" not in memo_payload:
        return None, None

    payload_ref = memo_payload["compiled_payload"]
    source = BlockFrameSource(
        source_kind=BLOCK_FRAME_SOURCE_OFFLINE_STEP7,
        source_ref=candidate["memo_payload_ref"],
        payload_ref=payload_ref,
        offline_record_ref=candidate["record_ref"],
    )
    try:
        validation = parse_block_frame(source)
    except (OSError, TypeError, ValueError):
        validation = _offline_rejected_frame_validation(
            "malformed offline block frame payload",
        )
    return source, validation


def _offline_rejected_frame_validation(diagnostic):
    return BlockFrameValidation(
        status=BLOCK_FRAME_VALIDATION_REJECTED,
        block_type=None,
        block_number=None,
        language_marker=None,
        properties={},
        version=None,
        declared_block_length=None,
        declared_body_length=None,
        observed_body_length=None,
        local_data_size=None,
        body_ref=None,
        footer_metadata={},
        diagnostic=diagnostic,
    )


def _offline_payload_frame_rejection(candidate, validation):
    if validation is None:
        return None
    if validation.status != BLOCK_FRAME_VALIDATION_VALIDATED:
        return "malformed offline block frame"

    validation_identity = (
        _offline_validation_block_type_name(validation.block_type),
        validation.block_number,
    )
    candidate_identity = (
        candidate["block_type"],
        candidate["block_number"],
    )
    if validation_identity != candidate_identity:
        return "offline index identity mismatch with block frame"
    return None


def _offline_validation_block_type_name(block_type):
    if isinstance(block_type, BlockType):
        return block_type.name
    try:
        return BlockType(block_type).name
    except (TypeError, ValueError):
        return block_type


def _offline_missing_memo_record_from_candidate(candidate, evidence_ref):
    return OfflineBlockRecord(
        record_ref=candidate["record_ref"],
        block_type=candidate["block_type"],
        block_number=candidate["block_number"],
        active_state=candidate["active_state"],
        memo_payload_ref=candidate["memo_payload_ref"],
        selection_reason="missing memo payload for active current index record",
        diagnostic={"category": DIAG_MISSING_MEMO},
        version=candidate["version"],
        record_metadata=candidate["metadata"],
        ingestion_state=OFFLINE_INGESTION_REJECTED,
        evidence_ref=evidence_ref,
    )


def _offline_malformed_record_from_candidate(candidate, evidence_ref):
    return OfflineBlockRecord(
        record_ref=candidate["record_ref"],
        block_type=candidate["block_type"],
        block_number=candidate["block_number"],
        active_state=candidate["active_state"],
        memo_payload_ref=candidate["memo_payload_ref"],
        selection_reason="malformed offline index record",
        diagnostic={
            "category": DIAG_MALFORMED_INDEX,
            "fields": candidate["malformed_fields"],
        },
        version=candidate["version"],
        record_metadata=candidate["metadata"],
        ingestion_state=OFFLINE_INGESTION_REJECTED,
        evidence_ref=evidence_ref,
    )


def _offline_diagnostic_record_from_candidate(candidate, evidence_ref):
    return OfflineBlockRecord(
        record_ref=candidate["record_ref"],
        block_type=candidate["block_type"],
        block_number=candidate["block_number"],
        active_state=candidate["active_state"],
        memo_payload_ref=candidate["memo_payload_ref"],
        selection_reason="diagnostic-only stale offline index record",
        diagnostic={
            "category": _offline_stale_diagnostic_category(
                candidate["active_state"],
            ),
        },
        version=candidate["version"],
        record_metadata=candidate["metadata"],
        ingestion_state=OFFLINE_INGESTION_EXCLUDED,
        evidence_ref=evidence_ref,
    )


def _offline_stale_diagnostic_category(active_state):
    if active_state == OFFLINE_ACTIVE_STATE_DELETED:
        return DIAG_DELETED_RECORD
    if active_state == OFFLINE_ACTIVE_STATE_SUPERSEDED:
        return DIAG_SUPERSEDED_RECORD
    return DIAG_STALE_RECORD


def _offline_memo_payloads(project_ref):
    if not isinstance(project_ref, Mapping):
        return None
    memo_payloads = project_ref.get("memo_payloads", {})
    if not isinstance(memo_payloads, Mapping):
        return {}
    return memo_payloads


def _offline_path_candidate_missing_memo(candidate):
    metadata = candidate["metadata"]
    return (
        metadata.get("source") == "baustein_dbf"
        and metadata.get("memo_payload_present") is not True
    )


def _offline_selected_record_metadata(candidate, memo_payload):
    metadata = dict(candidate["metadata"])
    if memo_payload is not None:
        metadata.update(_offline_memo_payload_metadata(memo_payload))
    return metadata


def _offline_memo_payload_metadata(memo_payload):
    metadata = {
        "memo_payload_present": True,
        "memo_payload_has_compiled_payload": False,
    }
    if isinstance(memo_payload, Mapping):
        if "payload_ref" in memo_payload:
            metadata["memo_payload_payload_ref"] = memo_payload["payload_ref"]
        if "fixture_kind" in memo_payload:
            metadata["memo_payload_fixture_kind"] = memo_payload["fixture_kind"]
        metadata["memo_payload_has_compiled_payload"] = (
            "compiled_payload" in memo_payload
        )
    return metadata


def _offline_record_metadata(record):
    if not isinstance(record, Mapping):
        return {}
    return {
        key: value
        for key, value in record.items()
        if key not in _OFFLINE_RECORD_PRIMARY_FIELDS
    }


def _read_offline_index_records(project_ref):
    if isinstance(project_ref, Mapping) and "index_records" in project_ref:
        return _read_synthetic_index_records(project_ref)
    return _read_project_path_index_records(project_ref)


def _read_synthetic_index_records(project_ref):
    records = tuple(
        _normalize_synthetic_index_record(record, ordinal)
        for ordinal, record in enumerate(project_ref["index_records"])
    )
    metadata = {
        "index_reader_source": "synthetic_mapping",
        "indexed_count": len(records),
        "container_count": 0,
        "containers": (),
        "sequential_memo_payloads_scanned": False,
    }
    return records, metadata


def _read_project_path_index_records(project_ref):
    project_dir = os.fspath(project_ref)
    container_dirs = tuple(find_offline_containers(project_dir))
    records = []
    containers = []

    for container_dir in container_dirs:
        container_records, container_metadata = _read_container_index_records(
            container_dir,
        )
        records.extend(container_records)
        containers.append(_immutable_mapping_copy(container_metadata))

    metadata = {
        "index_reader_source": "step7_project_path",
        "project_path": "<redacted-local-path>",
        "indexed_count": len(records),
        "container_count": len(containers),
        "containers": tuple(containers),
        "sequential_memo_payloads_scanned": False,
    }
    return tuple(records), metadata


def _read_container_index_records(container_dir):
    dbf_path = _find_file_icase(container_dir, "BAUSTEIN.DBF")
    dbt_path = _find_file_icase(container_dir, "BAUSTEIN.DBT")
    if not dbf_path:
        return (), {
            "container_id": os.path.basename(container_dir),
            "container_path": "<redacted-local-path>",
            "baustein_dbf": None,
            "active_row_count": 0,
        }

    reader = DBaseReader(dbf_path)
    rows = tuple(reader.read_records())
    memo_reader = _baustein_memo_reader(dbf_path, dbt_path)
    records = []
    for ordinal, row in enumerate(rows):
        record = _normalize_baustein_index_record(row, container_dir, ordinal)
        record.update(_baustein_memo_payload_evidence(memo_reader, record))
        records.append(record)
    records = tuple(records)
    metadata = {
        "container_id": os.path.basename(container_dir),
        "container_path": "<redacted-local-path>",
        "baustein_dbf": "<redacted-local-path>",
        "active_row_count": len(records),
    }
    return records, metadata


def _baustein_memo_reader(dbf_path, dbt_path):
    if not dbt_path:
        return None
    try:
        return DBaseReader(dbf_path, dbt_path)
    except Exception:
        return None


def _normalize_synthetic_index_record(record, ordinal):
    return {
        "record_ref": _record_value(record, "record_ref", ordinal),
        "block_type": _record_value(record, "block_type", None),
        "block_number": _record_value(record, "block_number", None),
        "active_state": _record_value(
            record,
            "active_state",
            OFFLINE_ACTIVE_STATE_ACTIVE,
        ),
        "memo_payload_ref": _record_value(record, "memo_payload_ref", None),
        "version": _record_value(record, "version", None),
        "source": "synthetic_mapping",
        "ordinal": ordinal,
    }


def _normalize_baustein_index_record(row, container_dir, ordinal):
    record_ref = "%s:%d" % (os.path.basename(container_dir), ordinal)
    return {
        "record_ref": record_ref,
        "block_type": _stripped_record_value(row, "TYP"),
        "block_number": _stripped_record_value(row, "NUMMER"),
        "active_state": OFFLINE_ACTIVE_STATE_ACTIVE,
        "memo_payload_ref": _stripped_record_value(row, "SUBBLOCKS"),
        "version": None,
        "source": "baustein_dbf",
        "container_id": os.path.basename(container_dir),
        "ordinal": ordinal,
    }


def _baustein_memo_payload_evidence(reader, record):
    memo_payload_ref = record.get("memo_payload_ref")
    if not isinstance(memo_payload_ref, str) or not memo_payload_ref:
        return {}
    if reader is None:
        return {
            "memo_payload_present": False,
            "memo_payload_has_compiled_payload": False,
        }
    memo_payload = _baustein_read_complete_memo(reader, memo_payload_ref)
    if memo_payload is None:
        return {
            "memo_payload_present": False,
            "memo_payload_has_compiled_payload": False,
        }
    return {
        "memo_payload_present": True,
        "memo_payload_has_compiled_payload": False,
    }


def _baustein_read_complete_memo(reader, pointer_str):
    ptr_stripped = pointer_str.strip()
    if not ptr_stripped or ptr_stripped == "0":
        return None
    dbt_path = getattr(reader, "dbt_path", None)
    if not dbt_path or not os.path.isfile(dbt_path):
        return None

    try:
        block_num = int(ptr_stripped)
    except (TypeError, ValueError):
        return None
    if block_num <= 0:
        return None

    block_size = getattr(reader, "_memo_block_size", 512)
    marker = getattr(reader, "MEMO_BINARY_MARKER", 0x0008FFFF)
    try:
        with open(dbt_path, "rb") as f:
            f.seek(block_size * block_num)
            memo_hdr = f.read(8)
            if len(memo_hdr) != 8:
                return None
            memo_type, memo_len = struct.unpack("<II", memo_hdr)
            if memo_type != marker:
                return None
            if memo_len <= 0 or memo_len > 100_000_000:
                return None
            memo_payload = f.read(memo_len)
    except (OSError, struct.error):
        return None

    if len(memo_payload) != memo_len:
        return None
    return memo_payload


def _record_value(record, name, default):
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


def _stripped_record_value(record, name):
    value = _record_value(record, name, None)
    if isinstance(value, str):
        value = value.strip()
    return value


# ---------------------------------------------------------------------------
# BSTCNTOF.DBF -- container registry
# ---------------------------------------------------------------------------

class ContainerRegistryEntry:
    """One row from BSTCNTOF.DBF (the offline container registry)."""
    __slots__ = (
        "container_id", "name", "link_id",
        "anzfb", "anzfc", "anzdb", "anzob",
        "anzsfb", "anzsfc", "anzudt", "anzvat",
    )

    def __init__(self, **kwargs):
        for slot in self.__slots__:
            setattr(self, slot, kwargs.get(slot))

    def __repr__(self) -> str:
        return f"ContainerRegistryEntry({self.container_id!r}, {self.name!r})"


def read_container_registry(offline_dir: str) -> List[ContainerRegistryEntry]:
    """
    Read BSTCNTOF.DBF to discover which subdirectories hold block containers.

    Args:
        offline_dir: path to ombstx/offline/

    Returns:
        List of ContainerRegistryEntry.
    """
    dbf_path = _find_file_icase(offline_dir, "BSTCNTOF.DBF")
    if not dbf_path:
        return []

    reader = DBaseReader(dbf_path)
    records = reader.read_records()

    result = []
    for row in records:
        entry = ContainerRegistryEntry(
            container_id=row.get("ID", "").strip(),
            name=row.get("NAME", "").strip(),
            link_id=_int_field(row, "LINK_ID"),
            anzfb=_int_field(row, "ANZFB"),
            anzfc=_int_field(row, "ANZFC"),
            anzdb=_int_field(row, "ANZDB"),
            anzob=_int_field(row, "ANZOB"),
            anzsfb=_int_field(row, "ANZSFB"),
            anzsfc=_int_field(row, "ANZSFC"),
            anzudt=_int_field(row, "ANZUDT"),
            anzvat=_int_field(row, "ANZVAT"),
        )
        result.append(entry)
    return result


# ---------------------------------------------------------------------------
# Project directory scanner
# ---------------------------------------------------------------------------

def find_offline_containers(project_dir: str) -> List[str]:
    """
    Find all offline container directories within a project.

    Returns a list of absolute paths to directories that contain
    BAUSTEIN.DBF (i.e., valid block containers).
    """
    offline_dir = _find_subdir_icase(project_dir, "ombstx", "offline")
    if not offline_dir:
        return []

    containers = []
    for entry in sorted(os.listdir(offline_dir)):
        subdir = os.path.join(offline_dir, entry)
        if not os.path.isdir(subdir):
            continue
        # Check if this directory has a BAUSTEIN.DBF
        baustein = _find_file_icase(subdir, "BAUSTEIN.DBF")
        if baustein:
            containers.append(subdir)
    return containers


def find_symbol_table_dirs(project_dir: str) -> List[str]:
    """
    Find all symbol table directories (YDBs/<id>/ with SYMLIST.DBF).

    Returns list of absolute paths to directories containing SYMLIST.DBF.
    """
    ydbs_dir = _find_subdir_icase(project_dir, "YDBs")
    if not ydbs_dir:
        return []

    result = []
    for entry in sorted(os.listdir(ydbs_dir)):
        subdir = os.path.join(ydbs_dir, entry)
        if not os.path.isdir(subdir):
            continue
        symlist = _find_file_icase(subdir, "SYMLIST.DBF")
        if symlist:
            result.append(subdir)
    return result


def find_hw_config_dirs(project_dir: str) -> List[str]:
    """
    Locate HW Config / SDB data directories.

    These are under hOmSave7/ and contain HOBJECT1.DBF, HATTRIB1.DBF, etc.
    We only locate them here -- actual parsing is deferred to Session 3.
    """
    homsave_dir = _find_subdir_icase(project_dir, "hOmSave7")
    if not homsave_dir:
        return []

    result = []
    for entry in sorted(os.listdir(homsave_dir)):
        subdir = os.path.join(homsave_dir, entry)
        if not os.path.isdir(subdir):
            continue
        # Check for HOBJECT1.DBF -- signature of a HW Config module
        hobject = _find_file_icase(subdir, "HOBJECT1.DBF")
        if hobject:
            result.append(subdir)
    return result


def find_netpro_files(project_dir: str) -> List[str]:
    """
    Locate NetPro connection table files.

    NetPro data is typically in hOmSave7/ subdirectories with
    HRELATI1.DBF files, or sometimes as separate .net files.
    Only locates -- no parsing in S1.
    """
    homsave_dir = _find_subdir_icase(project_dir, "hOmSave7")
    if not homsave_dir:
        return []

    result = []
    for entry in sorted(os.listdir(homsave_dir)):
        subdir = os.path.join(homsave_dir, entry)
        if not os.path.isdir(subdir):
            continue
        hrelati = _find_file_icase(subdir, "HRELATI1.DBF")
        if hrelati:
            result.append(hrelati)
    return result


# ---------------------------------------------------------------------------
# Top-level project parser
# ---------------------------------------------------------------------------

def parse_s7_project(project_dir: str) -> S7Project:
    """
    Parse an entire S7 project directory.

    Discovers all containers, parses all blocks, locates symbol tables,
    HW Config, and NetPro files.

    Args:
        project_dir: root path of the Step 7 project (the directory
                     containing ombstx/, YDBs/, hOmSave7/, etc.)

    Returns:
        S7Project with all containers and blocks populated.
    """
    project = S7Project(project_dir)

    # 1. Find and parse block containers
    container_dirs = find_offline_containers(project_dir)
    for cdir in container_dirs:
        container_id = os.path.basename(cdir)
        blocks = parse_container_blocks(cdir)
        if blocks:
            container = BlockContainer(
                container_id=container_id,
                name="",  # Could read from BSTCNTOF if needed
                blocks=blocks,
                source_dir=cdir,
            )
            project.containers.append(container)

    # 2. Load symbol tables
    from quacks7.mc7.symbols import load_symbol_table
    sym_dirs = find_symbol_table_dirs(project_dir)
    for sdir in sym_dirs:
        st = load_symbol_table(sdir)
        if st and st.entries:
            project.symbol_tables.append(st)

    # 3. Locate HW Config and NetPro (no parsing)
    project.hw_config_dirs = find_hw_config_dirs(project_dir)
    project.netpro_files = find_netpro_files(project_dir)

    return project


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _find_subdir_icase(base: str, *parts: str) -> Optional[str]:
    """
    Walk a directory path case-insensitively.

    E.g. _find_subdir_icase("/project", "ombstx", "offline") will match
    /project/ombstx/offline/ even if the actual case is OMBSTX/OFFLINE.
    """
    current = base
    for part in parts:
        if not os.path.isdir(current):
            return None
        part_lower = part.lower()
        found = None
        for entry in os.listdir(current):
            if entry.lower() == part_lower:
                found = os.path.join(current, entry)
                break
        if found is None:
            return None
        current = found
    return current if os.path.isdir(current) else None
