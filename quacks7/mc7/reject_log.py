# -*- coding: utf-8 -*-
#
# QuackS7 — hard-reject / non-commit logger (local-only, never committed).
#
# When the download-ended (0x1C) handler or the _INSE activation path
# rejects a block without committing it, this module writes a structured
# JSONL record to a gitignored local directory so every failing block can
# be triaged by stage and exception in one pass.
#
# Output path: /var/lib/quacks7/reject-log/rejects.jsonl
#   (falls back to ~/.local/share/quacks7/reject-log/rejects.jsonl on
#   permission error)
#
# The directory and JSONL path are listed in .gitignore — MC7 bytes are
# employer-proprietary code (risk R-0011) and must never be committed or
# pushed.  The raw bytes land in a sibling file keyed by sha256 hash, also
# in the same gitignored directory.
#
# JSONL record fields (all strings / numbers for jq-friendly aggregation):
#   timestamp      ISO-8601 wall-clock time of the reject event
#   block_type     human label, e.g. "OB", "FC", "FB", "DB"
#   block_number   integer
#   stage          categorised failure stage (see STAGE_* constants below)
#   exc_type       exception class name, e.g. "KeyError" (empty string if none)
#   exc_msg        exception str() (empty string if none)
#   load_memory_length   integer bytes as declared in the request-download
#   mc7_length     integer bytes as declared in the request-download
#   arrived_bytes  integer bytes actually received
#   mc7_sha256     sha256 hex digest of the full arrived bytes
#
# Stage categories (record the one that first fires):
#   cotp_framing         COTP / S7 header undecodable
#   header_pp_signature  load-memory pp-header missing or corrupt
#   length_mismatch      declared lengths don't match arrived bytes
#   disasm_gap           opcode coverage gap (already in gap_log; cross-ref)
#   awl_pipeline_keyerror  KeyError inside the AWL/pipeline stage
#   awl_pipeline_error   other LiveCodeIngestError during pipeline
#   udt_nonzero_body     UDT block has unexpected body bytes
#   commit_failure       shadow-CPU build or _commit_activation_targets failed
#   insert_rejected      _INSE arrived with no matching staged activation
#   unknown              uncategorised exception
#
# Cross-reference: quacks7/mc7/gap_log.py — disasm-gap events go there;
# this module covers every OTHER hard-reject path.  disasm_gap stage is
# recorded here as a cross-reference pointer only (the bytes are NOT
# re-dumped; gap_log already has them).
#

from __future__ import annotations

import hashlib
import json
import logging
import os
import pathlib
import time
from collections import namedtuple
from typing import Optional

LOG = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Stage constants — use these as the ``stage`` argument to record_reject().
# ---------------------------------------------------------------------------
STAGE_COTP_FRAMING = "cotp_framing"
STAGE_HEADER_PP_SIGNATURE = "header_pp_signature"
STAGE_LENGTH_MISMATCH = "length_mismatch"
STAGE_DISASM_GAP = "disasm_gap"          # cross-ref only; bytes in gap_log
STAGE_AWL_PIPELINE_KEYERROR = "awl_pipeline_keyerror"
STAGE_AWL_PIPELINE_ERROR = "awl_pipeline_error"
STAGE_UDT_NONZERO_BODY = "udt_nonzero_body"
STAGE_COMMIT_FAILURE = "commit_failure"
STAGE_INSERT_REJECTED = "insert_rejected"
STAGE_UNKNOWN = "unknown"

# ---------------------------------------------------------------------------
# Shared MC7 diagnostic categories.
#
# These constants describe stable failure categories used by MC7 decode,
# runtime, offline-ingest, S7comm, and evidence/reporting paths.  They are
# intentionally separate from the legacy STAGE_* reject-log values above.
# ---------------------------------------------------------------------------
DIAG_UNSUPPORTED_INSTRUCTION_ENCODING = "unsupported_instruction_encoding"
DIAG_UNSUPPORTED_BLOCK_CLASS = "unsupported_block_class"
DIAG_MALFORMED_POINTER = "malformed_pointer"
DIAG_OUT_OF_BOUNDS_MEMORY_ACCESS = "out_of_bounds_memory_access"
DIAG_INCOMPLETE_BLOCK_TRANSFER_PAYLOAD = "incomplete_block_transfer_payload"
DIAG_MALFORMED_INDEX = "malformed_index"
DIAG_NESTING_OVERFLOW = "nesting_overflow"
DIAG_MISSING_MEMO = "missing_memo"
DIAG_STALE_RECORD = "stale_record"
DIAG_DELETED_RECORD = "deleted_record"
DIAG_SUPERSEDED_RECORD = "superseded_record"
DIAG_PROTECTED_BLOCK_EXCLUDED = "protected_block_excluded"
DIAG_ENCRYPTED_BLOCK_EXCLUDED = "encrypted_block_excluded"
DIAG_SYSTEM_BLOCK_EXCLUDED = "system_block_excluded"
DIAG_LIBRARY_BLOCK_EXCLUDED = "library_block_excluded"
DIAG_SDB_BLOCK_EXCLUDED = "sdb_block_excluded"
DIAG_S7_1200_1500_EXCLUDED = "s7_1200_1500_excluded"
DIAG_EXECUTION_MISMATCH = "execution_mismatch"
DIAG_REDACTION_FAILURE = "redaction_failure"
DIAG_BOUNDARY_CLASSIFICATION = "boundary_classification"

MC7_DIAGNOSTIC_CATEGORIES = (
    DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
    DIAG_UNSUPPORTED_BLOCK_CLASS,
    DIAG_MALFORMED_POINTER,
    DIAG_OUT_OF_BOUNDS_MEMORY_ACCESS,
    DIAG_INCOMPLETE_BLOCK_TRANSFER_PAYLOAD,
    DIAG_MALFORMED_INDEX,
    DIAG_NESTING_OVERFLOW,
    DIAG_MISSING_MEMO,
    DIAG_STALE_RECORD,
    DIAG_DELETED_RECORD,
    DIAG_SUPERSEDED_RECORD,
    DIAG_PROTECTED_BLOCK_EXCLUDED,
    DIAG_ENCRYPTED_BLOCK_EXCLUDED,
    DIAG_SYSTEM_BLOCK_EXCLUDED,
    DIAG_LIBRARY_BLOCK_EXCLUDED,
    DIAG_SDB_BLOCK_EXCLUDED,
    DIAG_S7_1200_1500_EXCLUDED,
    DIAG_EXECUTION_MISMATCH,
    DIAG_REDACTION_FAILURE,
    DIAG_BOUNDARY_CLASSIFICATION,
)

MC7_RECORD_STATE_DIAGNOSTIC_CATEGORIES = frozenset((
    DIAG_MISSING_MEMO,
    DIAG_STALE_RECORD,
    DIAG_DELETED_RECORD,
    DIAG_SUPERSEDED_RECORD,
))

MC7_EXCLUSION_DIAGNOSTIC_CATEGORIES = frozenset((
    DIAG_PROTECTED_BLOCK_EXCLUDED,
    DIAG_ENCRYPTED_BLOCK_EXCLUDED,
    DIAG_SYSTEM_BLOCK_EXCLUDED,
    DIAG_LIBRARY_BLOCK_EXCLUDED,
    DIAG_SDB_BLOCK_EXCLUDED,
    DIAG_S7_1200_1500_EXCLUDED,
))


def mc7_runtime_diagnostic(
        category, instruction_index=None, message=None, **fields):
    """Build a stable, public-safe MC7 runtime diagnostic record."""
    if category not in MC7_DIAGNOSTIC_CATEGORIES:
        raise ValueError("unknown MC7 diagnostic category: %r" % category)

    diagnostic = {"category": category}
    if instruction_index is not None:
        diagnostic["instruction_index"] = instruction_index
    for name in sorted(fields):
        value = fields[name]
        if value is not None:
            diagnostic[name] = value
    if message is not None:
        diagnostic["message"] = message
    return diagnostic


def unsupported_instruction_runtime_diagnostic(
        instruction_index, message, **fields):
    return mc7_runtime_diagnostic(
        DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
        instruction_index=instruction_index,
        message=message,
        **fields
    )


def malformed_pointer_runtime_diagnostic(
        instruction_index, message, **fields):
    return mc7_runtime_diagnostic(
        DIAG_MALFORMED_POINTER,
        instruction_index=instruction_index,
        message=message,
        **fields
    )


def out_of_bounds_memory_runtime_diagnostic(
        instruction_index, message, **fields):
    return mc7_runtime_diagnostic(
        DIAG_OUT_OF_BOUNDS_MEMORY_ACCESS,
        instruction_index=instruction_index,
        message=message,
        **fields
    )


def execution_mismatch_runtime_diagnostic(
        instruction_index, message, **fields):
    return mc7_runtime_diagnostic(
        DIAG_EXECUTION_MISMATCH,
        instruction_index=instruction_index,
        message=message,
        **fields
    )


EXCLUSION_RULE_PROTECTED_BLOCK = "EX-MC7-001"
EXCLUSION_RULE_ENCRYPTED_BLOCK = "EX-MC7-002"
EXCLUSION_RULE_SYSTEM_BLOCK = "EX-MC7-003"
EXCLUSION_RULE_SDB_BLOCK = "EX-MC7-004"
EXCLUSION_RULE_LIBRARY_BLOCK = "EX-MC7-005"
EXCLUSION_RULE_NON_CLASSIC_S7_1200_1500 = "EX-MC7-006"

EXCLUSION_CATEGORY_PROTECTED_BLOCK = "protected"
EXCLUSION_CATEGORY_ENCRYPTED_BLOCK = "encrypted"
EXCLUSION_CATEGORY_SYSTEM_BLOCK = "system"
EXCLUSION_CATEGORY_FIRMWARE_RESIDENT = "firmware_resident"
EXCLUSION_CATEGORY_SDB_BLOCK = "SDB"
EXCLUSION_CATEGORY_LIBRARY_BLOCK = "library"
EXCLUSION_CATEGORY_NON_CLASSIC_S7_1200_1500 = "non_classic_s7_1200_1500"

MC7_EXCLUSION_RULE_DIAGNOSTICS = {
    EXCLUSION_RULE_PROTECTED_BLOCK: DIAG_PROTECTED_BLOCK_EXCLUDED,
    EXCLUSION_RULE_ENCRYPTED_BLOCK: DIAG_ENCRYPTED_BLOCK_EXCLUDED,
    EXCLUSION_RULE_SYSTEM_BLOCK: DIAG_SYSTEM_BLOCK_EXCLUDED,
    EXCLUSION_RULE_SDB_BLOCK: DIAG_SDB_BLOCK_EXCLUDED,
    EXCLUSION_RULE_LIBRARY_BLOCK: DIAG_LIBRARY_BLOCK_EXCLUDED,
    EXCLUSION_RULE_NON_CLASSIC_S7_1200_1500: DIAG_S7_1200_1500_EXCLUDED,
}

MC7_EXCLUSION_RULE_CATEGORIES = {
    EXCLUSION_RULE_PROTECTED_BLOCK: EXCLUSION_CATEGORY_PROTECTED_BLOCK,
    EXCLUSION_RULE_ENCRYPTED_BLOCK: EXCLUSION_CATEGORY_ENCRYPTED_BLOCK,
    EXCLUSION_RULE_SYSTEM_BLOCK: EXCLUSION_CATEGORY_SYSTEM_BLOCK,
    EXCLUSION_RULE_SDB_BLOCK: EXCLUSION_CATEGORY_SDB_BLOCK,
    EXCLUSION_RULE_LIBRARY_BLOCK: EXCLUSION_CATEGORY_LIBRARY_BLOCK,
    EXCLUSION_RULE_NON_CLASSIC_S7_1200_1500:
        EXCLUSION_CATEGORY_NON_CLASSIC_S7_1200_1500,
}

MC7_EXCLUSION_RULES = tuple(MC7_EXCLUSION_RULE_DIAGNOSTICS)

MC7ExclusionClassification = namedtuple(
    "MC7ExclusionClassification",
    ("rule_id", "category", "diagnostic"),
)

_BLOCK_TYPE_SDB_VALUES = frozenset((0x0B, 0x42))
_BLOCK_TYPE_SYSTEM_NAMES = frozenset(("SFC", "SFB"))
_BLOCK_TYPE_SYSTEM_VALUES = frozenset((13, 15))
_FOOTER_LAYOUT_MARKERS = frozenset((b"DBFT", b"UDTF"))

_ENCRYPTED_TOKENS = frozenset(("encrypted", "encryption"))
_PROTECTED_TOKENS = frozenset(("protected", "know_how_protected"))
_SYSTEM_TOKENS = frozenset((
    "firmware_resident",
    "firmware-resident",
    "firmware/system",
    "system_block",
    "system block",
))
_SDB_TOKENS = frozenset((
    "sdb",
    "system data block",
    "hardware configuration",
    "hardware-configuration",
))
_LIBRARY_TOKENS = frozenset((
    "third-party library",
    "third party library",
    "library_block",
    "library block",
))
_NON_CLASSIC_TOKENS = frozenset((
    "s7-1200",
    "s7_1200",
    "s7 1200",
    "s7-1500",
    "s7_1500",
    "s7 1500",
))
_COMMON_CLASSIFICATION_FIELDS = frozenset((
    "classification",
    "block_classification",
    "inventory_classification",
))
_PROTECTION_CLASSIFICATION_FIELDS = frozenset((
    "protection",
    "protection_state",
    "protection_classification",
)) | _COMMON_CLASSIFICATION_FIELDS
_SYSTEM_CLASSIFICATION_FIELDS = frozenset((
    "firmware_residency",
    "residency",
    "residency_classification",
)) | _COMMON_CLASSIFICATION_FIELDS
_CPU_CLASSIFICATION_FIELDS = frozenset((
    "cpu_family",
    "controller_family",
    "plc_family",
    "target_cpu_family",
)) | _COMMON_CLASSIFICATION_FIELDS
_NEGATING_WORDS = frozenset(("no", "not", "non", "without"))


def classify_mc7_exclusion(block_type=None, properties=None,
                           source_kind=None, source_ref=None,
                           transfer_ref=None, offline_record_ref=None,
                           footer_marker=None):
    """Return an approved MC7 exclusion classification, or None.

    Classification is intentionally conservative: it requires explicit
    positive evidence from parsed metadata or block type.  Source reference
    names are identifiers, not classification fields, and are not token
    matched.
    """
    properties = properties or {}
    protection_metadata = tuple(_property_strings(
        properties,
        _PROTECTION_CLASSIFICATION_FIELDS,
    ))
    common_metadata = tuple(_property_strings(
        properties,
        _COMMON_CLASSIFICATION_FIELDS,
    ))
    system_metadata = tuple(_property_strings(
        properties,
        _SYSTEM_CLASSIFICATION_FIELDS,
    ))
    cpu_metadata = tuple(_property_strings(
        properties,
        _CPU_CLASSIFICATION_FIELDS,
    ))

    if (_positive_property(properties, ("encrypted", "is_encrypted"))
            or _has_token(protection_metadata, _ENCRYPTED_TOKENS)):
        return _exclusion(EXCLUSION_RULE_ENCRYPTED_BLOCK)
    if (_positive_property(properties, ("protected", "is_protected"))
            or _has_token(protection_metadata, _PROTECTED_TOKENS)):
        return _exclusion(EXCLUSION_RULE_PROTECTED_BLOCK)
    if (_positive_property(properties, ("sdb", "hardware_configuration"))
            or _is_sdb_block_type(block_type)
            or _has_token(common_metadata, _SDB_TOKENS)):
        return _exclusion(EXCLUSION_RULE_SDB_BLOCK)
    if (_positive_property(properties, ("library", "library_block"))
            or _has_token(common_metadata, _LIBRARY_TOKENS)):
        return _exclusion(EXCLUSION_RULE_LIBRARY_BLOCK)
    if (_positive_property(
            properties,
            ("non_classic", "s7_1200_1500", "s7_1200", "s7_1500"),
    ) or _has_token(cpu_metadata, _NON_CLASSIC_TOKENS)):
        return _exclusion(EXCLUSION_RULE_NON_CLASSIC_S7_1200_1500)
    if (_positive_property(properties, ("firmware_resident",))
            or _has_token(
                system_metadata,
                ("firmware_resident", "firmware-resident"),
            )):
        return _exclusion(
            EXCLUSION_RULE_SYSTEM_BLOCK,
            category=EXCLUSION_CATEGORY_FIRMWARE_RESIDENT,
        )
    if (_is_system_block_type(block_type, footer_marker)
            or _positive_property(
                properties,
                ("system", "system_block", "firmware_resident"),
            )
            or _has_token(system_metadata, _SYSTEM_TOKENS)):
        return _exclusion(EXCLUSION_RULE_SYSTEM_BLOCK)
    return None


def _exclusion(rule_id, category=None):
    return MC7ExclusionClassification(
        rule_id=rule_id,
        category=category or MC7_EXCLUSION_RULE_CATEGORIES[rule_id],
        diagnostic=MC7_EXCLUSION_RULE_DIAGNOSTICS[rule_id],
    )


def _positive_property(properties, names):
    for name in names:
        if properties.get(name) is True:
            return True
    return False


def _property_strings(properties, names):
    for name in names:
        value = properties.get(name)
        if isinstance(value, str):
            yield value


def _has_token(values, tokens):
    for value in values:
        normalized_words = _token_words(value)
        for token in tokens:
            if _contains_positive_token(normalized_words, _token_words(token)):
                return True
    return False


def _token_words(value):
    return value.lower().replace("_", " ").replace("-", " ").split()


def _contains_positive_token(words, token_words):
    if not token_words or len(token_words) > len(words):
        return False
    token_length = len(token_words)
    for start in range(len(words) - token_length + 1):
        if words[start:start + token_length] != token_words:
            continue
        if start > 0 and words[start - 1] in _NEGATING_WORDS:
            continue
        return True
    return False


def _block_type_int(block_type):
    try:
        return int(block_type)
    except (TypeError, ValueError):
        return None


def _block_type_name(block_type):
    name = getattr(block_type, "name", None)
    if isinstance(name, str):
        return name.upper()
    if isinstance(block_type, str):
        return block_type.upper()
    return None


def _is_sdb_block_type(block_type):
    return (
        _block_type_name(block_type) == "SDB"
        or _block_type_int(block_type) in _BLOCK_TYPE_SDB_VALUES
    )


def _is_system_block_type(block_type, footer_marker):
    if footer_marker in _FOOTER_LAYOUT_MARKERS:
        return False
    return (
        _block_type_name(block_type) in _BLOCK_TYPE_SYSTEM_NAMES
        or _block_type_int(block_type) in _BLOCK_TYPE_SYSTEM_VALUES
    )

_PRIMARY_DIR = pathlib.Path("/var/lib/quacks7/reject-log")
_FALLBACK_DIR = (
    pathlib.Path(os.path.expanduser("~"))
    / ".local" / "share" / "quacks7" / "reject-log"
)
_REJECTS_FILENAME = "rejects.jsonl"
_BYTES_DUMP_SUFFIX = ".mc7"

# ---------------------------------------------------------------------------
# Test-isolation override.
#
# Set QUACKS7_LOG_DIR to an absolute path (typically a pytest tmp_path) to
# redirect all reject-log writes away from /var/lib/quacks7.  The reject-log
# sub-directory is created under the given base when absent.
#
# Example (pytest conftest.py):
#   import os, pytest
#   @pytest.fixture(autouse=True)
#   def isolate_quacks7_logs(tmp_path, monkeypatch):
#       monkeypatch.setenv("QUACKS7_LOG_DIR", str(tmp_path))
#       monkeypatch.setattr("quacks7.mc7.reject_log._resolved_dir", None)
# ---------------------------------------------------------------------------
_ENV_LOG_DIR = "QUACKS7_LOG_DIR"

_resolved_dir: Optional[pathlib.Path] = None


def _get_log_dir() -> Optional[pathlib.Path]:
    """Return the writable reject-log directory, creating it if needed."""
    global _resolved_dir
    if _resolved_dir is not None:
        return _resolved_dir
    env_base = os.environ.get(_ENV_LOG_DIR)
    if env_base:
        candidates = (pathlib.Path(env_base) / "reject-log",)
    else:
        candidates = (_PRIMARY_DIR, _FALLBACK_DIR)
    for candidate in candidates:
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            probe = candidate / ".write_probe"
            probe.write_bytes(b"")
            probe.unlink()
            _resolved_dir = candidate
            return candidate
        except OSError:
            continue
    return None


def _block_type_label(block_type_int: int) -> str:
    _MAP = {
        0x08: "OB", 0x38: "OB",
        0x0A: "DB", 0x41: "DB",
        0x0C: "FC", 0x43: "FC",
        0x0E: "FB", 0x45: "FB",
        0x0B: "SDB", 0x42: "SDB",
        0x12: "UDT", 0x47: "UDT",
    }
    return _MAP.get(block_type_int, "0x%02X" % block_type_int)


def record_reject(
        block_type: int,
        block_number: int,
        stage: str,
        arrived_bytes: bytes,
        load_memory_length: int = 0,
        mc7_length: int = 0,
        exc: Optional[BaseException] = None,
        dump_bytes: bool = True,
) -> None:
    """Write one JSONL reject record.  Never raises — all errors are logged
    and silently swallowed so a logging failure cannot block the download.

    Parameters
    ----------
    block_type:          MC7 numeric block type (e.g. 0x08 for OB).
    block_number:        block number as downloaded.
    stage:               one of the STAGE_* constants above.
    arrived_bytes:       full accumulated payload bytes (used for sha256 +
                         optional raw dump).  May be empty for early rejects.
    load_memory_length:  declared load-memory length from request-download.
    mc7_length:          declared MC7 length from request-download.
    exc:                 the exception that caused the reject, or None.
    dump_bytes:          if True and arrived_bytes is non-empty, write the
                         raw bytes to a sibling file keyed by sha256 (once
                         per unique hash).  Pass False for disasm_gap
                         cross-refs (gap_log already has the bytes).
    """
    try:
        log_dir = _get_log_dir()
        if log_dir is None:
            LOG.debug(
                "reject_log_skipped: no writable directory available "
                "(block=%s %d stage=%s)",
                _block_type_label(block_type), block_number, stage)
            return

        raw = bytes(arrived_bytes) if arrived_bytes else b""
        sha = hashlib.sha256(raw).hexdigest()

        record = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "block_type": _block_type_label(block_type),
            "block_number": block_number,
            "stage": stage,
            "exc_type": type(exc).__name__ if exc is not None else "",
            "exc_msg": str(exc) if exc is not None else "",
            "load_memory_length": load_memory_length,
            "mc7_length": mc7_length,
            "arrived_bytes": len(raw),
            "mc7_sha256": sha,
        }
        rejects_path = log_dir / _REJECTS_FILENAME
        with rejects_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

        if dump_bytes and raw:
            dump_path = log_dir / (sha + _BYTES_DUMP_SUFFIX)
            if not dump_path.exists():
                dump_path.write_bytes(raw)

        LOG.debug(
            "reject_logged block=%s %d stage=%s exc=%s sha=%s path=%s",
            record["block_type"], block_number, stage,
            record["exc_type"], sha[:8], rejects_path)

    except Exception:
        LOG.debug("reject_log_error (non-fatal)", exc_info=True)


def classify_exception(exc: BaseException) -> str:
    """Map an exception to the most specific STAGE_* constant.

    Used inside except-blocks in block_download.py to avoid importing
    pipeline symbols there (would create a circular dependency risk).
    The caller passes the live exception; we inspect its type name and
    message to pick the stage.
    """
    type_name = type(exc).__name__
    msg = str(exc)

    if type_name in ("LiveCodeDisasmIngestError",):
        return STAGE_DISASM_GAP
    if type_name == "KeyError":
        return STAGE_AWL_PIPELINE_KEYERROR
    if type_name in ("LiveCodeIngestError", "LiveCodeLoadMemoryDecodeError",
                     "LiveDbLoadMemoryDecodeError"):
        # Distinguish pp-header / length failures from generic pipeline errors.
        low = msg.lower()
        if any(kw in low for kw in ("pp signature", "pp-signature",
                                     "magic", "block type mismatch",
                                     "block number mismatch")):
            return STAGE_HEADER_PP_SIGNATURE
        if any(kw in low for kw in ("length", "size", "mismatch")):
            return STAGE_LENGTH_MISMATCH
        if "udt" in low and "body" in low:
            return STAGE_UDT_NONZERO_BODY
        return STAGE_AWL_PIPELINE_ERROR
    if type_name in ("DownloadEndedAckDataError", "S7HeaderError"):
        low = msg.lower()
        if any(kw in low for kw in ("framing", "cotp", "header", "msg_type",
                                     "malformed", "truncated")):
            return STAGE_COTP_FRAMING
        if any(kw in low for kw in ("length", "mismatch", "size")):
            return STAGE_LENGTH_MISMATCH
        if "pp" in low or "signature" in low:
            return STAGE_HEADER_PP_SIGNATURE
        if "framing fallback" in low:
            return STAGE_HEADER_PP_SIGNATURE
        return STAGE_COTP_FRAMING
    return STAGE_UNKNOWN
