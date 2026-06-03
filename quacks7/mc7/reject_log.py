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
