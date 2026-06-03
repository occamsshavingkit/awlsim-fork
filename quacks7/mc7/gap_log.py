# -*- coding: utf-8 -*-
#
# QuackS7 — MC7 disassembler coverage-gap logger (local-only, never committed).
#
# When the MC7 disassembler encounters an opcode it cannot decode, this module
# writes a structured JSONL record to a gitignored local directory so the 2.9%
# coverage gap can be triaged systematically.
#
# Output path: /var/lib/quacks7/mc7-gaps/gaps.jsonl
#   (falls back to ~/.local/share/quacks7/mc7-gaps/gaps.jsonl on permission error)
#
# The directory and JSONL path are listed in .gitignore — MC7 bytes are
# employer-proprietary code (risk R-0011) and must never be committed or pushed.
# The full MC7 bytes (if written) land in a sibling file keyed by sha256 hash,
# also in the same gitignored directory.
#
# JSONL record fields (all strings / numbers for jq-friendly aggregation):
#   timestamp      ISO-8601 wall-clock time of the gap event
#   block_type     human label, e.g. "OB", "FC", "FB"
#   block_number   integer
#   opcode_hex     hex string of the unrecognised bytes, e.g. "0xAF 0x00"
#   byte_offset    integer byte offset within the MC7 section where gap starts
#   context_hex    12-byte window centred on the gap, as hex string
#   mc7_length     total MC7 section length in bytes
#   mc7_sha256     sha256 hex digest of the full MC7 bytes
#
# Cross-reference: quacks7/tests/mc7/test_real_corpus.py census worklist.
# Unknown opcodes logged here are the same population tracked by the
# ADR-0099 MC7 disassembler gap closure programme.
#

from __future__ import annotations

import hashlib
import json
import logging
import os
import pathlib
import time

LOG = logging.getLogger(__name__)

_PRIMARY_DIR = pathlib.Path("/var/lib/quacks7/mc7-gaps")
_FALLBACK_DIR = (
    pathlib.Path(os.path.expanduser("~"))
    / ".local" / "share" / "quacks7" / "mc7-gaps"
)
_GAPS_FILENAME = "gaps.jsonl"
_MC7_DUMP_SUFFIX = ".mc7"

# ---------------------------------------------------------------------------
# Test-isolation override.
#
# Set QUACKS7_LOG_DIR to an absolute path (typically a pytest tmp_path) to
# redirect all gap-log writes away from /var/lib/quacks7.  The mc7-gaps
# sub-directory is created under the given base when absent.
#
# Example (pytest conftest.py):
#   import os, pytest
#   @pytest.fixture(autouse=True)
#   def isolate_quacks7_logs(tmp_path, monkeypatch):
#       monkeypatch.setenv("QUACKS7_LOG_DIR", str(tmp_path))
#       monkeypatch.setattr("quacks7.mc7.gap_log._resolved_dir", None)
# ---------------------------------------------------------------------------
_ENV_LOG_DIR = "QUACKS7_LOG_DIR"

# Resolved at first use so __init__ import is zero-cost.
_resolved_dir: pathlib.Path | None = None


def _get_log_dir() -> pathlib.Path | None:
    """Return the writable gap-log directory, creating it if needed."""
    global _resolved_dir
    if _resolved_dir is not None:
        return _resolved_dir
    env_base = os.environ.get(_ENV_LOG_DIR)
    if env_base:
        candidates = (pathlib.Path(env_base) / "mc7-gaps",)
    else:
        candidates = (_PRIMARY_DIR, _FALLBACK_DIR)
    for candidate in candidates:
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            # Smoke-test writability.
            probe = candidate / ".write_probe"
            probe.write_bytes(b"")
            probe.unlink()
            _resolved_dir = candidate
            return candidate
        except OSError:
            continue
    return None


def _block_type_label(block_type_int: int) -> str:
    """Return a short human label for the MC7 numeric block type."""
    _MAP = {
        0x08: "OB", 0x38: "OB",   # binary and block-list codes
        0x0A: "DB", 0x41: "DB",
        0x0C: "FC", 0x43: "FC",
        0x0E: "FB", 0x45: "FB",
        0x0B: "SDB", 0x42: "SDB",
        0x12: "UDT", 0x47: "UDT",
    }
    return _MAP.get(block_type_int, "0x%02X" % block_type_int)


def record_gap(
        block_type: int,
        block_number: int,
        opcode_hex: str,
        byte_offset: int,
        mc7_bytes: bytes,
) -> None:
    """Write one JSONL gap record.  Never raises — all errors are logged
    and silently swallowed so a logging failure cannot block the download.

    Parameters
    ----------
    block_type:   MC7 numeric block type (e.g. 0x08 for OB, 0x41 for DB).
    block_number: block number as downloaded.
    opcode_hex:   the unrecognised bytes rendered as "0xXX 0xXX" (from
                  DisassembledInsn.comment after "UNKNOWN OPCODE: ").
    byte_offset:  byte offset within the MC7 section of the unrecognised bytes.
    mc7_bytes:    full MC7 section bytes (used for sha256 + optional raw dump).
    """
    try:
        log_dir = _get_log_dir()
        if log_dir is None:
            LOG.debug(
                "mc7_gap_log_skipped: no writable directory available "
                "(block=%s %d opcode=%s)",
                _block_type_label(block_type), block_number, opcode_hex)
            return

        mc7_sha = hashlib.sha256(mc7_bytes).hexdigest()

        # Context window: up to 6 bytes before + 6 bytes after gap start.
        ctx_start = max(0, byte_offset - 6)
        ctx_end = min(len(mc7_bytes), byte_offset + 6)
        context_hex = mc7_bytes[ctx_start:ctx_end].hex()

        record = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "block_type": _block_type_label(block_type),
            "block_number": block_number,
            "opcode_hex": opcode_hex,
            "byte_offset": byte_offset,
            "context_hex": context_hex,
            "mc7_length": len(mc7_bytes),
            "mc7_sha256": mc7_sha,
        }
        gaps_path = log_dir / _GAPS_FILENAME
        with gaps_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

        # Write the raw MC7 bytes once per unique sha256 (for later analysis).
        dump_path = log_dir / (mc7_sha + _MC7_DUMP_SUFFIX)
        if not dump_path.exists():
            dump_path.write_bytes(mc7_bytes)

        LOG.debug(
            "mc7_gap_logged block=%s %d opcode=%s offset=%d sha=%s path=%s",
            record["block_type"], block_number, opcode_hex,
            byte_offset, mc7_sha[:8], gaps_path)

    except Exception:
        LOG.debug("mc7_gap_log_error (non-fatal)", exc_info=True)
