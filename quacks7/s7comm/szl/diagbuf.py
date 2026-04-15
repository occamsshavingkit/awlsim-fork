# -*- coding: utf-8 -*-
#
# QuackS7 — SZL 0x00A0 diagnostic buffer
#
# Returns the contents of awlsim's shared diagnostic buffer as 20-byte
# records. Each record's layout is already fixed by
# awlsim/core/systemblocks/system_diag_buffer.py (SFC_e ch 13.4) so we
# copy entries out as-is and rely on SFC 52 WR_USMSG to have populated
# them correctly.
#
# STEP 7 "Module Information → Diagnostic buffer" polls this SZL at
# startup and every few seconds. It expects most-recent-first ordering
# and truncation to 21 entries per response (SFC_e ch 13).
#
# INDEX semantics:
#   0x0000 — all buffer entries (most recent first, up to 21)
# Future: 0x01A0 (most-recent N) would go in a sibling module.
#
# Context attribute ``diag_buffer`` is an iterable of 20-byte records.
# When absent (some tests), we fall back to the global awlsim buffer
# so SFC 51 output matches this handler exactly (criterion 12).
#

SZL_ID_DIAG_BUFFER = 0x00A0
SZL_00A0_RECORD_SIZE = 20

MAX_RECORDS_PER_RESPONSE = 21


def _get_buffer(context):
    buf = getattr(context, "diag_buffer", None)
    if buf is not None:
        return buf
    # Module-global fallback — the live awlsim diag buffer.
    try:
        from awlsim.core.systemblocks.system_diag_buffer import (
            getDiagBuffer,
        )
        return getDiagBuffer()
    except ImportError:
        return []


def build_00A0_records(context, index):
    """Return diag-buffer entries as a list of 20-byte records.

    INDEX 0x0000 → all entries, newest first, capped at 21.
    Other INDEX values → None (unsupported).
    """
    if index != 0x0000:
        return None
    buf = _get_buffer(context)
    # Newest first, truncated. Copy to bytes in case the source is a
    # list of bytearrays.
    return [bytes(rec) for rec in list(buf)[::-1][:MAX_RECORDS_PER_RESPONSE]]


def register(catalog):
    catalog.register(
        SZL_ID_DIAG_BUFFER, SZL_00A0_RECORD_SIZE, build_00A0_records)
