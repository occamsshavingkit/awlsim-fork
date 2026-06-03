# -*- coding: utf-8 -*-
#
# QuackS7 — SZL 0x0011 / 0x0111 / 0x001C / 0x0131 identity handlers
#
# Customer ruling 2026-06-03: identity must be BYTE-IDENTICAL to PLCSIM.
# All records for 0x0011 and 0x0111 are static verbatim bytes from the
# PLCSIM selective-download capture (proxy log b4fsw5v9x.output).
#
# SZL 0x0011 — Module Identification  (LENTHDR=28, N_DR=2)
# ---------------------------------------------------------------
# PLCSIM returns two 28-byte records for idx=0x0000:
#
#   rec[0] idx=0x0001 (hardware ident):
#     000136455337203834312d30434330352d305941352000c000050000
#     MLFB="6ES7 841-0CC05-0YA5 " BGTyp=0x00C0 Ausbg1=0x0005 Ausbg2=0x0000
#
#   rec[1] idx=0x0007 (firmware):
#     000736455337203834312d30434330352d305941352000c056050408
#     MLFB="6ES7 841-0CC05-0YA5 " BGTyp=0x00C0 Ausbg1=0x5605 Ausbg2=0x0408
#
# SZL 0x0111 — Single module ident (LENTHDR=28, N_DR=1, idx=0x0001)
# ---------------------------------------------------------------
# PLCSIM returns idx=0x0001 with BGTyp=0x00C0 in the block-download sequence
# (proxy log b4fsw5v9x.output line 138):
#     000136455337203834312d30434330352d305941352000c000050000
# (identical to 0x0011 rec[0])
#
# SZL 0x001C — Component Identification  (LENTHDR=34, N_DR=8)
# ---------------------------------------------------------------
# PLCSIM returns N_DR=8 for idx=0x0000.  All name fields (PLC name,
# module name, plant, serial, module type) are EMPTY (all-zero payloads).
# Only idx=0x0004 (copyright) is non-empty.
# idx=0x0009 carries 2 bytes of PLCSIM internal serial (0x002a 0xf6 0x00 0x00
# 0x02 ...) — returned verbatim.
# Source: proxy log b4fsw5v9x.output line 120 / pcap frame 362.
#
# SZL 0x0131 — Communication unit capabilities (LENTHDR=40, N_DR=1)
# ---------------------------------------------------------------
# Static PLCSIM bytes for idx=0x0004.
# Source: proxy log b4fsw5v9x.output line 18 / pcap frame 51.
#

import struct


SZL_ID_MODULE_IDENT = 0x0011
SZL_0011_RECORD_SIZE = 28
MLFB_SIZE = 20  # bytes occupied by the order-number field in 0x0011 records

# PLCSIM identity — the canonical order number, kept as a named constant
# so tests and any future config readers have a stable reference.
DEFAULT_ORDER_NUMBER = "6ES7 841-0CC05-0YA5 "

SZL_ID_COMPONENT_IDENT = 0x001C
SZL_001C_RECORD_SIZE = 34

SZL_ID_MODULE_IDENT_SINGLE = 0x0111

SZL_ID_COMM_CAPS = 0x0131
SZL_0131_RECORD_SIZE = 40

# ---------------------------------------------------------------------------
# SZL 0x0011 — verbatim PLCSIM records
# ---------------------------------------------------------------------------

# idx=0x0001 hardware identification (28 bytes, PLCSIM ground truth)
_0011_REC_0001 = bytes.fromhex(
    '000136455337203834312d30434330352d305941352000c000050000'
)
# idx=0x0007 firmware identification (28 bytes, PLCSIM ground truth)
_0011_REC_0007 = bytes.fromhex(
    '000736455337203834312d30434330352d305941352000c056050408'
)

assert len(_0011_REC_0001) == SZL_0011_RECORD_SIZE
assert len(_0011_REC_0007) == SZL_0011_RECORD_SIZE

_0011_ALL = [_0011_REC_0001, _0011_REC_0007]
_0011_BY_INDEX = {
    0x0001: _0011_REC_0001,
    0x0007: _0011_REC_0007,
}


def build_0011_record(config, index):
    """SZL 0x0011 — PLCSIM verbatim bytes.

    index=0x0000 → list [rec_0x0001, rec_0x0007] (N_DR=2).
    index=0x0001 or 0x0007 → single 28-byte record.
    Other → None.
    ``config`` is accepted but ignored; identity is static PLCSIM bytes.
    """
    if index == 0x0000:
        return list(_0011_ALL)
    return _0011_BY_INDEX.get(index)


# ---------------------------------------------------------------------------
# SZL 0x0111 — verbatim PLCSIM bytes (same as 0x0011 rec[0])
# ---------------------------------------------------------------------------

def build_0111_record(config, index):
    """SZL 0x0111 — single module ident, PLCSIM verbatim.

    Only index 0x0001 supported.  Byte-identical to 0x0011 idx=0x0001.
    """
    return _0011_BY_INDEX.get(index)


# ---------------------------------------------------------------------------
# SZL 0x001C — component identification, PLCSIM verbatim
# ---------------------------------------------------------------------------
# All 8 records exactly as PLCSIM returned them.
# idx 0x0001/0x0002/0x0003/0x0005/0x0007/0x000B: 2-byte index + 32 zero bytes
# idx 0x0004: "Original Siemens Equipment"
# idx 0x0009: PLCSIM internal value (002a f6 00 00 02 ...)

_001C_RECORDS_VERBATIM = [
    bytes.fromhex('00010000000000000000000000000000000000000000000000000000000000000000'),
    bytes.fromhex('00020000000000000000000000000000000000000000000000000000000000000000'),
    bytes.fromhex('00030000000000000000000000000000000000000000000000000000000000000000'),
    bytes.fromhex('00044f726967696e616c205369656d656e732045717569706d656e74000000000000'),
    bytes.fromhex('00050000000000000000000000000000000000000000000000000000000000000000'),
    bytes.fromhex('00070000000000000000000000000000000000000000000000000000000000000000'),
    bytes.fromhex('0009002af60000020000000000000000000000000000000000000000000000000000'),
    bytes.fromhex('000b0000000000000000000000000000000000000000000000000000000000000000'),
]

assert all(len(r) == SZL_001C_RECORD_SIZE for r in _001C_RECORDS_VERBATIM)

_001C_BY_INDEX = {int.from_bytes(r[0:2], 'big'): r for r in _001C_RECORDS_VERBATIM}


def build_001C_record(config, index):
    """SZL 0x001C — PLCSIM verbatim bytes.

    index=0x0000 → list of all 8 records (N_DR=8, PLCSIM order).
    other index  → single 34-byte record or None.
    ``config`` is accepted but ignored; identity is static PLCSIM bytes.
    """
    if index == 0x0000:
        return list(_001C_RECORDS_VERBATIM)
    return _001C_BY_INDEX.get(index)


# ---------------------------------------------------------------------------
# SZL 0x0131 — communication capabilities (unchanged from prior fix)
# ---------------------------------------------------------------------------

# PLCSIM ground-truth 40-byte record for index 0x0004.
# Source: plcsim-selective-download.pcap proxy log b4fsw5v9x.output line 18.
_0131_0004_RECORD = bytes.fromhex(
    '0004'
    'fe83'
    '2042'
    '0200'
    '0000'
    '3838'
    '380a'
    '0000'
    '0000000000000000'
    '0000000000000000'
    '0000000000000000'
)
assert len(_0131_0004_RECORD) == SZL_0131_RECORD_SIZE


def build_0131_record(context, index):
    """SZL 0x0131 — communication unit capabilities, PLCSIM verbatim."""
    if index == 0x0004:
        return _0131_0004_RECORD
    return None


def register(catalog):
    catalog.register(
        SZL_ID_MODULE_IDENT, SZL_0011_RECORD_SIZE, build_0011_record)
    catalog.register(
        SZL_ID_COMPONENT_IDENT, SZL_001C_RECORD_SIZE, build_001C_record)
    catalog.register(
        SZL_ID_MODULE_IDENT_SINGLE, SZL_0011_RECORD_SIZE, build_0111_record)
    catalog.register(
        SZL_ID_COMM_CAPS, SZL_0131_RECORD_SIZE, build_0131_record)
