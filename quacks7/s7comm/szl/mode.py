# -*- coding: utf-8 -*-
#
# QuackS7 — SZL 0x0024 / 0x0124 operating mode
#
# Two SZL IDs expose the CPU's run-state:
#
#   * 0x0024 — simulator-convention 4-byte record used by legacy
#     QuackS7 SFC 51 tests and a few HMI polling paths. Kept for
#     backwards compatibility (CONTRACT-0021).
#   * 0x0124 — Siemens-canonical "mode transitions / current mode"
#     list. Same mode byte, wrapped in the full 40-byte OK record.
#
# Mode encoding (per SFC_e ch 33.13 and Wireshark s7comm_szl.c):
#   0x01 = STOP
#   0x02 = STARTUP
#   0x03 = RUN
#   0x04 = HOLD
#   0x08 = RUN (simulator convention — used by legacy 0x0024)
#
# We map PlcRunController state ("run"/"stop"/"memreset") to these:
#   STATE_RUN      → 0x03 (canonical) or 0x08 (legacy 0x0024)
#   STATE_STOP     → 0x01
#   STATE_MEMRESET → 0x01 (presents as STOP; clients treat memreset as
#                    a transitional sub-state of STOP)
#
# The SzlCatalog context supplies a ``plc_run_state`` attribute when
# available (typically a PlcRunController instance). Missing context
# falls back to RUN so S3 unit tests that don't pass a controller still
# see a plausible record.
#

import struct


SZL_ID_MODE_LEGACY = 0x0024
SZL_0024_RECORD_SIZE = 4

SZL_ID_MODE = 0x0124
SZL_0124_RECORD_SIZE = 40

MODE_STOP = 0x01
MODE_STARTUP = 0x02
MODE_RUN = 0x03
MODE_HOLD = 0x04
MODE_RUN_LEGACY = 0x08


def _current_mode(context, legacy):
    """Return the mode byte for the live run-state.

    ``legacy=True`` returns the 0x0024 convention (0x08 for RUN).
    """
    state = getattr(context, "plc_run_state", None)
    run_mode = MODE_RUN_LEGACY if legacy else MODE_RUN
    if state is None:
        return run_mode
    # Accept either a PlcRunController or the raw string.
    actual = getattr(state, "state", state)
    if actual == "run":
        return run_mode
    if actual == "memreset":
        return MODE_STOP
    return MODE_STOP


def build_0024_record(context, index):
    """Legacy 4-byte operating mode record. Only INDEX 0x0000 supported."""
    if index != 0x0000:
        return None
    mode = _current_mode(context, legacy=True)
    return struct.pack(">HH", index & 0xFFFF, mode)


def build_0124_record(context, index):
    """40-byte current-mode record. Only INDEX 0x0000 supported.

    Payload layout (per Wireshark s7comm_szl.c `id_0x0124`):
      0-1   Index (WORD)
      2     Current mode (BYTE)
      3     Previous mode (BYTE, we report = current)
      4-39  Reserved (zero)
    """
    if index != 0x0000:
        return None
    mode = _current_mode(context, legacy=False)
    rec = bytearray(SZL_0124_RECORD_SIZE)
    rec[0] = 0x00
    rec[1] = 0x00  # INDEX = 0.
    rec[2] = mode
    rec[3] = mode  # Previous mode = current (no history tracked yet).
    return bytes(rec)


def register(catalog):
    catalog.register(
        SZL_ID_MODE_LEGACY, SZL_0024_RECORD_SIZE, build_0024_record)
    catalog.register(
        SZL_ID_MODE, SZL_0124_RECORD_SIZE, build_0124_record)
