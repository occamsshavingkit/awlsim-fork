# -*- coding: utf-8 -*-
#
# QuackS7 — SZL 0x0132 communication status data
#
# SFC_e ch 33.14 "Communication Status Data". Most STEP 7 connection
# dialogs and HMI tools poll INDEX 0x0005 (Diagnostics) at startup to
# learn whether diag messages can be sent. We only answer that INDEX;
# the rest fall through.
#
# Record layout (40 bytes = 20 words):
#   0-1    Index (WORD, big-endian)
#   2-3    Erw  — extended functions (WORD, 0 = unsupported)
#   4-5    Send — autonomous sending (WORD, 0 = off)
#   6-7    Moeg — sending possible (WORD, 0 = no stations logged on)
#   8-39   Reserved
#
# Note: 0x0012 / 0x0014 (CPU characteristics / system areas) are NOT
# part of S3 acceptance; they live in this file as TODO-stubs for a
# later phase that needs them.
#

import struct


SZL_ID_COMM_STATUS = 0x0132
SZL_0132_RECORD_SIZE = 40


def build_0132_record(context, index):
    if index != 0x0005:
        return None
    rec = bytearray(SZL_0132_RECORD_SIZE)
    struct.pack_into(">HHHH", rec, 0,
                     0x0005,   # Index.
                     0x0000,   # Erw: no extended functions.
                     0x0000,   # Send: no autonomous send.
                     0x0000)   # Moeg: sending not possible (none logged on).
    return bytes(rec)


def register(catalog):
    catalog.register(
        SZL_ID_COMM_STATUS, SZL_0132_RECORD_SIZE, build_0132_record)
