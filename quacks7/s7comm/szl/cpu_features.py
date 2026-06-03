# -*- coding: utf-8 -*-
#
# QuackS7 — SZL 0x0132 communication status data
#
# SFC_e ch 33.14 "Communication Status Data".
#
# STEP 7 polls SZL 0x0132 at several indexes during online operations:
#
#   Index 0x0004 — Object management system / protection-level status.
#     STEP 7 queries this FIRST after every Setup Comm. If we return
#     N_DR=0 (no record) STEP 7 may treat the CPU as unidentified S7-300
#     and reject blocks with error 0294:23. PLCSIM ground-truth bytes
#     (CPU 416 PLCSIM, verified from step7-plcsim-full-download.pcap):
#       key=1, param=1, real=1 (protection level 1 = least restrictive),
#       bart_sch=3 (STOP), crst_wrst=0, ken_f=0, ken_rel=0x5656.
#     Full 40-byte record: see _0132_0004_RECORD below.
#
#   Index 0x0002 — Test and installation status.
#     All zeros (no active test jobs), verified from same pcap.
#
#   Index 0x0005 — Diagnostics enable status.
#     Most STEP 7 connection dialogs and HMI tools poll this to learn
#     whether diag messages can be sent.
#
# Record layout (40 bytes):
#   0-1    Index (WORD, big-endian)
#   Fields vary by index; see individual records below.
#

import struct


SZL_ID_COMM_STATUS = 0x0132
SZL_0132_RECORD_SIZE = 40

# SZL 0x0132 index 0x0004 — PLCSIM ground-truth 40-byte record.
# Source: plcsim-selective-download.pcap proxy log b4fsw5v9x.output line 9.
# Verbatim hex from the parsed S7 payload record (LENTHDR=40, N_DR=1):
#   byte[24]=0x04, byte[25]=0x00  →  the res field at offset 24 is 0x04 0x00
#   (earlier implementation had this swapped as 0x00 0x04 — now corrected).
_0132_0004_RECORD = bytes.fromhex(
    '00040001000100010003000000005656'
    '000000000000000004000000000000000000000000000000'
)
assert len(_0132_0004_RECORD) == SZL_0132_RECORD_SIZE, (
    "0132/0004 record length is %d, expected %d"
    % (len(_0132_0004_RECORD), SZL_0132_RECORD_SIZE)
)

# SZL 0x0132 index 0x0002 — test/installation status.
# All zeros except the index word (verified from pcap frame 344).
_0132_0002_RECORD = (b'\x00\x02' + b'\x00' * (SZL_0132_RECORD_SIZE - 2))
assert len(_0132_0002_RECORD) == SZL_0132_RECORD_SIZE


def build_0132_record(context, index):
    if index == 0x0004:
        return _0132_0004_RECORD
    if index == 0x0002:
        return _0132_0002_RECORD
    if index == 0x0005:
        rec = bytearray(SZL_0132_RECORD_SIZE)
        struct.pack_into(">HHHH", rec, 0,
                         0x0005,   # Index.
                         0x0000,   # Erw: no extended functions.
                         0x0000,   # Send: no autonomous send.
                         0x0000)   # Moeg: sending not possible (none logged on).
        return bytes(rec)
    return None


def register(catalog):
    catalog.register(
        SZL_ID_COMM_STATUS, SZL_0132_RECORD_SIZE, build_0132_record)
