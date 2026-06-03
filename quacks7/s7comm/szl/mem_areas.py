# -*- coding: utf-8 -*-
#
# QuackS7 — SZL 0x0013 User memory areas (Speicherbereiche)
#
# STEP 7 queries SZL 0x0013/0x0000 during connection setup to classify
# the CPU's memory topology and apply matching CPU-class limits.
# An incorrect response (wrong LENTHDR, wrong N_DR, wrong field layout)
# causes STEP 7 to apply S7-300 limits and reject user blocks with
# error 0294:23.
#
# Ground truth: PLCSIM selective-download capture
# (plcsim-selective-download.pcap, proxy log b4fsw5v9x.output, line 15).
# PLCSIM responded with LENTHDR=36, N_DR=6.
#
# CORRECTED field layout — 36 bytes per record (NO granu word):
#
#   Offset  Size  Name     Description
#   0-1     2     index    Area index (WORD, BE)
#   2-3     2     code     Memory type code (WORD, BE)
#   4-7     4     size     Total size ber1+ber2 (DWORD, BE)
#   8-11    4     mode     Mode flags (DWORD, BE)
#   12-15   4     ber1     Volatile area total bytes (DWORD, BE)
#   16-19   4     belegt1  Volatile area used bytes (DWORD, BE)
#   20-23   4     block1   Largest free block volatile (DWORD, BE)
#   24-27   4     ber2     Non-volatile area total bytes (DWORD, BE)
#   28-31   4     belegt2  Non-volatile area used bytes (DWORD, BE)
#   32-35   4     block2   Largest free block non-volatile (DWORD, BE)
#
# NOTE: the Wireshark tshark -G fields listing shows a 'granu' WORD
# between mode and ber1.  PLCSIM does NOT include it — LENTHDR=36 leaves
# no room for it.  The dissector field is present for documentation but
# PLCSIM (and therefore real CPUs) omit it.  Our earlier 38-byte
# implementation (with granu) was wrong.
#
# 6 records returned for index 0x0000, verbatim from PLCSIM:
#
#   idx=0x0001 code=0x0001 size=0x7fffffff mode=0x00010000
#     ber1=0x7fffffff belegt1=0x00016960 block1=0x7ffe969f
#     ber2=0 belegt2=0 block2=0
#
#   idx=0x0002 code=0x0001 size=0x7fffffff mode=0x00010000
#     ber1=0x7fffffff belegt1=0 block1=0x7fffffff
#     ber2=0 belegt2=0 block2=0
#
#   idx=0x0003 code=0x0001 size=0 mode=0x00010000
#     ber1=0 belegt1=0 block1=0 ber2=0 belegt2=0 block2=0
#
#   idx=0x0004 code=0x0001 size=0 mode=0
#     all zeros after index/code
#
#   idx=0x0005 code=0x0000 size=0 mode=0
#     all zeros after index
#
#   idx=0x0006 code=0x0001 size=0 mode=0x00010000
#     ber1=0 belegt1=0 block1=0 ber2=0 belegt2=0 block2=0
#
# mode=0x00010000: bit 16 (byte offset 1 high, = 0x01) is set.  This is
# the upper byte of the mode DWORD.  For S7-400 CPUs PLCSIM sets this
# consistently; S7-300 CPUs would have a different pattern.  STEP 7
# reads this field to confirm CPU class.
#

import struct


SZL_ID_MEM_AREAS = 0x0013
SZL_0013_RECORD_SIZE = 36  # PLCSIM ground truth: 36, not 38 (no granu word)

_RECORD_FMT = '>HH IIII IIII'  # 2+2+4+4+4+4+4+4+4+4 = 36 bytes
assert struct.calcsize(_RECORD_FMT) == SZL_0013_RECORD_SIZE, \
    "record format size is %d" % struct.calcsize(_RECORD_FMT)


def _make_record(idx, code, size, mode, ber1, belegt1, block1, ber2, belegt2, block2):
    return struct.pack(_RECORD_FMT, idx, code,
                       size, mode, ber1, belegt1, block1, ber2, belegt2, block2)


# All 6 records verbatim from PLCSIM (plcsim-selective-download.pcap line 15 of proxy log).
# mode=0x00010000 on records 1,2,3,6 is the S7-400 CPU-class discriminator.
_RECORDS = [
    _make_record(0x0001, 0x0001, 0x7fffffff, 0x00010000,
                 0x7fffffff, 0x00016960, 0x7ffe969f, 0, 0, 0),
    _make_record(0x0002, 0x0001, 0x7fffffff, 0x00010000,
                 0x7fffffff, 0, 0x7fffffff, 0, 0, 0),
    _make_record(0x0003, 0x0001, 0, 0x00010000,
                 0, 0, 0, 0, 0, 0),
    _make_record(0x0004, 0x0001, 0, 0,
                 0, 0, 0, 0, 0, 0),
    _make_record(0x0005, 0x0000, 0, 0,
                 0, 0, 0, 0, 0, 0),
    _make_record(0x0006, 0x0001, 0, 0x00010000,
                 0, 0, 0, 0, 0, 0),
]
assert all(len(r) == SZL_0013_RECORD_SIZE for r in _RECORDS)

# Fast per-index lookup for single-record queries.
_BY_INDEX = {int.from_bytes(r[0:2], 'big'): r for r in _RECORDS}


def build_0013_record(context, index):
    """SZL 0x0013 handler.

    index=0x0000 → list of all 6 records (PLCSIM N_DR=6).
    other index  → single matching record or None.
    """
    if index == 0x0000:
        return list(_RECORDS)
    return _BY_INDEX.get(index)


def register(catalog):
    catalog.register(SZL_ID_MEM_AREAS, SZL_0013_RECORD_SIZE, build_0013_record)
