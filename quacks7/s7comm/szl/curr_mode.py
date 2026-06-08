# -*- coding: utf-8 -*-
#
# QuackS7 — SZL 0x0424 (current mode transition) and
#            SZL 0x0524 (specified mode transition)
#
# STEP 7 queries SZL 0x0424/0x0000 during connection setup immediately
# after SZL 0x0013.  A D202 "not supported" response is one of the two
# capability gaps identified in the live 0294:23 failure (the other being
# SZL 0x0013).
#
# 0x0424 vs 0x0124:
#   SZL 0x0124 (already in mode.py) = operating-mode / current mode.
#     Lean 40-byte record, just current/previous mode byte.
#   SZL 0x0424 = current mode transition record.
#     Richer 20-byte record with startup event code, anlinfo bytes,
#     and an 8-byte DATE_AND_TIME timestamp.
#   STEP 7 queries BOTH; they serve different diagnostic purposes.
#
# Ground truth for SZL 0x0424/0x0000 (LENTHDR=20, N_DR=1):
#   Source: step7-plcsim-full-download.pcap frame 317
#   (CPU 416 PLCSIM, in STOP state, captured during a real download).
#   Raw 20-byte record: 53 0d ff 04 c7 77 00 61 00 00 77 00
#                       26 06 02 11 33 24 76 53
#   Wireshark decode:
#     ereig=0x530d, ae=0xff, bzu_id=0x04 (requested=STOP/internal, prev=Unknown)
#     res=0xc7770061
#     anlinfo1=0x00, anlinfo2=0x00(Unknown), anlinfo3=0x77, anlinfo4=0x00(No startup type)
#     time=2606021133247653 (DATE_AND_TIME BCD: timestamp of the STOP transition)
#
# The timestamp field is stale from the PLCSIM capture.  STEP 7 uses
# 0x0424 to understand the last mode-transition event for diagnostic
# display, not for real-time clock validation.  The static bytes are
# safe for block-copy compatibility purposes.
#
# SZL 0x0524 (specified mode transition, by index):
#   STEP 7 queries 0x0524/0x5000 (index=0x5000 = STOP mode).
#   PLCSIM returns the identical 20-byte record as 0x0424/0x0000
#   (frame 335 has byte-identical content to frame 317).
#   We return the same static record for index 0x5000; other indexes
#   return None (N_DR=0).
#

SZL_ID_CURR_MODE = 0x0424
SZL_ID_SPEC_MODE = 0x0524
SZL_MODE_RECORD_SIZE = 20

# PLCSIM ground-truth 20-byte record.
# Primary source: plcsim-selective-download.pcap proxy log b4fsw5v9x.output
# lines 35 and 123 (0x0424/0x0000) and line 126 (0x0524/0x5000).
# All three occurrences return the same bytes.
# ereig(2) ae(1) bzu_id(1) res(4) anlinfo1(1) anlinfo2(1) anlinfo3(1) anlinfo4(1) time(8)
_MODE_RECORD = bytes.fromhex('530dff04c7770061000077002606030705117524')
assert len(_MODE_RECORD) == SZL_MODE_RECORD_SIZE


def build_0424_record(context, index):
    """SZL 0x0424 — current mode transition.

    Only index 0x0000 is supported (matches PLCSIM behaviour).
    Returns the static PLCSIM ground-truth record.
    """
    if index != 0x0000:
        return None
    return _MODE_RECORD


def build_0524_record(context, index):
    """SZL 0x0524 — specified mode transition (by index).

    Only index 0x5000 (STOP mode) is supported.  PLCSIM returns the
    same 20-byte record as 0x0424/0x0000 for this index (frame 335,
    byte-identical to frame 317).
    """
    if index != 0x5000:
        return None
    return _MODE_RECORD


def register(catalog):
    catalog.register(SZL_ID_CURR_MODE, SZL_MODE_RECORD_SIZE, build_0424_record)
    catalog.register(SZL_ID_SPEC_MODE, SZL_MODE_RECORD_SIZE, build_0524_record)
