# -*- coding: utf-8 -*-
#
# QuackS7 — COTP (ISO 8073 Class 0) codec
#
# v1 handles three PDU types:
#   CR (0xE0) — client opens, server answers with CC
#   CC (0xD0) — server confirm
#   DT (0xF0) — data; carries the S7 PDU on top
#
# Layout of CR/CC (variable length due to parameters):
#   [ LI | type | dst_ref(2) | src_ref(2) | class/options |
#     (param_code, param_len, param_value...)* ]
# LI = length of the bytes that follow (fixed 6 + sum of param sizes).
#
# Layout of DT (always 3 bytes):
#   [ LI=2 | type=0xF0 | tpdu_number (bit7 = last-data-unit) ]
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §Layer 3.
#

import struct


COTP_PDU_CR = 0xE0
COTP_PDU_CC = 0xD0
COTP_PDU_DT = 0xF0

COTP_PARAM_TPDU_SIZE = 0xC0
COTP_PARAM_SRC_TSAP = 0xC1
COTP_PARAM_DST_TSAP = 0xC2

DT_LAST_DATA_UNIT = 0x80

# TPDU size code 0x0A = 1024 bytes. Per §Layer 3, real S7-400 accepts
# 0x07..0x0D (128..4096). 0x0A is the Siemens default.
DEFAULT_TPDU_SIZE_CODE = 0x0A
MIN_TPDU_SIZE_CODE = 0x07
MAX_TPDU_SIZE_CODE = 0x0D


class COTPError(Exception):
    """Malformed COTP PDU."""


def _validate_connect_type(pdu_type):
    if pdu_type not in (COTP_PDU_CR, COTP_PDU_CC):
        raise COTPError("Expected CR/CC, got 0x%02X" % pdu_type)


def _validate_tpdu_size_code(tpdu_size_code):
    if not MIN_TPDU_SIZE_CODE <= tpdu_size_code <= MAX_TPDU_SIZE_CODE:
        raise COTPError(
            "TPDU size code 0x%02X outside S7 range 0x%02X..0x%02X"
            % (tpdu_size_code, MIN_TPDU_SIZE_CODE, MAX_TPDU_SIZE_CODE))


def _validate_class_options(class_options):
    if class_options != 0x00:
        raise COTPError(
            "Unsupported COTP class/options 0x%02X" % class_options)


def _validate_connect_common(pdu_type, class_options, tpdu_size_code):
    _validate_connect_type(pdu_type)
    _validate_class_options(class_options)
    _validate_tpdu_size_code(tpdu_size_code)


def _validate_tsaps(src_tsap, dst_tsap):
    if not src_tsap:
        raise COTPError("COTP connect missing source TSAP")
    if not dst_tsap:
        raise COTPError("COTP connect missing destination TSAP")


class CotpConnect(object):
    """CR or CC PDU. Same fields for both — `pdu_type` distinguishes."""

    __slots__ = (
        "pdu_type", "dst_ref", "src_ref", "class_options",
        "tpdu_size_code", "src_tsap", "dst_tsap",
    )

    def __init__(self, pdu_type, dst_ref, src_ref,
                 class_options=0x00,
                 tpdu_size_code=DEFAULT_TPDU_SIZE_CODE,
                 src_tsap=b"", dst_tsap=b""):
        self.pdu_type = pdu_type
        self.dst_ref = dst_ref
        self.src_ref = src_ref
        self.class_options = class_options
        self.tpdu_size_code = tpdu_size_code
        self.src_tsap = src_tsap
        self.dst_tsap = dst_tsap

    def __repr__(self):
        kind = "CR" if self.pdu_type == COTP_PDU_CR else (
            "CC" if self.pdu_type == COTP_PDU_CC else "?(0x%02X)" % self.pdu_type)
        return ("CotpConnect(%s dst_ref=0x%04X src_ref=0x%04X "
                "tpdu=0x%02X src_tsap=%s dst_tsap=%s)"
                % (kind, self.dst_ref, self.src_ref,
                   self.tpdu_size_code,
                   self.src_tsap.hex(), self.dst_tsap.hex()))


def encode_connect(pdu):
    """Encode a CR or CC into wire bytes."""
    _validate_connect_common(
        pdu.pdu_type, pdu.class_options, pdu.tpdu_size_code)

    params = bytearray()
    params += bytes([COTP_PARAM_TPDU_SIZE, 0x01, pdu.tpdu_size_code])
    if pdu.src_tsap:
        params += bytes([COTP_PARAM_SRC_TSAP, len(pdu.src_tsap)]) + pdu.src_tsap
    if pdu.dst_tsap:
        params += bytes([COTP_PARAM_DST_TSAP, len(pdu.dst_tsap)]) + pdu.dst_tsap

    # LI = (6 fixed header bytes after LI) + len(params)
    # Fixed part: type(1) + dst_ref(2) + src_ref(2) + class/options(1) = 6.
    li = 6 + len(params)
    header = struct.pack(
        ">BBHHB", li, pdu.pdu_type,
        pdu.dst_ref, pdu.src_ref, pdu.class_options)
    return header + bytes(params)


def decode_connect(data):
    """Decode a CR or CC. Returns a CotpConnect."""
    if len(data) < 7:
        raise COTPError("COTP connect too short: %d bytes" % len(data))
    li = data[0]
    if 1 + li != len(data):
        raise COTPError(
            "COTP LI mismatch: LI=%d, buffer length=%d" % (li, len(data)))
    pdu_type = data[1]
    _validate_connect_type(pdu_type)
    dst_ref, src_ref = struct.unpack(">HH", data[2:6])
    class_options = data[6]

    tpdu_size_code = DEFAULT_TPDU_SIZE_CODE
    src_tsap = b""
    dst_tsap = b""

    i = 7
    while i < len(data):
        if i + 2 > len(data):
            raise COTPError("COTP truncated parameter at offset %d" % i)
        code, plen = data[i], data[i + 1]
        i += 2
        if i + plen > len(data):
            raise COTPError(
                "COTP param 0x%02X length %d overruns buffer" % (code, plen))
        value = data[i:i + plen]
        i += plen
        if code == COTP_PARAM_TPDU_SIZE:
            if plen != 1:
                raise COTPError("TPDU-size param must be 1 byte, got %d" % plen)
            tpdu_size_code = value[0]
        elif code == COTP_PARAM_SRC_TSAP:
            src_tsap = bytes(value)
        elif code == COTP_PARAM_DST_TSAP:
            dst_tsap = bytes(value)
        # Unknown params: ignore (Siemens adds vendor-specific ones).

    _validate_connect_common(pdu_type, class_options, tpdu_size_code)
    _validate_tsaps(src_tsap, dst_tsap)

    return CotpConnect(
        pdu_type=pdu_type,
        dst_ref=dst_ref, src_ref=src_ref,
        class_options=class_options,
        tpdu_size_code=tpdu_size_code,
        src_tsap=src_tsap, dst_tsap=dst_tsap)


def encode_dt(payload, last_data_unit=True):
    """Wrap an S7 PDU payload in a COTP DT header."""
    if not payload:
        raise COTPError("COTP DT payload is empty")
    tpdu_nr = DT_LAST_DATA_UNIT if last_data_unit else 0x00
    return bytes([0x02, COTP_PDU_DT, tpdu_nr]) + payload


def decode_dt(data):
    """Unwrap a COTP DT. Returns (payload_bytes, last_data_unit_flag)."""
    if len(data) < 3:
        raise COTPError("COTP DT too short: %d bytes" % len(data))
    li = data[0]
    if li != 0x02:
        raise COTPError("COTP DT LI must be 2, got %d" % li)
    if data[1] != COTP_PDU_DT:
        raise COTPError("Expected DT, got 0x%02X" % data[1])
    tpdu_nr = data[2]
    if tpdu_nr & ~DT_LAST_DATA_UNIT:
        raise COTPError(
            "COTP DT reserved TPDU-number bits set: 0x%02X" % tpdu_nr)
    if len(data) == 3:
        raise COTPError("COTP DT payload is empty")
    last = bool(tpdu_nr & DT_LAST_DATA_UNIT)
    return bytes(data[3:]), last


def make_cc_from_cr(cr, server_src_ref):
    """Build a CC that accepts a CR.

    The server echoes the TSAPs and the class/options back, sets
    dst_ref to the client's src_ref, and picks its own src_ref. The
    server may downgrade tpdu_size_code but not upgrade it.
    """
    if cr.pdu_type != COTP_PDU_CR:
        raise COTPError("make_cc_from_cr: input is not a CR")
    _validate_connect_common(
        cr.pdu_type, cr.class_options, cr.tpdu_size_code)
    _validate_tsaps(cr.src_tsap, cr.dst_tsap)
    return CotpConnect(
        pdu_type=COTP_PDU_CC,
        dst_ref=cr.src_ref,
        src_ref=server_src_ref,
        class_options=cr.class_options,
        tpdu_size_code=cr.tpdu_size_code,
        src_tsap=cr.src_tsap,
        dst_tsap=cr.dst_tsap)


def pdu_type(data):
    """Return the PDU type byte of a COTP PDU without fully parsing."""
    if len(data) < 2:
        raise COTPError("COTP PDU too short to identify: %d bytes" % len(data))
    return data[1]
