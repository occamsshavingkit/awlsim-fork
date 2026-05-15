# -*- coding: utf-8 -*-
#
# QuackS7 — S7comm block-list / block-info userdata (function group 0x3)
#
# Subfunction 0x01 (List blocks): returns an entry per loaded block with
#                                 its block-type byte + block number.
# Subfunction 0x02 (Get block info): returns metadata for a single block
#                                 identified by ASCII block-type code
#                                 ("0A" = OB, "0B" = DB, ...) and number.
#
# Criterion 17 (Phase 4 Track D), CONTRACT-0038. The wire format is the
# one documented in the Wireshark packet-s7comm.c dissector (see
# 06_S7COMM_PROTOCOL_V1.md).
#
# Layout:
#   S7 Userdata header (0x07)
#     + userdata sub-header  (fg=0x3, sf=0x01 / 0x02)
#     + data section
#         = [ return_code | transport_size | length | payload ]
#
# 0x01 request payload:   empty (length = 0).
#       or alternatively:  [ ASCII block-type byte1, byte2 ]  (2 bytes)
#       — the "list blocks of type" form. We accept both shapes: a
#       zero-length request returns counts across every loaded type;
#       a 2-byte ASCII request returns per-block entries for that type.
#
# 0x01 response payload:
#       For the zero-length request (type-count form) — 4 bytes per
#       type that has at least one block:
#         [ block_type_byte (1)  | 0x30 (1)  | count (2, big-endian) ]
#       The 0x30 fill byte mirrors Wireshark's "block-type ASCII
#       second char" field; it is "0" (0x30) in Siemens captures.
#
#       For the 2-byte ASCII request (per-type listing) — 4 bytes per
#       block:
#         [ block_number (2, big-endian) | block_flags (1) | lang (1) ]
#
# 0x02 request payload (8 bytes):
#       [ 0x30 ] [ ASCII type byte1 ] [ ASCII type byte2 ]
#       [ ASCII block number, 5 bytes, zero-padded left ]
#
# 0x02 response payload (78 bytes):
#       Wireshark's "Block info" record. This handler returns a v1-shaped
#       record with load-bearing fields filled in and timestamps zero
#       (Phase 4 simulator convention). Real Simatic Manager tolerates
#       zero timestamps — the field that matters for its block-folder
#       view is the block type + number + size.
#
# Reference: Wireshark source tree packet-s7comm.c, revision pinned per
# INV-0010. packet-s7comm_szl_ids.c comments "Block_Subfunc_0x01 / 0x02
# / 0x03" for the layout.
#

import struct

from quacks7.s7comm import s7header, userdata


BLOCK_LIST_FG = 0x03
BLOCK_LIST_SUBFUNC_LIST = 0x01
BLOCK_LIST_SUBFUNC_INFO = 0x02

# Block type bytes (binary form, Wireshark "block type byte" field).
BLOCK_TYPE_OB = 0x38
BLOCK_TYPE_DB = 0x41
BLOCK_TYPE_SDB = 0x42
BLOCK_TYPE_FC = 0x43
BLOCK_TYPE_SFC = 0x44
BLOCK_TYPE_FB = 0x45
BLOCK_TYPE_SFB = 0x46
BLOCK_TYPE_UDT = 0x47

# ASCII ("textual") type codes used on the wire for subfunction 0x02
# request payloads: 0x01 = "0A" (OB), 0x02 = "0B" (DB), etc. The
# Wireshark convention maps each numeric type to a two-character ASCII
# code — we accept both ASCII forms below.
ASCII_TYPE_MAP = {
    b"0A": BLOCK_TYPE_OB,   # OB
    b"0B": BLOCK_TYPE_DB,   # DB
    b"0C": BLOCK_TYPE_SDB,  # SDB
    b"0D": BLOCK_TYPE_FC,   # FC
    b"0E": BLOCK_TYPE_SFC,  # SFC
    b"0F": BLOCK_TYPE_FB,   # FB
    b"10": BLOCK_TYPE_SFB,  # SFB
    b"11": BLOCK_TYPE_UDT,  # UDT
}
TYPE_ASCII_MAP = {v: k for k, v in ASCII_TYPE_MAP.items()}

# Data-section framing (same as Read SZL).
RETURN_CODE_SUCCESS = 0xFF
RETURN_CODE_ITEM_NOT_AVAILABLE = 0x0A
TRANSPORT_OCTET_STRING = 0x09

# Block-info response record layout: 78 bytes total.
BLOCK_INFO_RECORD_SIZE = 78

# Block-info response language byte defaults — AWL = 0x01, STL = 0x02,
# SCL = 0x04, DB = 0x05 (Wireshark packet-s7comm_szl_ids.c
# s7comm_userdata_blockinfo_lang). Keep this conservative — AWL for
# code blocks, DB for data blocks.
LANG_AWL = 0x01
LANG_DB = 0x05

# Block flags default (Wireshark "block_flags"): 0x01 = linked. Good
# enough for a loaded block.
BLOCK_FLAGS_LINKED = 0x01

# Block security (Wireshark "blocksecurity"): 0 = no protection.
BLOCK_SECURITY_NONE = 0x00


class BlockListError(Exception):
    """Malformed block-list / block-info request."""


# ---------------------------------------------------------------------
# Data-section framing (mirrors read_szl._encode_data_section)
# ---------------------------------------------------------------------

def _encode_data_section(payload_bytes, return_code=RETURN_CODE_SUCCESS):
    return (bytes([return_code, TRANSPORT_OCTET_STRING])
            + struct.pack(">H", len(payload_bytes))
            + payload_bytes)


def _decode_data_section(data):
    if len(data) < 4:
        raise BlockListError(
            "Block-list data section too short: %d bytes" % len(data))
    return_code = data[0]
    transport = data[1]
    length = struct.unpack(">H", data[2:4])[0]
    if 4 + length != len(data):
        raise BlockListError(
            "Block-list data length mismatch: header %d, buffer %d"
            % (length, len(data) - 4))
    return return_code, transport, data[4:]


# ---------------------------------------------------------------------
# CPU iteration helpers
# ---------------------------------------------------------------------

def _iter_blocks(cpu):
    """Yield (block_type_byte, block_index) for every block on the CPU.

    Tolerates CPU objects that only have some of the allXxx() methods
    (the S7comm test fakes don't; real S7CPU does).
    """
    pairs = [
        (BLOCK_TYPE_OB, "allOBs"),
        (BLOCK_TYPE_DB, "allDBs"),
        (BLOCK_TYPE_FC, "allFCs"),
        (BLOCK_TYPE_FB, "allFBs"),
        (BLOCK_TYPE_SFC, "allSFCs"),
        (BLOCK_TYPE_SFB, "allSFBs"),
        (BLOCK_TYPE_UDT, "allUDTs"),
    ]
    for type_byte, method_name in pairs:
        method = getattr(cpu, method_name, None)
        if method is None:
            continue
        for block in method():
            yield type_byte, getattr(block, "index", 0)


def _collect_counts(cpu):
    """Return dict(block_type_byte -> count) for every loaded block."""
    counts = {}
    for type_byte, _ in _iter_blocks(cpu):
        counts[type_byte] = counts.get(type_byte, 0) + 1
    return counts


def _collect_by_type(cpu, wanted_type_byte):
    """Return list of block_index values for the given type code."""
    return [idx for type_byte, idx in _iter_blocks(cpu)
            if type_byte == wanted_type_byte]


# ---------------------------------------------------------------------
# Payload builders
# ---------------------------------------------------------------------

def _build_counts_payload(counts):
    """Wireshark subfunction 0x01 response, "counts by type" form.

    4 bytes per entry: [ type_byte | 0x30 | count_be16 ].
    """
    out = bytearray()
    # Stable ordering so tests and captures diff cleanly.
    for type_byte in sorted(counts):
        out.append(type_byte)
        out.append(0x30)
        out.extend(struct.pack(">H", counts[type_byte]))
    return bytes(out)


def _build_listing_payload(block_indices):
    """Wireshark subfunction 0x01 response, "listing by type" form.

    4 bytes per entry: [ number_be16 | flags | lang ].
    """
    out = bytearray()
    for idx in sorted(block_indices):
        out.extend(struct.pack(">H", idx & 0xFFFF))
        out.append(BLOCK_FLAGS_LINKED)
        out.append(LANG_AWL)
    return bytes(out)


def _build_block_info_record(cpu, type_byte, block_number):
    """Build the 78-byte block-info response record.

    Returns the record bytes or ``None`` if no such block is loaded.
    """
    block = _find_block(cpu, type_byte, block_number)
    if block is None:
        return None
    # Some blocks expose getMnemonics / getBlockInfo; for the wire format
    # we only need length estimates. Pull what we can and fall back to
    # 0 — Simatic Manager tolerates zero-length metadata.
    mc7_length = _safe_len(getattr(block, "insns", None)) * 4
    load_memory_length = max(mc7_length + 36, 36)

    rec = bytearray(BLOCK_INFO_RECORD_SIZE)
    # byte  0     : block type byte (binary form)
    rec[0] = type_byte
    # bytes 1-2   : block number (big-endian)
    rec[1:3] = struct.pack(">H", block_number & 0xFFFF)
    # byte  3     : language byte (AWL for code, DB for data)
    rec[3] = LANG_DB if type_byte == BLOCK_TYPE_DB else LANG_AWL
    # byte  4     : block flags
    rec[4] = BLOCK_FLAGS_LINKED
    # bytes 5-8   : MC7 length (big-endian u32)
    rec[5:9] = struct.pack(">I", mc7_length & 0xFFFFFFFF)
    # bytes 9-12  : load memory length (big-endian u32)
    rec[9:13] = struct.pack(">I", load_memory_length & 0xFFFFFFFF)
    # byte  13    : security level
    rec[13] = BLOCK_SECURITY_NONE
    # bytes 14-19 : code timestamp (S7 "DATE_AND_TIME" 6-byte BCD form —
    #                zero = epoch in Wireshark)
    # bytes 20-25 : interface timestamp
    # remainder   : author, family, version byte, checksum — left zero
    return bytes(rec)


def _find_block(cpu, type_byte, block_number):
    """Return the block instance matching (type_byte, number) or None."""
    pairs = {
        BLOCK_TYPE_OB: "allOBs",
        BLOCK_TYPE_DB: "allDBs",
        BLOCK_TYPE_FC: "allFCs",
        BLOCK_TYPE_FB: "allFBs",
        BLOCK_TYPE_SFC: "allSFCs",
        BLOCK_TYPE_SFB: "allSFBs",
        BLOCK_TYPE_UDT: "allUDTs",
    }
    method_name = pairs.get(type_byte)
    if method_name is None:
        return None
    method = getattr(cpu, method_name, None)
    if method is None:
        return None
    for block in method():
        if getattr(block, "index", None) == block_number:
            return block
    return None


def _safe_len(obj):
    if obj is None:
        return 0
    try:
        return len(obj)
    except TypeError:
        return 0


# ---------------------------------------------------------------------
# Request decoders
# ---------------------------------------------------------------------

def decode_list_request(request_pdu):
    """Parse a subfunction 0x01 request.

    Returns (header, sub_header, wanted_type_byte_or_None).
    A None wanted_type_byte means the counts-by-type response form.
    """
    header, param_bytes, data_bytes = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_USERDATA:
        raise BlockListError(
            "Block-list expects Userdata msg_type, got 0x%02X"
            % header.msg_type)
    sub = userdata.decode(param_bytes)
    if sub.function_group != BLOCK_LIST_FG:
        raise BlockListError(
            "Block-list wrong function group: 0x%02X" % sub.function_group)
    if sub.subfunction != BLOCK_LIST_SUBFUNC_LIST:
        raise BlockListError(
            "Block-list wrong subfunction: 0x%02X" % sub.subfunction)
    if sub.method != userdata.METHOD_REQUEST:
        raise BlockListError(
            "Block-list method must be request, got 0x%02X" % sub.method)

    _rc, _tr, payload = _decode_data_section(data_bytes)
    if len(payload) == 0:
        return header, sub, None
    if len(payload) == 2:
        ascii_code = bytes(payload)
        if ascii_code not in ASCII_TYPE_MAP:
            raise BlockListError(
                "Block-list unknown ASCII type: %r" % ascii_code)
        return header, sub, ASCII_TYPE_MAP[ascii_code]
    raise BlockListError(
        "Block-list request payload length %d unsupported" % len(payload))


def decode_info_request(request_pdu):
    """Parse a subfunction 0x02 request.

    Returns (header, sub_header, type_byte, block_number).
    """
    header, param_bytes, data_bytes = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_USERDATA:
        raise BlockListError(
            "Block-info expects Userdata msg_type, got 0x%02X"
            % header.msg_type)
    sub = userdata.decode(param_bytes)
    if sub.function_group != BLOCK_LIST_FG:
        raise BlockListError(
            "Block-info wrong function group: 0x%02X" % sub.function_group)
    if sub.subfunction != BLOCK_LIST_SUBFUNC_INFO:
        raise BlockListError(
            "Block-info wrong subfunction: 0x%02X" % sub.subfunction)
    if sub.method != userdata.METHOD_REQUEST:
        raise BlockListError(
            "Block-info method must be request, got 0x%02X" % sub.method)

    _rc, _tr, payload = _decode_data_section(data_bytes)
    if len(payload) != 8:
        raise BlockListError(
            "Block-info payload must be 8 bytes, got %d" % len(payload))
    # payload[0]   = 0x30 (fill)
    # payload[1:3] = ASCII type code
    # payload[3:8] = ASCII decimal block number, zero-padded left
    ascii_code = bytes(payload[1:3])
    if ascii_code not in ASCII_TYPE_MAP:
        raise BlockListError(
            "Block-info unknown ASCII type: %r" % ascii_code)
    type_byte = ASCII_TYPE_MAP[ascii_code]
    number_ascii = bytes(payload[3:8])
    try:
        block_number = int(number_ascii.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise BlockListError(
            "Block-info bad ASCII block number: %r" % number_ascii)
    return header, sub, type_byte, block_number


# ---------------------------------------------------------------------
# Request encoders (test helpers)
# ---------------------------------------------------------------------

def encode_list_request(pdu_ref, type_byte=None, sequence=0):
    """Build a subfunction 0x01 request.

    ``type_byte`` None  -> counts-by-type request (empty payload).
    ``type_byte`` value -> per-type listing request (2-byte ASCII payload).
    """
    sub = userdata.build_request_subheader(
        function_group=BLOCK_LIST_FG,
        subfunction=BLOCK_LIST_SUBFUNC_LIST,
        sequence=sequence)
    param_bytes = userdata.encode(sub)
    if type_byte is None:
        payload = b""
    else:
        payload = TYPE_ASCII_MAP[type_byte]
    data_bytes = _encode_data_section(payload)
    header = s7header.encode_job(
        pdu_ref=pdu_ref,
        param_length=len(param_bytes),
        data_length=len(data_bytes),
        msg_type=s7header.S7_TYPE_USERDATA)
    return header + param_bytes + data_bytes


def encode_info_request(pdu_ref, type_byte, block_number, sequence=0):
    """Build a subfunction 0x02 request."""
    sub = userdata.build_request_subheader(
        function_group=BLOCK_LIST_FG,
        subfunction=BLOCK_LIST_SUBFUNC_INFO,
        sequence=sequence)
    param_bytes = userdata.encode(sub)
    ascii_type = TYPE_ASCII_MAP[type_byte]
    ascii_num = ("%05d" % (block_number & 0xFFFF)).encode("ascii")
    payload = bytes([0x30]) + ascii_type + ascii_num
    data_bytes = _encode_data_section(payload)
    header = s7header.encode_job(
        pdu_ref=pdu_ref,
        param_length=len(param_bytes),
        data_length=len(data_bytes),
        msg_type=s7header.S7_TYPE_USERDATA)
    return header + param_bytes + data_bytes


# ---------------------------------------------------------------------
# Response encoders
# ---------------------------------------------------------------------

def encode_list_response(pdu_ref, payload_bytes, subfunction,
                         sequence=0, return_code=RETURN_CODE_SUCCESS,
                         error_code=0):
    sub = userdata.build_response_subheader(
        function_group=BLOCK_LIST_FG,
        subfunction=subfunction,
        sequence=sequence,
        error_code=error_code)
    param_bytes = userdata.encode(sub)
    data_bytes = _encode_data_section(payload_bytes, return_code=return_code)
    header = s7header.encode_ack_data(
        pdu_ref=pdu_ref,
        param_length=len(param_bytes),
        data_length=len(data_bytes))
    return header + param_bytes + data_bytes


# ---------------------------------------------------------------------
# Server-side handlers
# ---------------------------------------------------------------------

def handle_list(session, request_pdu, cpu):
    """Subfunction 0x01 dispatcher."""
    header, sub, wanted_type = decode_list_request(request_pdu)
    session.touch()

    if cpu is None:
        payload = b""
    elif wanted_type is None:
        payload = _build_counts_payload(_collect_counts(cpu))
    else:
        payload = _build_listing_payload(
            _collect_by_type(cpu, wanted_type))

    return encode_list_response(
        pdu_ref=header.pdu_ref,
        payload_bytes=payload,
        subfunction=BLOCK_LIST_SUBFUNC_LIST,
        sequence=sub.sequence)


def handle_info(session, request_pdu, cpu):
    """Subfunction 0x02 dispatcher."""
    header, sub, type_byte, block_number = decode_info_request(request_pdu)
    session.touch()

    record = None
    if cpu is not None:
        record = _build_block_info_record(cpu, type_byte, block_number)

    if record is None:
        return encode_list_response(
            pdu_ref=header.pdu_ref,
            payload_bytes=b"",
            subfunction=BLOCK_LIST_SUBFUNC_INFO,
            sequence=sub.sequence,
            return_code=RETURN_CODE_ITEM_NOT_AVAILABLE,
            error_code=0xD401)

    return encode_list_response(
        pdu_ref=header.pdu_ref,
        payload_bytes=record,
        subfunction=BLOCK_LIST_SUBFUNC_INFO,
        sequence=sub.sequence)
