# -*- coding: utf-8 -*-
#
# QuackS7 — S7comm block-list / block-info userdata (function group 0x3)
#
# Subfunction 0x01 (List blocks): returns an entry per loaded block with
#                                 its block-type byte + block number.
# Subfunction 0x02 (Get block info): returns metadata for a single block
#                                 identified by ASCII block-type code
#                                 ("0A" = OB, "0B" = DB, ...) and number.
# Subfunction 0x03 (Block Info — MC7 codes): same response shape as 0x02
#                                 but the request payload uses the MC7
#                                 numeric block-type ASCII codes (08=OB,
#                                 0A=DB, 0C=FC, 0E=FB, …) and includes an
#                                 8-byte payload: type(2)+number(5)+
#                                 filesystem(1). STEP 7 sends this between
#                                 block downloads; leaving it unanswered
#                                 causes a ~72 s timeout per block.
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
# 0x03 request payload (8 bytes — MC7 codes, STEP 7 inter-download query):
#       [ ASCII MC7 type byte1 ] [ ASCII MC7 type byte2 ]
#       [ ASCII block number, 5 bytes, zero-padded left ]
#       [ filesystem, 1 byte: 'A'=active, 'P'=passive, 'B'=both ]
#       Type codes: 08=OB, 0A=DB, 0C=FC, 0E=FB, 0B=SDB, 12=UDT
#                   (same as STEP 7 download filename codes)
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

import hashlib
import struct

from quacks7.s7comm import s7header, userdata


BLOCK_LIST_FG = 0x03
BLOCK_LIST_SUBFUNC_LIST = 0x01
BLOCK_LIST_SUBFUNC_INFO = 0x02
# Subfunction 0x03: Block Info with MC7 type codes (STEP 7 download-phase
# inter-block query). Same response shape as 0x02; request payload uses
# 8-byte format: type(2)+number(5)+filesystem(1) with MC7 codes.
BLOCK_LIST_SUBFUNC_BLOCK_INFO = 0x03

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
#
# STEP 7 (real SIMATIC Manager) uses "08" for OB in download filenames
# (e.g. "_0800001P") while the block-info subfunction uses "0A". Both
# must resolve to BLOCK_TYPE_OB so Request Download (0x1A) accepts the
# real STEP 7 filename format.  TYPE_ASCII_MAP keeps "0A" as the
# canonical outbound code.
ASCII_TYPE_MAP = {
    b"08": BLOCK_TYPE_OB,   # OB — STEP 7 download filename variant
    b"0A": BLOCK_TYPE_OB,   # OB — block-info / canonical
    b"0B": BLOCK_TYPE_DB,   # DB
    b"0C": BLOCK_TYPE_SDB,  # SDB
    b"0D": BLOCK_TYPE_FC,   # FC
    b"0E": BLOCK_TYPE_SFC,  # SFC
    b"0F": BLOCK_TYPE_FB,   # FB
    b"10": BLOCK_TYPE_SFB,  # SFB
    b"11": BLOCK_TYPE_UDT,  # UDT
}
TYPE_ASCII_MAP = {v: k for k, v in ASCII_TYPE_MAP.items()}
# b"08" and b"0A" both map to BLOCK_TYPE_OB; "0A" wins in TYPE_ASCII_MAP
# because dict comprehension keeps the last entry.  Explicitly pin "0A"
# as the canonical outbound code for OB.
TYPE_ASCII_MAP[BLOCK_TYPE_OB] = b"0A"

# MC7 numeric block-type ASCII codes used in subfunction 0x03 requests
# (same encoding as STEP 7 download filenames). These differ from
# ASCII_TYPE_MAP which uses the subfunction 0x02 block-list codes.
# Reference: Wireshark packet-s7comm.c s7comm_blocktype_names enum;
# matches block_download.DOWNLOAD_FILENAME_TYPE_MAP overrides.
MC7_ASCII_TYPE_MAP = {
    b"08": BLOCK_TYPE_OB,   # OB
    b"0A": BLOCK_TYPE_DB,   # DB
    b"0B": BLOCK_TYPE_SDB,  # SDB
    b"0C": BLOCK_TYPE_FC,   # FC
    b"0E": BLOCK_TYPE_FB,   # FB
    b"12": BLOCK_TYPE_UDT,  # UDT
    # SFC/SFB not in standard downloads; best-effort fallback:
    b"0D": BLOCK_TYPE_SFC,
    b"0F": BLOCK_TYPE_SFB,
}
# Reverse: binary type byte -> MC7 ASCII code (canonical outbound).
TYPE_MC7_ASCII_MAP = {
    BLOCK_TYPE_OB:  b"08",
    BLOCK_TYPE_DB:  b"0A",
    BLOCK_TYPE_SDB: b"0B",
    BLOCK_TYPE_FC:  b"0C",
    BLOCK_TYPE_FB:  b"0E",
    BLOCK_TYPE_UDT: b"12",
    BLOCK_TYPE_SFC: b"0D",
    BLOCK_TYPE_SFB: b"0F",
}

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
# Upload transfer evidence helpers
# ---------------------------------------------------------------------

def _pdu_reference(pdu_ref=None, pdu_reference=None):
    if pdu_reference is not None:
        return pdu_reference
    return pdu_ref


def start_upload_transfer(session, metadata, pdu_ref=None,
                          pdu_reference=None):
    """Record the start boundary for a classic S7comm upload transfer."""
    return session.begin_block_transfer(
        metadata,
        boundary="start",
        pdu_reference=_pdu_reference(pdu_ref, pdu_reference))


def append_upload_chunk(session, chunk, offset=None, pdu_ref=None,
                        pdu_reference=None):
    """Record one public-safe upload chunk boundary."""
    return session.append_block_transfer_chunk(
        chunk,
        offset=offset,
        boundary="chunk",
        status="accepted",
        pdu_reference=_pdu_reference(pdu_ref, pdu_reference))


def finish_upload_transfer(session, pdu_ref=None, pdu_reference=None,
                           status="completed",
                           completion_status="completed", **kwargs):
    """Record the end boundary for a classic S7comm upload transfer."""
    return session.finish_block_transfer(
        boundary="end",
        status=status,
        completion_status=completion_status,
        pdu_reference=_pdu_reference(pdu_ref, pdu_reference),
        **kwargs)


def _classic_upload_filename(type_byte, block_number, filesystem):
    ascii_type = TYPE_MC7_ASCII_MAP[type_byte]
    ascii_num = ("%05d" % (block_number & 0xFFFF)).encode("ascii")
    return b"_" + ascii_type + ascii_num + bytes(filesystem)


def _record_block_info_upload_evidence(session, header, type_byte,
                                       block_number, filesystem, record):
    session.record_block_transfer_evidence(
        direction="upload",
        boundary="block_info",
        status="completed",
        filename=_classic_upload_filename(type_byte, block_number, filesystem),
        block_type=type_byte,
        block_number=block_number,
        destination=filesystem,
        filesystem=filesystem,
        reported_length=BLOCK_INFO_RECORD_SIZE,
        observed_length=len(record),
        payload_sha256=hashlib.sha256(record).hexdigest(),
        pdu_reference=header.pdu_ref)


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


# Constant prefix bytes 0-7 of every block-info record (PLCSIM ground truth).
_BLOCK_INFO_CONST_PREFIX = bytes([0x01, 0x00, 0x00, 0x4a, 0x12, 0x00, 0x70, 0x70])

# Minimum length of the raw snapshot needed to apply the byte-exact formula.
# mc7_raw must cover [6:42] (36 bytes) AND [78:90] (12 bytes) → need 90 bytes.
_BLOCK_INFO_RAW_MIN_LEN = 90

# Flag byte for each block type in the block-info record (byte [10]).
# 0x05 = data block (DB), 0x01 = code block (OB/FC/FB/SFB/SFC).
_BLOCK_INFO_FLAG_MAP = {
    BLOCK_TYPE_DB: 0x05,
}

# Type byte for each block type in the block-info record (byte [11]).
# These match PLCSIM's wire values (08=OB, 0a=DB, 0c=FC, 0e=FB, etc.).
_BLOCK_INFO_TYPE_MAP = {
    BLOCK_TYPE_OB:  0x08,
    BLOCK_TYPE_DB:  0x0a,
    BLOCK_TYPE_FC:  0x0c,
    BLOCK_TYPE_FB:  0x0e,
    BLOCK_TYPE_SDB: 0x0b,
    BLOCK_TYPE_SFC: 0x0d,
    BLOCK_TYPE_SFB: 0x0f,
    BLOCK_TYPE_UDT: 0x12,
}


def _build_block_info_record(cpu, type_byte, block_number):
    """Build the 78-byte block-info response record.

    Returns the record bytes or ``None`` if no such block is loaded.

    PLCSIM ground truth (plcsim-selective-download.pcap) shows the 78-byte
    record is built directly from the raw MC7 load-memory header that STEP 7
    sent in its Download-Block Ack-Data PDU, using the slice formula:

        CONST_PREFIX(8) + mc7_raw[6:42] + zeros(22) + mc7_raw[78:90]

    where CONST_PREFIX = 01 00 00 4a 12 00 70 70 and mc7_raw is the first
    90 bytes of the block's load-memory payload as STEP 7 sent it.

    When the raw snapshot is present (``_quacks7_block_info_raw``), this
    formula is used byte-for-byte — timestamps, checksum, and all size fields
    are echoed from the original download, so STEP 7's post-download
    block-info verify passes and error 0294:23 is suppressed.

    When the snapshot is absent (old path / pre-stamp blocks), a best-effort
    synthetic record is returned so at least a non-error response is sent.
    """
    block = _find_block(cpu, type_byte, block_number)
    if block is None:
        return None

    raw = getattr(block, "_quacks7_block_info_raw", None)
    if raw is not None and len(raw) >= _BLOCK_INFO_RAW_MIN_LEN:
        # Byte-exact reconstruction from the raw MC7 header (PLCSIM formula).
        return (_BLOCK_INFO_CONST_PREFIX      # bytes [0:8]
                + raw[6:42]                   # bytes [8:44]  (36 bytes)
                + bytes(22)                   # bytes [44:66] (zero padding)
                + raw[78:90])                 # bytes [66:78] (12 bytes: 0100+chksum+zeros)

    # Fallback: no raw snapshot — build from declared/estimated lengths.
    declared_mc7 = getattr(block, "_quacks7_mc7_length", None)
    if declared_mc7 is not None:
        mc7_length = declared_mc7
    else:
        mc7_length = _safe_len(getattr(block, "insns", None)) * 4

    rec = bytearray(BLOCK_INFO_RECORD_SIZE)
    rec[0:8] = _BLOCK_INFO_CONST_PREFIX
    rec[9]   = 0x01
    rec[10]  = _BLOCK_INFO_FLAG_MAP.get(type_byte, 0x01)
    rec[11]  = _BLOCK_INFO_TYPE_MAP.get(type_byte, type_byte)
    rec[12:14] = struct.pack(">H", block_number & 0xFFFF)
    rec[16:18] = struct.pack(">H", mc7_length & 0xFFFF)
    # bytes [66:68] = 0x0100 marker
    rec[66] = 0x01
    rec[67] = 0x00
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


def decode_block_info_request(request_pdu):
    """Parse a subfunction 0x03 (Block Info, MC7 codes) request.

    Returns (header, sub_header, type_byte, block_number, filesystem).
    ``filesystem`` is the raw ASCII byte (b'A', b'B', or b'P').
    """
    header, param_bytes, data_bytes = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_USERDATA:
        raise BlockListError(
            "Block-info-mc7 expects Userdata msg_type, got 0x%02X"
            % header.msg_type)
    sub = userdata.decode(param_bytes)
    if sub.function_group != BLOCK_LIST_FG:
        raise BlockListError(
            "Block-info-mc7 wrong function group: 0x%02X"
            % sub.function_group)
    if sub.subfunction != BLOCK_LIST_SUBFUNC_BLOCK_INFO:
        raise BlockListError(
            "Block-info-mc7 wrong subfunction: 0x%02X" % sub.subfunction)
    if sub.method != userdata.METHOD_REQUEST:
        raise BlockListError(
            "Block-info-mc7 method must be request, got 0x%02X"
            % sub.method)

    _rc, _tr, payload = _decode_data_section(data_bytes)
    if len(payload) != 8:
        raise BlockListError(
            "Block-info-mc7 payload must be 8 bytes, got %d" % len(payload))
    # payload[0:2] = ASCII MC7 type code (e.g. b"0E" for FB)
    # payload[2:7] = ASCII decimal block number, zero-padded left
    # payload[7]   = filesystem byte (b'A', b'B', or b'P')
    ascii_code = bytes(payload[0:2])
    if ascii_code not in MC7_ASCII_TYPE_MAP:
        raise BlockListError(
            "Block-info-mc7 unknown ASCII type: %r" % ascii_code)
    type_byte = MC7_ASCII_TYPE_MAP[ascii_code]
    number_ascii = bytes(payload[2:7])
    try:
        block_number = int(number_ascii.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise BlockListError(
            "Block-info-mc7 bad ASCII block number: %r" % number_ascii)
    filesystem = bytes(payload[7:8])
    return header, sub, type_byte, block_number, filesystem


def encode_block_info_request(pdu_ref, type_byte, block_number,
                               filesystem=b"B", sequence=0):
    """Build a subfunction 0x03 (Block Info, MC7 codes) request.

    Used by test helpers; mirrors what real STEP 7 sends between downloads.
    """
    sub = userdata.build_request_subheader(
        function_group=BLOCK_LIST_FG,
        subfunction=BLOCK_LIST_SUBFUNC_BLOCK_INFO,
        sequence=sequence)
    param_bytes = userdata.encode(sub)
    ascii_type = TYPE_MC7_ASCII_MAP[type_byte]
    ascii_num = ("%05d" % (block_number & 0xFFFF)).encode("ascii")
    payload = ascii_type + ascii_num + filesystem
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
            error_code=0xD209)

    return encode_list_response(
        pdu_ref=header.pdu_ref,
        payload_bytes=record,
        subfunction=BLOCK_LIST_SUBFUNC_INFO,
        sequence=sub.sequence)


def handle_block_info(session, request_pdu, cpu):
    """Subfunction 0x03 dispatcher (Block Info, MC7 codes).

    STEP 7 sends this between block downloads to query each block's
    metadata.  Leaving it unanswered causes a ~72 s timeout per block.
    Returns the 78-byte info record for a known block, or the standard
    "item not available" error for an unknown block — never None.
    """
    header, sub, type_byte, block_number, filesystem = (
        decode_block_info_request(request_pdu))
    session.touch()

    record = None
    if cpu is not None:
        record = _build_block_info_record(cpu, type_byte, block_number)

    if record is None:
        return encode_list_response(
            pdu_ref=header.pdu_ref,
            payload_bytes=b"",
            subfunction=BLOCK_LIST_SUBFUNC_BLOCK_INFO,
            sequence=sub.sequence,
            return_code=RETURN_CODE_ITEM_NOT_AVAILABLE,
            error_code=0xD209)

    _record_block_info_upload_evidence(
        session, header, type_byte, block_number, filesystem, record)

    return encode_list_response(
        pdu_ref=header.pdu_ref,
        payload_bytes=record,
        subfunction=BLOCK_LIST_SUBFUNC_BLOCK_INFO,
        sequence=sub.sequence)
