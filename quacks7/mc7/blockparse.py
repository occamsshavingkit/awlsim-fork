# -*- coding: utf-8 -*-
"""
S7 block parser -- reads BAUSTEIN.DBF / SUBBLK.DBF + .DBT memo files.

The Step 7 v5.x offline block store uses dBASE III with memo files:

  BAUSTEIN.DBF  -- one row per block (TYP, NUMMER, ATTRIBS, SUBBLOCKS memo)
  BAUSTEIN.DBT  -- memo file for BAUSTEIN.DBF (stores SUBBLOCKS / UDA blobs)
  SUBBLK.DBF    -- one row per block-section (SUBBLKTYP, BLKNUMBER, MC5CODE, SSBPART, ADDINFO)
  SUBBLK.DBT    -- memo file for SUBBLK.DBF (stores actual binary data)

Memo format (dBASE IV/FoxPro variant):
  Bytes 0-3:  0xFFFF0800  (binary memo marker, stored LE as ff ff 08 00)
  Bytes 4-7:  uint32-LE   length of data following
  Bytes 8+:   raw data

dBASE III header (first 32 bytes):
  Byte 0:     version flag (0x8B = dBASE IV w/ memo)
  Bytes 1-3:  date (YY, MM, DD)
  Bytes 4-7:  uint32-LE number of records
  Bytes 8-9:  uint16-LE header length (including terminator)
  Bytes 10-11: uint16-LE record length

Field descriptors (32 bytes each, starting at offset 32):
  Bytes 0-10:  field name (null-terminated ASCII)
  Byte 11:     field type ('C'=char, 'N'=numeric, 'M'=memo, 'L'=logical)
  Byte 16:     field length

Terminated by 0x0D byte, then records start at header_length offset.
Each record: 1-byte deletion flag (' '=active, '*'=deleted) + field data.

References:
  - Stp7Toolbox (GitHub) -- primary format reference
  - Reverse-engineered from ProLeiT Plant iT S7-400 corpus
"""

from __future__ import annotations

import os
import struct
from typing import Any, Dict, List, Optional, Tuple

from quacks7.mc7.model import (
    BLOCK_FRAME_SOURCE_S7COMM_DOWNLOAD,
    BLOCK_FRAME_SOURCE_S7COMM_UPLOAD,
    BLOCK_FRAME_VALIDATION_INCOMPLETE,
    BLOCK_FRAME_VALIDATION_REJECTED,
    BLOCK_FRAME_VALIDATION_VALIDATED,
    BlockBody,
    BlockFrameValidation,
    BlockHeader,
    BlockType,
    InterfaceSection,
    MC7_CLASSIC_EXCLUDED_BLOCK_TYPES,
    MC7_CLASSIC_ORDINARY_BLOCK_TYPES,
    ParsedBlock,
)
from quacks7.mc7.reject_log import (
    DIAG_INCOMPLETE_BLOCK_TRANSFER_PAYLOAD,
    DIAG_UNSUPPORTED_BLOCK_CLASS,
    classify_mc7_exclusion,
)


LIVE_DB_LOAD_MEMORY_HEADER_LENGTH = 36
LIVE_DB_LOAD_MEMORY_TRAILER_LENGTH = 36

# Offset within the 36-byte header where the per-section length fields live.
# Layout (big-endian, offsets from start of the "pp" block):
#   [0:2]   "pp" signature
#   [2]     version (0x01)
#   [3]     version2 (0x01)
#   [4]     attribute
#   [5]     block_type
#   [6:8]   block_number (u16 BE)
#   [8:12]  load_memory_length (u32 BE)
#   [12:28] timestamps / unknown fields
#   [28:30] interface_section_length (u16 BE) — bytes of interface data after header
#   [30:32] code_section_header_length (u16 BE) — extra bytes between iface and mc7
#                                                 (0 when no interface section; 6 otherwise)
#   [32:34] reserved / unknown (u16 BE)
#   [34:36] mc7_length (u16 BE) — byte count of MC7 body
#
# Body layout:
#   header(36) + mc7(mc7_len) + non-code/interface suffix + footer(36)
#
# Verified against:
#   - QuackS7 local notes capture `docs/notes/step7-plcsim-full-download.pcap`
#     (OB1, FC1; raw capture remains local-only)
#   - local reject-log corpus summaries (cfad300a, daa6b17f, ae907653, c0d84ae7)
_IFACE_LEN_OFFSET = 28        # u16 BE: interface section length
_MC7_LEN_OFFSET = 34          # u16 BE: MC7 body length  (NOT u32 at offset 32!)

_BLOCK_FRAME_HEADER_LENGTH = LIVE_DB_LOAD_MEMORY_HEADER_LENGTH
_BLOCK_FRAME_FOOTER_LENGTH = LIVE_DB_LOAD_MEMORY_TRAILER_LENGTH
_BLOCK_FRAME_MARKER = b"pp"

_PROPERTY_SDB = 0x10
_PROPERTY_DB_INSTANCE = 0x20


def parse_block_frame(source):
    """Parse public structural metadata from one MC7 block frame."""
    raw = _payload_bytes(source.payload_ref)
    raw_len = len(raw)

    if raw_len < 2:
        return _frame_result(
            status=_incomplete_or_rejected(source, raw_len, 2),
            diagnostic=_incomplete_diag_or(source, "marker truncated"),
        )
    if raw[0:2] != _BLOCK_FRAME_MARKER:
        return _frame_result(
            status=BLOCK_FRAME_VALIDATION_REJECTED,
            diagnostic="malformed block marker",
        )
    if raw_len < _BLOCK_FRAME_HEADER_LENGTH:
        return _frame_result(
            status=_incomplete_or_rejected(
                source,
                raw_len,
                _BLOCK_FRAME_HEADER_LENGTH,
            ),
            diagnostic=_incomplete_diag_or(source, "header truncated"),
        )

    version = raw[2]
    language_marker = _language_marker(raw)
    raw_flags = raw[4]
    block_type = _block_type(raw[5])
    block_number = struct.unpack_from(">H", raw, 6)[0]
    declared_block_length = struct.unpack_from(">I", raw, 8)[0]
    local_data_size = _local_data_size(raw, block_type)
    interface_length = struct.unpack_from(">H", raw, _IFACE_LEN_OFFSET)[0]
    declared_body_length = _declared_body_length(raw, block_type)
    properties = _frame_properties(
        raw_flags,
        block_type,
        interface_length,
        raw,
    )

    if declared_block_length != raw_len:
        return _frame_result(
            status=_incomplete_or_rejected(
                source,
                raw_len,
                declared_block_length,
            ),
            block_type=block_type,
            block_number=block_number,
            language_marker=language_marker,
            properties=properties,
            version=version,
            declared_block_length=declared_block_length,
            declared_body_length=declared_body_length,
            local_data_size=local_data_size,
            diagnostic=_incomplete_diag_or(
                source,
                "declared block length mismatch",
            ),
        )

    footer_start = declared_block_length - _BLOCK_FRAME_FOOTER_LENGTH
    if footer_start < _BLOCK_FRAME_HEADER_LENGTH:
        return _frame_result(
            status=BLOCK_FRAME_VALIDATION_REJECTED,
            block_type=block_type,
            block_number=block_number,
            language_marker=language_marker,
            properties=properties,
            version=version,
            declared_block_length=declared_block_length,
            declared_body_length=declared_body_length,
            local_data_size=local_data_size,
            diagnostic="declared block length leaves no footer",
        )

    footer_marker = raw[footer_start:footer_start + 4]
    exclusion = classify_mc7_exclusion(
        block_type=block_type,
        properties=properties,
        source_kind=source.source_kind,
        source_ref=source.source_ref,
        transfer_ref=source.transfer_ref,
        offline_record_ref=source.offline_record_ref,
        footer_marker=footer_marker,
    )
    if exclusion is not None:
        return _excluded_result(
            block_type,
            block_number,
            language_marker,
            properties,
            version,
            declared_block_length,
            declared_body_length,
            local_data_size,
            exclusion.diagnostic,
        )

    block_type_diag = _block_type_diagnostic(block_type, footer_marker)
    if block_type_diag is not None:
        return _excluded_result(
            block_type,
            block_number,
            language_marker,
            properties,
            version,
            declared_block_length,
            declared_body_length,
            local_data_size,
            block_type_diag,
        )

    shape_diag = _section_shape_diagnostic(
        block_type,
        interface_length,
        declared_body_length,
        local_data_size,
        footer_start,
    )
    if shape_diag is not None:
        return _frame_result(
            status=BLOCK_FRAME_VALIDATION_REJECTED,
            block_type=block_type,
            block_number=block_number,
            language_marker=language_marker,
            properties=properties,
            version=version,
            declared_block_length=declared_block_length,
            declared_body_length=declared_body_length,
            local_data_size=local_data_size,
            diagnostic=shape_diag,
        )

    body_start, body_end = _body_bounds(
        block_type,
        interface_length,
        declared_body_length,
    )
    if body_end > footer_start:
        return _frame_result(
            status=BLOCK_FRAME_VALIDATION_REJECTED,
            block_type=block_type,
            block_number=block_number,
            language_marker=language_marker,
            properties=properties,
            version=version,
            declared_block_length=declared_block_length,
            declared_body_length=declared_body_length,
            local_data_size=local_data_size,
            diagnostic="body range overlaps footer",
        )

    footer_metadata = _footer_metadata(
        raw,
        footer_start,
        interface_length,
    )
    footer_diag = _footer_diagnostic(
        raw,
        footer_start,
        block_type,
        block_number,
        version,
    )
    if footer_diag is not None:
        return _frame_result(
            status=BLOCK_FRAME_VALIDATION_REJECTED,
            block_type=block_type,
            block_number=block_number,
            language_marker=language_marker,
            properties=properties,
            version=version,
            declared_block_length=declared_block_length,
            declared_body_length=declared_body_length,
            local_data_size=local_data_size,
            footer_metadata=footer_metadata,
            diagnostic=footer_diag,
        )

    body_ref = raw[body_start:body_end]
    return _frame_result(
        status=BLOCK_FRAME_VALIDATION_VALIDATED,
        block_type=block_type,
        block_number=block_number,
        language_marker=language_marker,
        properties=properties,
        version=version,
        declared_block_length=declared_block_length,
        declared_body_length=declared_body_length,
        observed_body_length=len(body_ref),
        local_data_size=local_data_size,
        body_ref=body_ref,
        footer_metadata=footer_metadata,
    )


def _payload_bytes(payload_ref):
    if isinstance(payload_ref, bytes):
        return payload_ref
    if isinstance(payload_ref, bytearray):
        return bytes(payload_ref)
    if isinstance(payload_ref, memoryview):
        return payload_ref.tobytes()
    if hasattr(payload_ref, "read"):
        return bytes(payload_ref.read())
    return bytes(payload_ref)


def _is_s7comm_transfer(source):
    return source.source_kind in (
        BLOCK_FRAME_SOURCE_S7COMM_DOWNLOAD,
        BLOCK_FRAME_SOURCE_S7COMM_UPLOAD,
    )


def _incomplete_or_rejected(source, observed_length, expected_length):
    if _is_s7comm_transfer(source) and observed_length < expected_length:
        return BLOCK_FRAME_VALIDATION_INCOMPLETE
    return BLOCK_FRAME_VALIDATION_REJECTED


def _incomplete_diag_or(source, fallback):
    if _is_s7comm_transfer(source):
        return DIAG_INCOMPLETE_BLOCK_TRANSFER_PAYLOAD
    return fallback


def _language_marker(raw):
    if raw[12] != 0:
        return raw[12]
    return raw[3]


def _block_type(raw_block_type):
    try:
        return BlockType(raw_block_type)
    except ValueError:
        return raw_block_type


def _declared_body_length(raw, block_type):
    if block_type == BlockType.DB:
        return struct.unpack_from(">I", raw, 32)[0]
    return struct.unpack_from(">H", raw, _MC7_LEN_OFFSET)[0]


def _local_data_size(raw, block_type):
    if block_type in (BlockType.DB, BlockType.UDT):
        return 0
    return struct.unpack_from(">H", raw, 24)[0]


def _frame_properties(raw_flags, block_type, interface_length, raw):
    properties = {
        "raw_flags": raw_flags,
        "executable": block_type in (BlockType.OB, BlockType.FC, BlockType.FB),
        "protected": bool(raw_flags & 0x40),
        "encrypted": bool(raw_flags & 0x80),
        "sdb": bool(raw_flags & _PROPERTY_SDB),
        "ordinary": block_type in MC7_CLASSIC_ORDINARY_BLOCK_TYPES,
        "runtime_state_changed": False,
    }
    if block_type == BlockType.DB:
        db_kind = "instance" if raw_flags & _PROPERTY_DB_INSTANCE else "shared"
        properties["db_kind"] = db_kind
        if db_kind == "instance" and interface_length >= 2:
            assoc_offset = _BLOCK_FRAME_HEADER_LENGTH + interface_length - 2
            if assoc_offset + 2 <= len(raw):
                properties["associated_fb"] = struct.unpack_from(
                    ">H", raw, assoc_offset)[0]
    elif block_type == BlockType.UDT:
        properties["db_kind"] = "udt_layout_source"
    return properties


def _block_type_diagnostic(block_type, footer_marker):
    if block_type in MC7_CLASSIC_EXCLUDED_BLOCK_TYPES:
        return DIAG_UNSUPPORTED_BLOCK_CLASS
    if block_type not in MC7_CLASSIC_ORDINARY_BLOCK_TYPES:
        return DIAG_UNSUPPORTED_BLOCK_CLASS
    return None


def _section_shape_diagnostic(block_type, interface_length,
                              declared_body_length, local_data_size,
                              footer_start):
    if interface_length > footer_start - _BLOCK_FRAME_HEADER_LENGTH:
        return "interface length exceeds block body range"
    if block_type == BlockType.DB:
        expected_footer_start = (
            _BLOCK_FRAME_HEADER_LENGTH + interface_length
            + declared_body_length
        )
        if expected_footer_start != footer_start:
            return "DB declared body length mismatch"
    elif block_type == BlockType.UDT:
        if declared_body_length != 0:
            return "UDT frame declares executable body bytes"
        expected_footer_start = _BLOCK_FRAME_HEADER_LENGTH + interface_length
        if expected_footer_start != footer_start:
            return "UDT layout length mismatch"
    else:
        suffix_length = (
            footer_start - _BLOCK_FRAME_HEADER_LENGTH - declared_body_length
        )
        if suffix_length < 0:
            return "body range overlaps footer"
        if interface_length > suffix_length:
            return "interface length exceeds block suffix"
    return None


def _body_bounds(block_type, interface_length, declared_body_length):
    if block_type == BlockType.DB:
        body_start = _BLOCK_FRAME_HEADER_LENGTH + interface_length
    elif block_type == BlockType.UDT:
        body_start = _BLOCK_FRAME_HEADER_LENGTH + interface_length
    else:
        body_start = _BLOCK_FRAME_HEADER_LENGTH
    return body_start, body_start + declared_body_length


def _footer_metadata(raw, footer_start, interface_length):
    marker = raw[footer_start:footer_start + 2]
    shape = raw[footer_start:footer_start + 4]
    return {
        "marker": marker,
        "shape": shape,
        "footer_length": _BLOCK_FRAME_FOOTER_LENGTH,
        "layout_length": interface_length,
    }


def _footer_diagnostic(raw, footer_start, block_type, block_number, version):
    marker = raw[footer_start:footer_start + 4]
    footer = raw[footer_start:footer_start + _BLOCK_FRAME_FOOTER_LENGTH]
    if footer == b"\x00" * _BLOCK_FRAME_FOOTER_LENGTH:
        return None
    if marker == b"DBFT":
        if block_type != BlockType.DB:
            return "footer metadata mismatch"
        return None
    if marker == b"UDTF":
        if block_type != BlockType.UDT:
            return "footer metadata mismatch"
        return None
    if marker[0:2] != b"\x00\x00":
        return "malformed footer metadata"
    footer_number = struct.unpack_from(">H", raw, footer_start + 2)[0]
    footer_type = _block_type(raw[footer_start + 4])
    footer_version = raw[footer_start + 5]
    if (footer_number != block_number
            or footer_type != block_type
            or footer_version != version):
        return "footer metadata mismatch"
    return None


def _frame_result(status, block_type=None, block_number=None,
                  language_marker=None, properties=None, version=None,
                  declared_block_length=None, declared_body_length=None,
                  observed_body_length=None, local_data_size=None,
                  body_ref=None, footer_metadata=None, diagnostic=None):
    return BlockFrameValidation(
        status=status,
        block_type=block_type,
        block_number=block_number,
        language_marker=language_marker,
        properties=properties or {},
        version=version,
        declared_block_length=declared_block_length,
        declared_body_length=declared_body_length,
        observed_body_length=observed_body_length,
        local_data_size=local_data_size,
        body_ref=body_ref,
        footer_metadata=footer_metadata or {},
        diagnostic=diagnostic,
    )


def _excluded_result(block_type, block_number, language_marker, properties,
                     version, declared_block_length, declared_body_length,
                     local_data_size, diagnostic):
    return _frame_result(
        status=BLOCK_FRAME_VALIDATION_REJECTED,
        block_type=block_type,
        block_number=block_number,
        language_marker=language_marker,
        properties=properties,
        version=version,
        declared_block_length=declared_block_length,
        declared_body_length=declared_body_length,
        local_data_size=local_data_size,
        diagnostic=diagnostic,
    )


class LiveDbLoadMemoryDecodeError(ValueError):
    """Malformed live DB load-memory image."""


class LiveCodeLoadMemoryDecodeError(ValueError):
    """Malformed live code-block load-memory image."""


class LiveDbLoadMemory(object):
    """Decoded live DB load-memory bytes awaiting activation."""

    __slots__ = (
        "db_number",
        "load_memory_length",
        "interface_length",
        "data_length",
        "interface_bytes",
        "data_bytes",
    )

    def __init__(self, db_number, load_memory_length, interface_length,
                 data_length, interface_bytes, data_bytes):
        self.db_number = db_number
        self.load_memory_length = load_memory_length
        self.interface_length = interface_length
        self.data_length = data_length
        self.interface_bytes = interface_bytes
        self.data_bytes = data_bytes


class LiveCodeLoadMemory(object):
    """Decoded live OB/FC/FB/UDT load-memory bytes awaiting activation."""

    __slots__ = (
        "block_type",
        "block_number",
        "load_memory_length",
        "interface_length",
        "mc7_length",
        "interface_bytes",
        "mc7_bytes",
    )

    def __init__(self, block_type, block_number, load_memory_length,
                 interface_length, mc7_length, interface_bytes, mc7_bytes):
        self.block_type = block_type
        self.block_number = block_number
        self.load_memory_length = load_memory_length
        self.interface_length = interface_length
        self.mc7_length = mc7_length
        self.interface_bytes = interface_bytes
        self.mc7_bytes = mc7_bytes


def decode_live_db_load_memory(raw_bytes, expected_block_number,
                               expected_load_memory_length,
                               expected_data_length):
    """Decode a DB live-download load-memory image.

    The live DB image is a fixed 36-byte header, a variable interface
    section, the initial DB data bytes, and a 36-byte trailing
    load-memory footer. All declared bounds are checked before slicing.
    """
    raw = bytes(raw_bytes)
    raw_len = len(raw)
    if raw_len != expected_load_memory_length:
        raise LiveDbLoadMemoryDecodeError("DB load-memory length mismatch")
    if raw_len < LIVE_DB_LOAD_MEMORY_HEADER_LENGTH:
        raise LiveDbLoadMemoryDecodeError("DB load-memory header truncated")

    observed_load_length = struct.unpack_from(">I", raw, 8)[0]
    observed_block_number = struct.unpack_from(">H", raw, 6)[0]
    interface_length = struct.unpack_from(">H", raw, 28)[0]
    data_length = struct.unpack_from(">I", raw, 32)[0]

    if raw[0:2] != b"pp":
        raise LiveDbLoadMemoryDecodeError("DB load-memory signature mismatch")
    if raw[5] != BlockType.DB or observed_block_number != expected_block_number:
        raise LiveDbLoadMemoryDecodeError("DB load-memory identity mismatch")
    if observed_load_length != expected_load_memory_length:
        raise LiveDbLoadMemoryDecodeError("DB load-memory declared length mismatch")
    if data_length != expected_data_length:
        raise LiveDbLoadMemoryDecodeError("DB data length mismatch")
    if interface_length <= 0:
        raise LiveDbLoadMemoryDecodeError("DB interface section missing")

    interface_start = LIVE_DB_LOAD_MEMORY_HEADER_LENGTH
    data_start = interface_start + interface_length
    data_end = data_start + data_length
    if data_start > raw_len or data_end > raw_len:
        raise LiveDbLoadMemoryDecodeError("DB section bounds impossible")
    if raw_len - data_end != LIVE_DB_LOAD_MEMORY_TRAILER_LENGTH:
        raise LiveDbLoadMemoryDecodeError("DB section footer length mismatch")

    return LiveDbLoadMemory(
        db_number=observed_block_number,
        load_memory_length=observed_load_length,
        interface_length=interface_length,
        data_length=data_length,
        interface_bytes=raw[interface_start:data_start],
        data_bytes=raw[data_start:data_end])


def decode_live_code_load_memory(raw_bytes, expected_block_type,
                                 expected_block_number,
                                 expected_load_memory_length,
                                 expected_mc7_length):
    """Decode an OB/FC/FB/UDT live-download load-memory image.

    Layout (verified against PLCSIM pcap + reject-log corpus):
      header(36) + mc7(u16[34]) + non-code/interface suffix + footer(36)

    Key corrections vs. the previous implementation:
      - mc7_length is a u16 at offset 34, NOT a u32 at offset 32.
        Offset 32 is a 2-byte reserved/unknown field; reading it as a u32
        produces a garbage 32-bit value that does not match the declared
        mc7 length from the Request-download.
      - mc7_start is the first byte after the fixed live header.
      - interface_length at offset 28 is used only to trim the SSB bytes
        returned to downstream parsers when it fits in the suffix before
        the footer.
    """
    raw = bytes(raw_bytes)
    raw_len = len(raw)
    if raw_len != expected_load_memory_length:
        raise LiveCodeLoadMemoryDecodeError(
            "code load-memory length mismatch")
    if raw_len < LIVE_DB_LOAD_MEMORY_HEADER_LENGTH:
        raise LiveCodeLoadMemoryDecodeError(
            "code load-memory header truncated")

    observed_block_type = raw[5]
    observed_block_number = struct.unpack_from(">H", raw, 6)[0]
    observed_load_length = struct.unpack_from(">I", raw, 8)[0]
    declared_interface_length = struct.unpack_from(">H", raw,
                                                   _IFACE_LEN_OFFSET)[0]
    mc7_length = struct.unpack_from(">H", raw, _MC7_LEN_OFFSET)[0]

    if raw[0:2] != b"pp":
        raise LiveCodeLoadMemoryDecodeError(
            "code load-memory signature mismatch")
    if (observed_block_type != int(expected_block_type)
            or observed_block_number != expected_block_number):
        raise LiveCodeLoadMemoryDecodeError(
            "code load-memory identity mismatch")
    if observed_load_length != expected_load_memory_length:
        raise LiveCodeLoadMemoryDecodeError(
            "code load-memory declared length mismatch")
    if mc7_length != expected_mc7_length:
        raise LiveCodeLoadMemoryDecodeError("code MC7 length mismatch")

    mc7_start = LIVE_DB_LOAD_MEMORY_HEADER_LENGTH
    mc7_end = mc7_start + mc7_length
    footer_start = raw_len - LIVE_DB_LOAD_MEMORY_TRAILER_LENGTH
    if footer_start < mc7_start or mc7_end > footer_start:
        raise LiveCodeLoadMemoryDecodeError("code section bounds impossible")
    if raw_len - footer_start != LIVE_DB_LOAD_MEMORY_TRAILER_LENGTH:
        raise LiveCodeLoadMemoryDecodeError(
            "code section footer length mismatch")
    suffix_length = footer_start - mc7_end
    if declared_interface_length <= suffix_length:
        interface_start = footer_start - declared_interface_length
    else:
        interface_start = mc7_end
    interface_bytes = raw[interface_start:footer_start]
    interface_length = len(interface_bytes)

    return LiveCodeLoadMemory(
        block_type=observed_block_type,
        block_number=observed_block_number,
        load_memory_length=observed_load_length,
        interface_length=interface_length,
        mc7_length=mc7_length,
        interface_bytes=interface_bytes,
        mc7_bytes=raw[mc7_start:mc7_end])


# ---------------------------------------------------------------------------
# Low-level dBASE III reader
# ---------------------------------------------------------------------------

class DBaseField:
    """One field descriptor from a .DBF header."""
    __slots__ = ("name", "type", "length", "decimal")

    def __init__(self, name: str, ftype: str, length: int, decimal: int = 0):
        self.name = name
        self.type = ftype
        self.length = length
        self.decimal = decimal

    def __repr__(self) -> str:
        return f"DBaseField({self.name!r}, {self.type}, len={self.length})"


class DBaseReader:
    """
    Minimal dBASE III / IV reader with memo (.DBT) support.

    Only reads fields needed for S7 block parsing: C, N, M, L types.
    Memo pointers are resolved lazily from the associated .DBT file.
    """

    # dBASE IV / FoxPro binary memo block marker (stored LE)
    MEMO_BINARY_MARKER = 0x0008FFFF

    def __init__(self, dbf_path: str, dbt_path: Optional[str] = None):
        self.dbf_path = dbf_path
        self.dbt_path = dbt_path
        self.fields: List[DBaseField] = []
        self.num_records = 0
        self.header_length = 0
        self.record_length = 0
        self._memo_block_size = 512  # default

        self._parse_header()
        if self.dbt_path and os.path.isfile(self.dbt_path):
            self._parse_memo_header()

    def _parse_header(self) -> None:
        with open(self.dbf_path, "rb") as f:
            hdr = f.read(32)
            if len(hdr) < 32:
                raise ValueError(f"DBF file too short: {self.dbf_path}")

            self.num_records = struct.unpack_from("<I", hdr, 4)[0]
            self.header_length = struct.unpack_from("<H", hdr, 8)[0]
            self.record_length = struct.unpack_from("<H", hdr, 10)[0]

            # Parse field descriptors
            f.seek(32)
            while True:
                fd = f.read(32)
                if len(fd) < 32 or fd[0] == 0x0D:
                    break
                name = fd[:11].split(b"\x00")[0].decode("ascii", errors="replace")
                ftype = chr(fd[11])
                length = fd[16]
                decimal = fd[17]
                self.fields.append(DBaseField(name, ftype, length, decimal))

    def _parse_memo_header(self) -> None:
        with open(self.dbt_path, "rb") as f:
            hdr = f.read(64)
            # Block size at offset 20-21 (uint16-LE) -- 0 means default 512
            bs = struct.unpack_from("<H", hdr, 20)[0]
            if bs > 0:
                self._memo_block_size = bs

    def read_records(
        self,
        include_deleted: bool = False,
    ) -> List[Dict[str, Any]]:
        """Read all records, returning a list of field-name -> value dicts."""
        records = []
        with open(self.dbf_path, "rb") as f:
            f.seek(self.header_length)
            for _ in range(self.num_records):
                rec_bytes = f.read(self.record_length)
                if len(rec_bytes) < self.record_length:
                    break
                deleted = rec_bytes[0:1] == b"*"
                if deleted and not include_deleted:
                    continue

                row: Dict[str, Any] = {}
                offset = 1  # skip deletion flag
                for field in self.fields:
                    raw = rec_bytes[offset : offset + field.length]
                    if field.type in ("C", "N"):
                        row[field.name] = raw.decode("latin-1", errors="replace")
                    elif field.type == "M":
                        # Memo pointer: 10-char string of digits
                        row[field.name] = raw.decode("latin-1", errors="replace")
                    elif field.type == "L":
                        row[field.name] = raw
                    else:
                        row[field.name] = raw
                    offset += field.length

                records.append(row)
        return records

    def read_memo(self, pointer_str: str) -> Optional[bytes]:
        """
        Read a memo block given the string pointer from a Memo field.

        Returns the raw binary content (after the 8-byte memo header),
        or None if the pointer is empty / invalid.
        """
        ptr_stripped = pointer_str.strip()
        if not ptr_stripped or ptr_stripped == "0":
            return None
        if not self.dbt_path or not os.path.isfile(self.dbt_path):
            return None

        try:
            block_num = int(ptr_stripped)
        except ValueError:
            return None

        if block_num <= 0:
            return None

        with open(self.dbt_path, "rb") as f:
            file_offset = self._memo_block_size * block_num
            f.seek(file_offset)
            memo_hdr = f.read(8)
            if len(memo_hdr) < 8:
                return None

            # Parse memo header: type (4 bytes LE) + length (4 bytes LE)
            memo_type = struct.unpack_from("<I", memo_hdr, 0)[0]
            memo_len = struct.unpack_from("<I", memo_hdr, 4)[0]

            if memo_type != self.MEMO_BINARY_MARKER:
                # Not a recognized binary memo -- skip
                return None

            if memo_len <= 0 or memo_len > 100_000_000:
                # Sanity check
                return None

            data = f.read(memo_len)
            return data


# ---------------------------------------------------------------------------
# BAUSTEIN.DBF reader -- block catalog
# ---------------------------------------------------------------------------

class BausteinRecord:
    """One row from BAUSTEIN.DBF (the block catalog)."""
    __slots__ = (
        "block_id", "block_type", "block_number",
        "attribs_raw", "links", "subblocks_ptr", "uda_ptr",
    )

    def __init__(
        self,
        block_id: int,
        block_type: int,
        block_number: int,
        attribs_raw: str,
        links: int,
        subblocks_ptr: str,
        uda_ptr: str,
    ):
        self.block_id = block_id
        self.block_type = block_type
        self.block_number = block_number
        self.attribs_raw = attribs_raw
        self.links = links
        self.subblocks_ptr = subblocks_ptr
        self.uda_ptr = uda_ptr

    def __repr__(self) -> str:
        bt = BlockType.label(self.block_type)
        return f"BausteinRecord({bt}{self.block_number})"


def read_baustein_catalog(container_dir: str) -> List[BausteinRecord]:
    """
    Read BAUSTEIN.DBF from a container directory.

    Args:
        container_dir: path to ombstx/offline/<hex-id>/ directory

    Returns:
        List of BausteinRecord, one per non-deleted block in the catalog.
    """
    dbf_path = _find_file_icase(container_dir, "BAUSTEIN.DBF")
    dbt_path = _find_file_icase(container_dir, "BAUSTEIN.DBT")
    if not dbf_path:
        return []

    reader = DBaseReader(dbf_path, dbt_path)
    records = reader.read_records()

    result = []
    for row in records:
        try:
            block_id = int(row.get("ID", "0").strip() or "0")
            block_type = int(row.get("TYP", "0").strip() or "0")
            block_number = int(row.get("NUMMER", "0").strip() or "0")
            attribs_raw = row.get("ATTRIBS", "")
            links = int(row.get("LINKS", "0").strip() or "0")
            subblocks_ptr = row.get("SUBBLOCKS", "").strip()
            uda_ptr = row.get("UDA", "").strip()
        except (ValueError, TypeError):
            continue

        result.append(BausteinRecord(
            block_id=block_id,
            block_type=block_type,
            block_number=block_number,
            attribs_raw=attribs_raw,
            links=links,
            subblocks_ptr=subblocks_ptr,
            uda_ptr=uda_ptr,
        ))

    return result


# ---------------------------------------------------------------------------
# SUBBLK.DBF reader -- per-section block data
# ---------------------------------------------------------------------------

class SubblkRecord:
    """One row from SUBBLK.DBF."""
    __slots__ = (
        "object_id", "block_lang", "subblk_type", "block_number",
        "attribute", "total_length", "mc5_length", "ssb_length",
        "add_length", "local_data_len",
        "timestamp1_raw", "timestamp2_raw",
        "password", "username", "block_fname", "block_name",
        "version", "checksum",
        "mc5code_ptr", "ssbpart_ptr", "addinfo_ptr",
    )

    def __init__(self, **kwargs):
        for slot in self.__slots__:
            setattr(self, slot, kwargs.get(slot))

    def __repr__(self) -> str:
        return (f"SubblkRecord(type={self.subblk_type}, "
                f"num={self.block_number}, mc5={self.mc5_length}B)")


def read_subblk_records(container_dir: str) -> Tuple[List[SubblkRecord], Optional[DBaseReader]]:
    """
    Read SUBBLK.DBF from a container directory.

    Returns:
        (list of SubblkRecord, DBaseReader for resolving memo pointers)
    """
    dbf_path = _find_file_icase(container_dir, "SUBBLK.DBF")
    dbt_path = _find_file_icase(container_dir, "SUBBLK.DBT")
    if not dbf_path:
        return [], None

    reader = DBaseReader(dbf_path, dbt_path)
    raw_records = reader.read_records()

    result = []
    for row in raw_records:
        try:
            rec = SubblkRecord(
                object_id=_int_field(row, "OBJECTID"),
                block_lang=_int_field(row, "BLKLANG"),
                subblk_type=_int_field(row, "SUBBLKTYP"),
                block_number=_int_field(row, "BLKNUMBER"),
                attribute=_int_field(row, "ATTRIBUTE"),
                total_length=_int_field(row, "BLKTOTLEN"),
                mc5_length=_int_field(row, "MC5LEN"),
                ssb_length=_int_field(row, "SSBLEN"),
                add_length=_int_field(row, "ADDLEN"),
                local_data_len=_int_field(row, "LOCDATALEN"),
                timestamp1_raw=row.get("TIMESTAMP1", "").encode("latin-1", errors="replace"),
                timestamp2_raw=row.get("TIMESTAMP2", "").encode("latin-1", errors="replace"),
                password=_int_field(row, "PASSWORD"),
                username=row.get("USERNAME", "").strip().rstrip("\x00"),
                block_fname=row.get("BLOCKFNAME", "").strip().rstrip("\x00"),
                block_name=row.get("BLOCKNAME", "").strip().rstrip("\x00"),
                version=_int_field(row, "VERSION"),
                checksum=_int_field(row, "CHECKSUM"),
                mc5code_ptr=row.get("MC5CODE", "").strip(),
                ssbpart_ptr=row.get("SSBPART", "").strip(),
                addinfo_ptr=row.get("ADDINFO", "").strip(),
            )
        except (ValueError, TypeError):
            continue
        result.append(rec)

    return result, reader


# ---------------------------------------------------------------------------
# Block assembly -- join BAUSTEIN + SUBBLK into ParsedBlock
# ---------------------------------------------------------------------------

def parse_container_blocks(container_dir: str) -> List[ParsedBlock]:
    """
    Parse all blocks from one container directory.

    Reads BAUSTEIN.DBF for the block catalog, SUBBLK.DBF/DBT for the
    per-section data, and assembles ParsedBlock instances.

    Strategy: for each BAUSTEIN record, gather all SUBBLK records sharing
    the same BLKNUMBER.  Among those, pick the subblock with the largest
    MC5LEN for the MC7 body, and the subblock with the largest SSBLEN
    for the interface.  This is robust against SUBBLKTYP reuse across
    block types.

    Args:
        container_dir: path to ombstx/offline/<hex-id>/ directory

    Returns:
        List of ParsedBlock, one per distinct block in the catalog.
    """
    baustein_records = read_baustein_catalog(container_dir)
    if not baustein_records:
        return []

    subblk_records, subblk_reader = read_subblk_records(container_dir)
    if not subblk_records or subblk_reader is None:
        return []

    # Index subblk records by block_number
    subblk_by_number: Dict[int, List[SubblkRecord]] = {}
    for sr in subblk_records:
        subblk_by_number.setdefault(sr.block_number, []).append(sr)

    blocks = []
    for bau in baustein_records:
        block = _assemble_block(bau, subblk_by_number, subblk_reader)
        if block is not None:
            blocks.append(block)

    return blocks


def _assemble_block(
    bau: BausteinRecord,
    subblk_by_number: Dict[int, List[SubblkRecord]],
    subblk_reader: DBaseReader,
) -> Optional[ParsedBlock]:
    """
    Assemble a ParsedBlock from a BAUSTEIN record + its SUBBLK records.

    The assembly strategy is simple and robust:
      1. Find the subblock record with the largest MC5LEN and non-zero
         MC5CODE memo pointer -- that record's MC5CODE memo contains the
         compiled MC7 body.
      2. Find the subblock record with the largest SSBLEN and non-empty
         SSBPART memo pointer -- that record's SSBPART memo contains the
         interface section (SSB).
      3. Collect source text from the subblock record(s) that have MC5CODE
         but zero SSBLEN (pure source, no compiled data).
      4. Collect comment data from ADDINFO memos.
    """
    sub_records = subblk_by_number.get(bau.block_number, [])
    if not sub_records:
        return None

    # Resolve all memo data upfront to pick the best records.
    # We cache (mc5_data, ssb_data, add_data) per record.
    resolved = []
    for sr in sub_records:
        mc5 = subblk_reader.read_memo(sr.mc5code_ptr or "") or b""
        ssb = subblk_reader.read_memo(sr.ssbpart_ptr or "") or b""
        add = subblk_reader.read_memo(sr.addinfo_ptr or "") or b""
        resolved.append((sr, mc5, ssb, add))

    # 1. Pick the record with the actual compiled MC7 body.
    #    MC5CODE records come in three flavours:
    #      - Compiled MC7 bytecode: mostly non-ASCII, low ASCII fraction
    #      - Network-title annotations: start with 0x06 header marker
    #      - Source text (AWL/SCL): mostly ASCII (>60%), often starts
    #        with \r\n (0x0D 0x0A)
    #
    #    Strategy: among records with ssb_length > 0, pick the one with
    #    the lowest ASCII fraction -- but skip annotation (0x06) records.
    def _is_annotation(data: bytes) -> bool:
        """True if MC5CODE is a network-title annotation layer."""
        return bool(data) and data[0] == 0x06

    def _ascii_frac(data: bytes) -> float:
        """Fraction of bytes that are printable ASCII."""
        if not data:
            return 1.0
        return sum(1 for b in data if 32 <= b < 127) / len(data)

    body_record = None
    mc7_raw = b""
    best_ascii = 1.0

    # Pass 1: records with SSB, non-annotation, largest SSB then largest MC5.
    #    The compiled MC7 record typically has the LARGEST ssb_length
    #    (full interface declaration) and a substantial MC5 body.
    best_ssb = 0
    for sr, mc5, ssb, add in resolved:
        if mc5 and sr.ssb_length > 0 and not _is_annotation(mc5):
            # Prefer largest SSB (compiled code has full interface)
            # Break ties by largest MC5 body
            if (sr.ssb_length > best_ssb or
                (sr.ssb_length == best_ssb and len(mc5) > len(mc7_raw))):
                mc7_raw = mc5
                body_record = sr
                best_ssb = sr.ssb_length

    # Pass 2: fallback to annotation records with SSB if nothing else
    if not mc7_raw:
        for sr, mc5, ssb, add in resolved:
            if mc5 and sr.ssb_length > 0 and len(mc5) > len(mc7_raw):
                mc7_raw = mc5
                body_record = sr

    # Pass 3: any non-annotation record with MC5 data, lowest ASCII
    if not mc7_raw:
        best_ascii = 1.0
        for sr, mc5, ssb, add in resolved:
            if mc5 and not _is_annotation(mc5):
                frac = _ascii_frac(mc5)
                if frac < best_ascii or (frac == best_ascii and len(mc5) > len(mc7_raw)):
                    mc7_raw = mc5
                    body_record = sr
                    best_ascii = frac

    # Pass 4: absolute fallback -- any MC5 at all
    if not mc7_raw:
        for sr, mc5, ssb, add in resolved:
            if mc5 and len(mc5) > len(mc7_raw):
                mc7_raw = mc5
                body_record = sr

    # 2. Pick the record with the largest SSB data
    ssb_raw = b""
    ssb_record = None
    for sr, mc5, ssb, add in resolved:
        if len(ssb) > len(ssb_raw):
            ssb_raw = ssb
            ssb_record = sr

    # 3. Collect source text: MC5CODE from records with no SSB
    #    (pure source records have ssb_length == 0 and mc5_length > 0)
    source_raw = None
    for sr, mc5, ssb, add in resolved:
        if mc5 and sr.ssb_length == 0 and sr.mc5_length > 0:
            # This looks like source text (AWL/STL/SCL)
            if source_raw is None or len(mc5) > len(source_raw):
                source_raw = mc5

    # 4. Collect comment/addinfo data
    comment_raw = None
    addinfo_raw = None
    for sr, mc5, ssb, add in resolved:
        if add:
            if addinfo_raw is None or len(add) > len(addinfo_raw):
                addinfo_raw = add

    # Build the header from the best body record (or first record if no body)
    header_record = body_record or ssb_record or sub_records[0]

    header = BlockHeader(
        block_type=bau.block_type,
        block_number=bau.block_number,
        language=header_record.block_lang,
        mc7_length=header_record.mc5_length,
        ssb_length=header_record.ssb_length,
        add_length=header_record.add_length,
        total_length=header_record.total_length,
        local_data_len=header_record.local_data_len,
        timestamp1_raw=header_record.timestamp1_raw,
        timestamp2_raw=header_record.timestamp2_raw,
        password_hash=header_record.password,
        username=header_record.username,
        block_fname=header_record.block_fname,
        block_name=header_record.block_name,
        version=header_record.version,
        checksum=header_record.checksum,
        attribute=header_record.attribute,
        object_id=header_record.object_id,
    )

    body = BlockBody(mc7_raw)
    interface = InterfaceSection(ssb_raw, header_record.local_data_len) if ssb_raw else None

    return ParsedBlock(
        header=header,
        body=body,
        interface=interface,
        source_text=source_raw,
        comment_raw=comment_raw,
        addinfo_raw=addinfo_raw,
    )


# ---------------------------------------------------------------------------
# Round-trip serialization (for testing byte-equality)
# ---------------------------------------------------------------------------

def serialize_subblk_sections(block: ParsedBlock) -> Dict[str, bytes]:
    """
    Serialize a ParsedBlock back into its constituent memo sections.

    Returns a dict with keys 'mc5code', 'ssbpart', 'addinfo' mapping
    to the raw bytes that were stored in the .DBT memo file.  This is
    used for round-trip byte-equality testing.
    """
    result = {}
    result["mc5code"] = block.body.raw if block.body else b""
    result["ssbpart"] = block.interface.raw if block.interface else b""
    result["addinfo"] = block.addinfo_raw or b""
    return result


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _find_file_icase(directory: str, filename: str) -> Optional[str]:
    """Find a file by name, case-insensitive, in the given directory."""
    if not os.path.isdir(directory):
        return None
    filename_lower = filename.lower()
    for entry in os.listdir(directory):
        if entry.lower() == filename_lower:
            return os.path.join(directory, entry)
    return None


def _int_field(row: Dict[str, Any], name: str, default: int = 0) -> int:
    """Extract an integer from a dBASE field value string."""
    val = row.get(name, "")
    if isinstance(val, bytes):
        val = val.decode("latin-1", errors="replace")
    val = val.strip()
    if not val:
        return default
    try:
        return int(val)
    except ValueError:
        return default
