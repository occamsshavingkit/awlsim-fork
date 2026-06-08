# -*- coding: utf-8 -*-
"""
SSB (interface section) decoder for S7 blocks.

Decodes ParsedBlock.interface.raw into VAR_INPUT, VAR_OUTPUT,
VAR_IN_OUT, VAR_TEMP, and VAR (for DBs) declarations.

The SSB binary layout:
  - Header (first 4 bytes):
      byte 0: number of interface sections (e.g., 7 for FB)
      byte 1: reserved
      bytes 2-3: total SSB length (big-endian)
  - Section directory (2 bytes each):
      Each entry = 16-bit offset from SSB start to section data
  - Section data:
      Each section contains variable declarations.
      Each variable entry: 2 bytes type code + 2 bytes offset within
      the block's local/instance data.

SSB section ordering (for FB/FC):
  0: VAR_INPUT
  1: VAR_OUTPUT
  2: VAR_IN_OUT
  3: <reserved>
  4: VAR_TEMP
  5: <reserved>
  6: VAR (instance data, FB only)

For OB: only section 4 (VAR_TEMP) is relevant.
For DB: section 6 (VAR) contains the data declarations.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple


# S7 data type codes in the SSB
SSB_TYPE_CODES = {
    0x01: "BOOL",
    0x02: "BYTE",
    0x03: "CHAR",
    0x04: "WORD",
    0x05: "INT",
    0x06: "DWORD",
    0x07: "DINT",
    0x08: "REAL",
    0x09: "DATE",
    0x0A: "TIME_OF_DAY",
    0x0B: "TIME",
    0x0C: "S5TIME",
    0x0E: "DATE_AND_TIME",
    0x13: "STRING",
    0x14: "POINTER",
    0x15: "ANY",
    # Array/struct markers
    0x10: "ARRAY",
    0x11: "STRUCT",
}

_DB_STORAGE_TYPE_ALIASES = {
    "ANY": "ARRAY[0..9] OF BYTE",
}


class SSBVariable:
    """A single variable decoded from the SSB."""
    __slots__ = ("name", "data_type", "byte_offset", "bit_offset", "size")

    def __init__(self, name: str, data_type: str, byte_offset: int,
                 bit_offset: int = 0, size: int = 0):
        self.name = name
        self.data_type = data_type
        self.byte_offset = byte_offset
        self.bit_offset = bit_offset
        self.size = size

    def __repr__(self):
        return f"SSBVariable({self.name!r}, {self.data_type}, @{self.byte_offset}.{self.bit_offset})"


class SSBSection:
    """One VAR_xxx section decoded from the SSB."""
    __slots__ = ("section_type", "variables")

    def __init__(self, section_type: str, variables: Optional[List[SSBVariable]] = None):
        self.section_type = section_type
        self.variables = variables or []


def decode_ssb(raw: bytes, block_type: int) -> List[SSBSection]:
    """
    Decode the SSB binary into a list of SSBSections.

    Args:
        raw: raw SSB bytes (ParsedBlock.interface.raw)
        block_type: BlockType enum value (8=OB, 12=FC, 14=FB, 10=DB, 0=UDT)

    Returns:
        List of SSBSection objects.
    """
    if not raw or len(raw) < 4:
        return []

    sections = []

    # Section names for FB/FC
    section_names = {
        0: "VAR_INPUT",
        1: "VAR_OUTPUT",
        2: "VAR_IN_OUT",
        3: None,           # reserved
        4: "VAR_TEMP",
        5: None,           # reserved
        6: "VAR",          # instance data (FB) or DB declarations
    }

    # Read header: byte 0 = interface version (0x01/0x02), byte 1 = num_sections
    # Heuristic: if byte 0 is a small version value and byte 1 is a valid
    # section count, use byte 1; otherwise try byte 0 as num_sections.
    b0, b1 = raw[0], raw[1]
    if b0 <= 2 and 3 <= b1 <= 8:
        num_sections = b1
    else:
        num_sections = b0

    # Section directory starts at byte 2
    dir_start = 2
    section_offsets = []
    for i in range(min(num_sections, 7)):
        if dir_start + 2 * i + 1 >= len(raw):
            break
        offset = struct.unpack_from(">H", raw, dir_start + 2 * i)[0]
        section_offsets.append(offset)

    # Determine section boundaries
    for idx, offset in enumerate(section_offsets):
        sec_name = section_names.get(idx)
        if sec_name is None:
            continue

        # For OB, only VAR_TEMP is relevant
        if block_type == 8 and sec_name != "VAR_TEMP":
            continue
        # For DB, only VAR is relevant
        if block_type == 10 and sec_name not in ("VAR",):
            continue

        # Determine end of section
        if idx + 1 < len(section_offsets):
            sec_end = section_offsets[idx + 1]
        else:
            sec_end = len(raw)

        if offset >= len(raw) or offset >= sec_end:
            continue

        variables = _decode_section_vars(raw[offset:sec_end], sec_name)
        if variables:
            sections.append(SSBSection(sec_name, variables))

    return sections


def _decode_section_vars(data: bytes, section_name: str) -> List[SSBVariable]:
    """
    Decode variable entries from a section's raw bytes.

    Each entry in the SSB is typically 4+ bytes:
      - 2 bytes: type info (type code + flags)
      - 2 bytes: byte offset within local/instance data

    This is a simplified decoder that produces flat variable
    declarations with auto-generated names.
    """
    variables = []
    pos = 0
    var_count = 0
    prev_offset = -1

    while pos + 3 < len(data):
        type_word = struct.unpack_from(">H", data, pos)[0]
        offset_word = struct.unpack_from(">H", data, pos + 2)[0]

        type_code = type_word & 0xFF
        flags = (type_word >> 8) & 0xFF

        byte_offset = offset_word >> 3
        bit_offset = offset_word & 0x07

        # Skip zero entries and duplicate offsets
        if type_code == 0 and byte_offset == 0 and bit_offset == 0 and var_count > 0:
            pos += 4
            continue

        type_name = SSB_TYPE_CODES.get(type_code, f"BYTE")

        # Handle ARRAY marker
        if type_code == 0x10:
            # Array: next entries contain bounds and element type
            # For now, skip the array header, simplified
            pos += 4
            continue

        # Handle STRUCT marker
        if type_code == 0x11:
            pos += 4
            continue

        # Generate variable name
        var_name = f"var_{var_count:04d}"
        if section_name == "VAR_TEMP":
            var_name = f"TEMP{var_count}"

        variables.append(SSBVariable(
            name=var_name,
            data_type=type_name,
            byte_offset=byte_offset,
            bit_offset=bit_offset,
        ))
        var_count += 1
        pos += 4

    return variables


def format_ssb_as_awl(sections: List[SSBSection], block_type: int,
                      local_data_len: int = 0) -> str:
    """
    Format decoded SSB sections as AWL variable declarations.

    For OB: only VAR_TEMP with ARRAY[0..19] OF BYTE default if no info.
    For FB/FC: full VAR_INPUT/OUTPUT/IN_OUT/TEMP sections.
    For DB: VAR section with data type declarations.
    """
    lines = []

    if not sections and block_type == 8:
        # OB with no SSB: generate default TEMP declaration
        lines.append("\tVAR_TEMP")
        if local_data_len > 0:
            lines.append(f"\t\tOB_TEMP : ARRAY[0..{local_data_len - 1}] OF BYTE;")
        else:
            lines.append(f"\t\tOB_TEMP : ARRAY[0..19] OF BYTE;")
        lines.append("\tEND_VAR")
        return "\r\n".join(lines)

    # UDTs and DBs use STRUCT/END_STRUCT — collect all variables,
    # renumbering to avoid name collisions across merged sections.
    if block_type in (0, 10):  # BlockType.UDT or BlockType.DB
        all_vars = []
        for section in sections:
            all_vars.extend(section.variables)
        if all_vars:
            lines.append("\tSTRUCT")
            for i, var in enumerate(all_vars):
                name = f"var_{i:04d}"
                data_type = _DB_STORAGE_TYPE_ALIASES.get(
                    var.data_type, var.data_type)
                lines.append(f"\t\t{name} : {data_type};\t// @{var.byte_offset}.{var.bit_offset}")
            lines.append("\tEND_STRUCT")
        return "\r\n".join(lines)

    # Renumber variables with a global counter so names are unique
    # across all sections (awlsim requires unique names per block).
    global_idx = 0
    for section in sections:
        if not section.variables:
            continue

        # FCs don't have instance data (VAR) — skip if present
        if block_type == 12 and section.section_type == "VAR":
            continue

        lines.append(f"\t{section.section_type}")
        for var in section.variables:
            if section.section_type == "VAR_TEMP":
                name = f"TEMP{global_idx}"
            else:
                name = f"var_{global_idx:04d}"
            lines.append(f"\t\t{name} : {var.data_type};\t// @{var.byte_offset}.{var.bit_offset}")
            global_idx += 1
        lines.append(f"\tEND_VAR")

    return "\r\n".join(lines)
