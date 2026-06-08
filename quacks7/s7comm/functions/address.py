# -*- coding: utf-8 -*-
#
# QuackS7 — 12-byte S7comm item-spec codec
#
# An item spec is the packed addressing structure Read Var / Write Var
# uses to identify one variable. Layout (12 bytes):
#
#   0     1   Var spec                 = 0x12
#   1     1   Length of remaining spec = 0x0A
#   2     1   Syntax ID                = 0x10 (S7ANY)
#   3     1   Transport size           (BIT / BYTE / WORD / ...)
#   4     2   Element count            (big-endian)
#   6     2   DB number                (big-endian, 0 if not DB area)
#   8     1   Area code                (0x81 .. 0x86, 0x1C, 0x1D)
#   9     3   24-bit address           = byte*8 + bit
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §Read Var and
# docs/architecture/05_S7COMM_SERVER.md §"Address decoder translation
# recipe" (CONTRACT-0033 Q2: direct memory.fetch dispatch, not cpu.fetch).
#

import struct


# Pre-bound Struct instances for the two hot-path codecs. Avoids the
# per-call global lookup of `struct.pack` / `struct.unpack`. Safe to
# share across threads — Struct.pack/unpack are stateless.
_ITEM_SPEC_UNPACK = struct.Struct(">BBBBHHBBBB").unpack
_DATA_ITEM_HEADER_PACK = struct.Struct(">BBH").pack


ITEM_SPEC_SIZE = 12
VAR_SPEC = 0x12
REMAINING_LENGTH = 0x0A
SYNTAX_ID_S7ANY = 0x10

# Transport sizes (request field, item spec byte 3).
TS_BIT		= 0x01
TS_BYTE		= 0x02
TS_CHAR		= 0x03
TS_WORD		= 0x04
TS_INT		= 0x05
TS_DWORD	= 0x06
TS_DINT		= 0x07
TS_REAL		= 0x08
TS_DATE		= 0x09
TS_TOD		= 0x0A
TS_TIME		= 0x0B
TS_S5TIME	= 0x0C
TS_DT		= 0x0F
TS_STRING	= 0x13
TS_COUNTER	= 0x14
TS_TIMER	= 0x1C
TS_IEC_COUNTER	= 0x1D
TS_IEC_TIMER	= 0x1E
TS_HS_COUNTER	= 0x1F

# Width in bits per element for each transport size. Covers v1 scope.
# STRING/DT/IEC_* are mapped to 0 and rejected at decode time (not yet
# supported in Phase 3).
TRANSPORT_WIDTH_BITS = {
    TS_BIT:     1,
    TS_BYTE:    8,
    TS_CHAR:    8,
    TS_WORD:    16,
    TS_INT:     16,
    TS_DWORD:   32,
    TS_DINT:    32,
    TS_REAL:    32,
    TS_DATE:    16,
    TS_TOD:     32,
    TS_TIME:    32,
    TS_S5TIME:  16,
    TS_COUNTER: 16,
    TS_TIMER:   16,
}

# Flat 256-entry list mirroring TRANSPORT_WIDTH_BITS for O(1) indexed
# lookup from decode_item_spec's hot path. Transport codes are single
# bytes (protocol-fixed), so a 256-entry list is correct and faster
# than a dict .get(). Codes not in TRANSPORT_WIDTH_BITS map to 0 and
# get rejected with the same "not supported in v1" error.
_TRANSPORT_WIDTH_BITS_LIST = [
    TRANSPORT_WIDTH_BITS.get(i, 0) for i in range(256)
]

# Area codes (item spec byte 8).
AREA_SYS_INFO	= 0x03
AREA_SYS_FLAGS	= 0x05
AREA_ANA_IN	= 0x06
AREA_ANA_OUT	= 0x07
AREA_P		= 0x80  # direct peripheral
AREA_INPUTS	= 0x81  # I / E
AREA_OUTPUTS	= 0x82  # Q / A
AREA_FLAGS	= 0x83  # M
AREA_DB		= 0x84
AREA_DI		= 0x85
AREA_LOCAL	= 0x86
AREA_COUNTER	= 0x1C
AREA_TIMER	= 0x1D

# Per-item return codes (response data-section byte 0). From
# 06_S7COMM_PROTOCOL_V1.md §Read Var Response.
RC_RESERVED		= 0x00
RC_HARDWARE_FAULT	= 0x01
RC_ACCESS_NOT_ALLOWED	= 0x03
RC_INVALID_ADDRESS	= 0x05
RC_DATA_TYPE_UNSUPPORTED = 0x06
RC_DATA_TYPE_INCONSISTENT = 0x07
RC_OBJECT_DOES_NOT_EXIST = 0x0A
RC_SUCCESS		= 0xFF

# Response transport-size byte (different from request!). The length
# field in the response data item is in BITS for these codes and in
# BYTES for the OCTET_STRING codes. Getting this wrong is the single
# most common S7comm bug — see 06_S7COMM_PROTOCOL_V1.md warning.
RSP_TS_BIT		= 0x03  # length in bits
RSP_TS_BYTE_WORD_DWORD	= 0x04  # length in bits
RSP_TS_INT		= 0x05  # length in bits
RSP_TS_REAL		= 0x07  # length in bytes (octet string)
RSP_TS_OCTET_STRING	= 0x09  # length in bytes


class AddressError(Exception):
    """Malformed item spec or unsupported area/transport combination."""


class ItemSpec(object):
    """Decoded 12-byte item spec.

    ``byte_offset`` and ``bit_offset`` split the 24-bit address field.
    ``width_bits`` is the size of ONE element; the total read/write size
    is ``element_count * width_bits``. For BIT reads this equals the
    element count (in bits); for all others it's a multiple of 8.
    """

    __slots__ = (
        "transport_size", "element_count", "db_number", "area",
        "byte_offset", "bit_offset", "width_bits",
    )

    def __init__(self, transport_size, element_count, db_number, area,
                 byte_offset, bit_offset, width_bits):
        self.transport_size = transport_size
        self.element_count = element_count
        self.db_number = db_number
        self.area = area
        self.byte_offset = byte_offset
        self.bit_offset = bit_offset
        self.width_bits = width_bits

    @property
    def total_bits(self):
        return self.width_bits * self.element_count

    def __repr__(self):
        return ("ItemSpec(ts=0x%02X n=%d db=%d area=0x%02X %d.%d width=%d)"
                % (self.transport_size, self.element_count, self.db_number,
                   self.area, self.byte_offset, self.bit_offset,
                   self.width_bits))


def encode_item_spec(transport_size, element_count, db_number, area,
                     byte_offset, bit_offset):
    """Build one 12-byte item spec."""
    if not (0 <= bit_offset <= 7):
        raise AddressError("bit offset %d out of 0..7" % bit_offset)
    if byte_offset < 0 or byte_offset >= (1 << 21):
        raise AddressError("byte offset %d out of 21-bit range" % byte_offset)
    address = (byte_offset << 3) | (bit_offset & 0x07)
    return struct.pack(
        ">BBBBHHB",
        VAR_SPEC, REMAINING_LENGTH, SYNTAX_ID_S7ANY,
        transport_size, element_count, db_number, area) + bytes((
            (address >> 16) & 0xFF,
            (address >> 8) & 0xFF,
            address & 0xFF))


def decode_item_spec(item_bytes):
    """Parse one 12-byte item spec into an ItemSpec.

    Rejects malformed frames (wrong var-spec / length / syntax ID) and
    any transport size not in ``TRANSPORT_WIDTH_BITS``. The area code
    is NOT validated here — read_var.handle() maps it to a memory
    object and returns a per-item return code on unsupported areas.
    """
    if len(item_bytes) != ITEM_SPEC_SIZE:
        raise AddressError(
            "item spec wrong size: %d, expected %d"
            % (len(item_bytes), ITEM_SPEC_SIZE))
    # Pre-bound Struct.unpack over the full 12-byte spec. Batch 1
    # already replaced the old 9-byte slice + index reads with a
    # single struct.unpack; Batch 2 hoists the format into a
    # module-level pre-bound Struct to skip the per-call global lookup
    # of `struct.unpack`.
    (var_spec, rem_len, syntax, ts, count, db_num, area,
     addr_hi, addr_mid, addr_lo) = _ITEM_SPEC_UNPACK(item_bytes)
    if var_spec != VAR_SPEC:
        raise AddressError(
            "item spec var-spec must be 0x12, got 0x%02X" % var_spec)
    if rem_len != REMAINING_LENGTH:
        raise AddressError(
            "item spec remaining-length must be 0x0A, got 0x%02X" % rem_len)
    if syntax != SYNTAX_ID_S7ANY:
        raise AddressError(
            "item spec syntax ID 0x%02X not supported (v1 = S7ANY 0x10 only)"
            % syntax)
    # O(1) list index (ts is always 0..255 since it's a single unpacked
    # byte). Replaces `TRANSPORT_WIDTH_BITS.get(ts, 0)` dict lookup.
    width_bits = _TRANSPORT_WIDTH_BITS_LIST[ts]
    if width_bits == 0:
        raise AddressError(
            "item spec transport size 0x%02X not supported in v1" % ts)

    addr = (addr_hi << 16) | (addr_mid << 8) | addr_lo
    byte_offset = addr >> 3
    bit_offset = addr & 0x07

    # For non-BIT transports, the caller addresses bytes; the bit field
    # MUST be zero. Real CPUs return per-item error 0x05 if it isn't.
    if ts != TS_BIT and bit_offset != 0:
        raise AddressError(
            "item spec transport 0x%02X requires bit offset 0, got %d"
            % (ts, bit_offset))

    # Positional ItemSpec(...) — must match __slots__ / __init__ order
    # exactly: transport_size, element_count, db_number, area,
    # byte_offset, bit_offset, width_bits. Saves the kwargs-parse
    # overhead which is the dominant cost in __init__.
    return ItemSpec(ts, count, db_num, area,
                    byte_offset, bit_offset, width_bits)


def response_transport(item):
    """Pick the response transport-size byte for one ItemSpec.

    - BIT requests → 0x03 (length in bits).
    - Everything else in v1 → 0x04 (length in bits). Using 0x04
      uniformly is what the Wireshark dissector accepts for plain
      BYTE/WORD/DWORD/INT/REAL reads and matches real S7-300/400 CPUs
      for the sizes we support. Larger OCTET_STRING variants (0x07/
      0x09, length in bytes) aren't needed for Phase 3.
    """
    if item.transport_size == TS_BIT:
        return RSP_TS_BIT
    return RSP_TS_BYTE_WORD_DWORD


def encode_data_item(return_code, transport, data_bytes, element_count,
                     is_last=False):
    """Build one response data item.

    Length field is in BITS for transports 0x03/0x04/0x05 (the only
    three used by v1). For BIT the length equals ``element_count``; for
    the others it equals ``len(data_bytes) * 8``.

    Error items (``return_code != 0xFF``) carry an empty payload and
    length 0, matching what Wireshark's dissector expects.

    All items except the last are padded to an even byte length (append
    one zero byte if the payload length is odd). Per
    06_S7COMM_PROTOCOL_V1.md §Read Var Response.
    """
    if return_code != RC_SUCCESS:
        return _DATA_ITEM_HEADER_PACK(return_code, transport, 0)

    if transport == RSP_TS_BIT:
        length = element_count
    else:
        length = len(data_bytes) * 8

    payload = data_bytes
    if not is_last and len(payload) % 2 == 1:
        payload = payload + b"\x00"
    return _DATA_ITEM_HEADER_PACK(return_code, transport, length) + payload
