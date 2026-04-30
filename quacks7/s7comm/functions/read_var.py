# -*- coding: utf-8 -*-
#
# QuackS7 — Read Var (S7 function 0x04)
#
# Wire format:
#
#   Request (msg_type 0x01 Job):
#     param = [ function=0x04 | item_count N | N × 12-byte item spec ]
#     data  = empty
#
#   Response (msg_type 0x03 Ack-Data):
#     param = [ function=0x04 | item_count N ]
#     data  = N × [ return_code | transport | length_bits | payload | pad? ]
#
# The handler reuses `coreserver/memarea.py`'s pattern verbatim: resolve
# the area code to a per-area memory object, then call
# ``memory.fetch(make_AwlOffset(byte, bit), width_bits)`` directly. No
# operator construction, no cpu.fetch() detour — that's the AWL-
# instruction path and carries context the external protocol neither
# has nor needs (CONTRACT-0033 Q2, CONTRACT-0034).
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §Read Var
# and docs/architecture/05_S7COMM_SERVER.md §"Address decoder
# translation recipe".
#

import struct

from awlsim.common.exceptions import AwlSimError

from quacks7.s7comm import s7header
from quacks7.s7comm.functions import address


READ_VAR_FUNCTION = 0x04

# Maximum number of items permitted in a single Read Var request. Real
# CPUs cap at 20; clients exceeding this get a per-PDU error. We pick
# the same ceiling to keep compatibility.
MAX_ITEMS_PER_REQUEST = 20


class ReadVarError(Exception):
    """Malformed Read Var PDU (PDU-level, not per-item)."""


def _resolve_db_by_index(cpu, target):
    """Look up a DB by its index. Returns the DB object or None.

    Iterates ``cpu.allDBs()`` instead of calling ``cpu.getDB()``: the
    latter is cdef-only in Cython builds (cpu.pxd.in:123) so cross-
    module Python lookup raises AttributeError. ``allDBs()`` is pure-
    Python in both modes (CODER-0028).
    """
    for candidate in cpu.allDBs():
        if candidate.index == target:
            return candidate
    return None


def _resolve_memory(cpu, item):
    """Resolve ``item.area`` to a source memory object for byte/word/
    dword reads of the seven v1 area codes.

    Covered area codes (per ADR-0085 § "Function: Read Var" item-spec
    table, byte 8):

      0x81 INPUTS (I)            — backing: ``cpu.inputs``
      0x82 OUTPUTS (Q)           — backing: ``cpu.outputs``
      0x83 FLAGS (M)             — backing: ``cpu.flags``
      0x84 DATA BLOCK (DB)       — backing: ``cpu.allDBs()`` lookup
      0x85 INSTANCE DB (DI)      — treated as DB with explicit
                                   ``item.db_number``; ``RC_INVALID_ADDRESS``
                                   when no DB number is supplied (no
                                   ``current_instance`` concept exists in
                                   the standalone S7comm server context —
                                   real CPUs use the active FB instance,
                                   we don't have one outside an AWL run).
      0x1C COUNTER (C)           — handled out-of-band by ``_read_one``
                                   (BCD-encoded counter table read).
      0x1D TIMER (T)             — handled out-of-band by ``_read_one``
                                   (S5T-with-base-encoded timer read).

    Returns ``(memory, return_code)``. On success ``return_code`` is
    ``RC_SUCCESS`` and ``memory`` is the backing AwlMemory. On failure
    ``memory`` is None and ``return_code`` is the per-item error byte
    to emit in the response.

    Note: COUNTER and TIMER reads do NOT route through this function.
    ``_read_one`` dispatches them directly to ``_read_counter_item`` /
    ``_read_timer_item`` because the values are list-of-objects, not a
    contiguous AwlMemory backing store.
    """
    a = item.area
    if a == address.AREA_INPUTS:
        return cpu.inputs, address.RC_SUCCESS
    if a == address.AREA_OUTPUTS:
        return cpu.outputs, address.RC_SUCCESS
    if a == address.AREA_FLAGS:
        return cpu.flags, address.RC_SUCCESS
    if a == address.AREA_DB:
        db = _resolve_db_by_index(cpu, item.db_number)
        if db is None:
            return None, address.RC_OBJECT_DOES_NOT_EXIST
        if (db.permissions & db.PERM_READ) == 0:
            return None, address.RC_ACCESS_NOT_ALLOWED
        return db.structInstance.memory, address.RC_SUCCESS
    if a == address.AREA_DI:
        # External S7comm has no concept of "the current FB instance"
        # — the active-instance pointer only exists during an AWL
        # call sequence inside the simulator. Pragmatic v1 behaviour:
        # if the request supplies a non-zero DB number, treat it as a
        # plain DB read (matches real CPUs when DI is addressed by
        # explicit number). With db_number == 0, surface
        # RC_INVALID_ADDRESS — there is no current instance to fall
        # back to in the standalone server context.
        if item.db_number == 0:
            return None, address.RC_INVALID_ADDRESS
        db = _resolve_db_by_index(cpu, item.db_number)
        if db is None:
            return None, address.RC_OBJECT_DOES_NOT_EXIST
        if (db.permissions & db.PERM_READ) == 0:
            return None, address.RC_ACCESS_NOT_ALLOWED
        return db.structInstance.memory, address.RC_SUCCESS
    # L / peripheral / unknown: not yet in v1. COUNTER / TIMER are
    # handled by _read_one before reaching this function.
    return None, address.RC_DATA_TYPE_UNSUPPORTED


def _encode_counter_bcd(value):
    """Encode a counter value (0..999) as 2 BCD bytes, big-endian.

    Wire format per S7 standard: 4 nibbles thousands/hundreds/tens/units
    masked to 0..999 (counters cap at 999). awlsim's
    ``Counter.getValueBCD()`` returns the same packing in a uint16,
    which we serialize big-endian. Values outside 0..999 are clamped
    to 0x0999 — counters can't physically exceed 999, but a defensive
    cap avoids garbage on the wire.
    """
    if value < 0:
        value = 0
    elif value > 999:
        value = 999
    a = value % 10
    b = (value // 10) % 10
    c = (value // 100) % 10
    bcd = a | (b << 4) | (c << 8)
    return bytes(((bcd >> 8) & 0xFF, bcd & 0xFF))


def _encode_timer_s5t(s5t_with_base):
    """Encode a 16-bit S5T-with-timebase value as 2 wire bytes, big-
    endian.

    awlsim's ``Timer.getTimevalS5TwithBase()`` already produces the
    S7 wire format: bits 12-13 = timebase (0=10ms, 1=100ms, 2=1s,
    3=10s), bits 0-11 = BCD value 0..999, bits 14-15 = 0. We just
    serialize big-endian.
    """
    return bytes(((s5t_with_base >> 8) & 0xFF, s5t_with_base & 0xFF))


def _read_counter_item(cpu, item):
    """Read N COUNTER values starting at counter index ``item.byte_offset``.

    Each counter encodes as 2 BCD bytes, so element_count counters
    produce ``2 * element_count`` payload bytes. Returns
    ``(return_code, data_bytes)``.
    """
    try:
        counters = cpu.counters
    except AttributeError:
        return address.RC_INVALID_ADDRESS, b""
    n = item.element_count
    start = item.byte_offset
    if n <= 0 or start < 0:
        return address.RC_INVALID_ADDRESS, b""
    if start + n > len(counters):
        return address.RC_INVALID_ADDRESS, b""
    out = bytearray()
    for idx in range(start, start + n):
        out += _encode_counter_bcd(counters[idx].getValueBin())
    return address.RC_SUCCESS, bytes(out)


def _read_timer_item(cpu, item):
    """Read N TIMER values starting at timer index ``item.byte_offset``.

    Each timer encodes as 2 bytes (S5T-with-base) so element_count
    timers produce ``2 * element_count`` payload bytes. Returns
    ``(return_code, data_bytes)``.
    """
    try:
        timers = cpu.timers
    except AttributeError:
        return address.RC_INVALID_ADDRESS, b""
    n = item.element_count
    start = item.byte_offset
    if n <= 0 or start < 0:
        return address.RC_INVALID_ADDRESS, b""
    if start + n > len(timers):
        return address.RC_INVALID_ADDRESS, b""
    out = bytearray()
    for idx in range(start, start + n):
        out += _encode_timer_s5t(timers[idx].getTimevalS5TwithBase())
    return address.RC_SUCCESS, bytes(out)


def _read_one(cpu, item):
    """Read one item from the CPU. Returns (return_code, data_bytes).

    On error ``data_bytes`` is empty and the return code maps to one of
    the standard per-item error codes.
    """
    # COUNTER / TIMER are list-of-objects, not memory-backed. They
    # bypass the memory-backed fast path entirely. ``byte_offset`` is
    # the counter/timer index; ``element_count`` is how many to read.
    if item.area == address.AREA_COUNTER:
        return _read_counter_item(cpu, item)
    if item.area == address.AREA_TIMER:
        return _read_timer_item(cpu, item)

    memory, rc = _resolve_memory(cpu, item)
    if rc != address.RC_SUCCESS:
        return rc, b""

    # Inline ItemSpec.total_bits: avoids Python property-call overhead
    # per item. Matches ItemSpec.total_bits definition in address.py.
    total_bits = item.width_bits * item.element_count
    if total_bits <= 0:
        return address.RC_INVALID_ADDRESS, b""

    if item.transport_size == address.TS_BIT:
        if item.element_count != 1:
            return address.RC_DATA_TYPE_INCONSISTENT, b""
        try:
            raw = memory.fetchPyBytes(item.byte_offset, item.bit_offset, 1)
        except AwlSimError:
            return address.RC_INVALID_ADDRESS, b""
        return address.RC_SUCCESS, bytes((raw[0] & 0x01,))

    if item.bit_offset != 0:
        return address.RC_INVALID_ADDRESS, b""
    if total_bits % 8 != 0:
        return address.RC_DATA_TYPE_INCONSISTENT, b""

    # Fast path for aligned, non-BIT, byte-multiple reads — the
    # overwhelming majority of Read Var payloads (byte/word/dword
    # starting at a byte boundary). Skips the fetchPyBytes chain
    # (`fetch` → `make_AwlOffset` → `AwlMemoryObject` → asBytes) by
    # slicing the memory's bytearray directly. getDataBytes() returns
    # the raw bytearray in pure-Python (zero-copy). Falls through to
    # fetchPyBytes for any path not matched (preserving the existing
    # error semantics for unsupported backings).
    byte_off = item.byte_offset
    end = byte_off + (total_bits >> 3)
    try:
        raw = memory.getDataBytes()
    except AttributeError:
        raw = None
    if raw is not None and isinstance(raw, (bytearray, bytes)):
        if end > len(raw) or byte_off < 0:
            return address.RC_INVALID_ADDRESS, b""
        return address.RC_SUCCESS, bytes(raw[byte_off:end])

    try:
        data = memory.fetchPyBytes(item.byte_offset, 0, total_bits)
    except AwlSimError:
        return address.RC_INVALID_ADDRESS, b""
    return address.RC_SUCCESS, data


def decode_request(request_pdu):
    """Parse a Read Var Job PDU into (header, [ItemSpec, ...]).

    Raises ``ReadVarError`` on PDU-level malformation (wrong msg type,
    wrong function, wrong item count, etc.). Item-level errors are NOT
    raised here — they surface as per-item return codes at handle()
    time.
    """
    header, param_bytes, data_bytes = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_JOB:
        raise ReadVarError(
            "Read Var expects Job msg_type, got 0x%02X" % header.msg_type)
    if len(param_bytes) < 2:
        raise ReadVarError("Read Var param too short: %d" % len(param_bytes))
    function = param_bytes[0]
    if function != READ_VAR_FUNCTION:
        raise ReadVarError(
            "Read Var function must be 0x04, got 0x%02X" % function)
    item_count = param_bytes[1]
    if item_count == 0 or item_count > MAX_ITEMS_PER_REQUEST:
        raise ReadVarError(
            "Read Var item count %d out of 1..%d"
            % (item_count, MAX_ITEMS_PER_REQUEST))
    expected = 2 + item_count * address.ITEM_SPEC_SIZE
    if len(param_bytes) != expected:
        raise ReadVarError(
            "Read Var param length %d != expected %d (N=%d)"
            % (len(param_bytes), expected, item_count))
    if data_bytes:
        raise ReadVarError(
            "Read Var request must have no data section, got %d bytes"
            % len(data_bytes))
    items = []
    offset = 2
    for _ in range(item_count):
        chunk = param_bytes[offset:offset + address.ITEM_SPEC_SIZE]
        items.append(address.decode_item_spec(chunk))
        offset += address.ITEM_SPEC_SIZE
    return header, items


def encode_request(pdu_ref, items):
    """Build a Read Var Job PDU from a list of (transport_size,
    element_count, db_number, area, byte_offset, bit_offset) tuples.
    Used by tests and by the client-side helper.
    """
    if not items or len(items) > MAX_ITEMS_PER_REQUEST:
        raise ReadVarError(
            "Read Var needs 1..%d items, got %d"
            % (MAX_ITEMS_PER_REQUEST, len(items)))
    # Accumulate into a bytearray to avoid O(N^2) bytes += reallocation.
    # Converted to immutable bytes at the return boundary.
    param = bytearray((READ_VAR_FUNCTION, len(items)))
    for t in items:
        ts, n, db, area, byte_off, bit_off = t
        param += address.encode_item_spec(ts, n, db, area, byte_off, bit_off)
    header = s7header.encode_job(pdu_ref, len(param), 0)
    return header + bytes(param)


def encode_response(pdu_ref, results):
    """Build a Read Var Ack-Data PDU.

    ``results`` is a list of (ItemSpec, return_code, data_bytes). The
    ItemSpec is needed to pick the response transport byte and (for
    BIT) the bit-count length field.
    """
    if not results:
        raise ReadVarError("encode_response: no results")
    # Fixed-size param (2 bytes) — no loop, plain bytes is fine.
    param = bytes((READ_VAR_FUNCTION, len(results)))
    # Variable-size data section: accumulate into bytearray to avoid
    # quadratic `bytes +=` reallocation, then convert once at the end.
    # Inline response_transport(): only two cases, BIT vs everything
    # else. Saves a function call per item (hot at 20 items × thousands
    # of requests/sec).
    data = bytearray()
    last_index = len(results) - 1
    _TS_BIT = address.TS_BIT
    _RSP_TS_BIT = address.RSP_TS_BIT
    _RSP_TS_BWD = address.RSP_TS_BYTE_WORD_DWORD
    for i, (item, rc, payload) in enumerate(results):
        transport = (_RSP_TS_BIT if item.transport_size == _TS_BIT
                     else _RSP_TS_BWD)
        data += address.encode_data_item(
            return_code=rc, transport=transport,
            data_bytes=payload, element_count=item.element_count,
            is_last=(i == last_index))
    header = s7header.encode_ack_data(pdu_ref, len(param), len(data))
    return header + param + bytes(data)


def handle(session, request_pdu, cpu):
    """Server-side Read Var handler.

    Input: full S7 Job PDU. Output: Ack-Data PDU bytes. The session
    is touched; CPU state is not modified (read-only operation).

    PDU-level malformation raises ReadVarError — the caller (server
    main loop) turns that into an error Ack-Data with error class /
    code set. Per-item errors (invalid address, DB missing, etc.)
    become per-item return codes and do NOT raise.
    """
    header, items = decode_request(request_pdu)
    session.touch()

    results = []
    for item in items:
        rc, payload = _read_one(cpu, item)
        results.append((item, rc, payload))

    return encode_response(header.pdu_ref, results)
