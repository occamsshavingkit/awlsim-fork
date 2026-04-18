# -*- coding: utf-8 -*-
#
# QuackS7 — Write Var (S7 function 0x05)
#
# Wire format (symmetric with Read Var):
#
#   Request (msg_type 0x01 Job):
#     param = [ function=0x05 | item_count N | N × 12-byte item spec ]
#     data  = N × [ return_code=0x00 | transport | length | payload | pad? ]
#         (return_code is reserved in the request; clients send 0x00)
#
#   Response (msg_type 0x03 Ack-Data):
#     param = [ function=0x05 | item_count N ]
#     data  = N × single-byte return code (0xFF on success)
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §Write Var.
#

import struct

from awlsim.common.exceptions import AwlSimError

from quacks7.s7comm import s7header
from quacks7.s7comm.functions import address


WRITE_VAR_FUNCTION = 0x05
MAX_ITEMS_PER_REQUEST = 20


class WriteVarError(Exception):
    """Malformed Write Var PDU (PDU-level, not per-item)."""


def _resolve_memory(cpu, item):
    """Resolve ``item.area`` to a destination memory object.

    Same dispatch as read_var._resolve_memory, but checks the WRITE
    permission bit for DB access.
    """
    a = item.area
    if a == address.AREA_INPUTS:
        return cpu.inputs, address.RC_SUCCESS
    if a == address.AREA_OUTPUTS:
        return cpu.outputs, address.RC_SUCCESS
    if a == address.AREA_FLAGS:
        return cpu.flags, address.RC_SUCCESS
    if a == address.AREA_DB:
        # cpu.getDB() is cdef-only in Cython builds (cpu.pxd.in:123),
        # so cross-module Python lookup raises AttributeError and the
        # Write silently returns rc=0x0A. Iterate allDBs() instead — it
        # is a pure-Python def in both modes. Mirrors read_var.py:67-77
        # (CODER-0028, audit F1).
        db = None
        target = item.db_number
        for candidate in cpu.allDBs():
            if candidate.index == target:
                db = candidate
                break
        if db is None:
            return None, address.RC_OBJECT_DOES_NOT_EXIST
        if (db.permissions & db.PERM_WRITE) == 0:
            return None, address.RC_ACCESS_NOT_ALLOWED
        return db.structInstance.memory, address.RC_SUCCESS
    return None, address.RC_DATA_TYPE_UNSUPPORTED


def _decode_data_items(data_bytes, items):
    """Split the data section into (transport, declared_length_bits,
    payload) tuples, one per item.

    All but the last item are padded to even byte length; the last
    item is not padded. Mirror of address.encode_data_item().
    """
    results = []
    pos = 0
    total = len(items)
    for i, item in enumerate(items):
        if pos + 4 > len(data_bytes):
            raise WriteVarError(
                "Write Var data section truncated at item %d" % i)
        _rc, transport, length = struct.unpack(
            ">BBH", data_bytes[pos:pos + 4])
        pos += 4
        # Length is in bits for 0x03/0x04/0x05, bytes for 0x07/0x09.
        if transport in (0x03, 0x04, 0x05):
            payload_len = (length + 7) // 8
        else:
            payload_len = length
        if pos + payload_len > len(data_bytes):
            raise WriteVarError(
                "Write Var item %d payload exceeds data section" % i)
        payload = data_bytes[pos:pos + payload_len]
        pos += payload_len
        is_last = (i == total - 1)
        if not is_last and payload_len % 2 == 1:
            if pos >= len(data_bytes):
                raise WriteVarError(
                    "Write Var item %d missing pad byte" % i)
            pos += 1  # skip pad
        results.append((transport, length, payload))
    if pos != len(data_bytes):
        raise WriteVarError(
            "Write Var data section has %d trailing bytes"
            % (len(data_bytes) - pos))
    return results


def _write_one(cpu, item, transport, declared_length, payload):
    """Write one item to CPU memory. Returns the per-item return code.

    The ``transport``/``declared_length`` fields come from the request
    data section; we use them only for sanity-checking against the
    item-spec transport. CPU memory stores are done via
    ``memory.store(make_AwlOffset(byte, bit), AwlMemoryObject)`` —
    the same path coreserver/memarea.py uses for writes.
    """
    memory, rc = _resolve_memory(cpu, item)
    if rc != address.RC_SUCCESS:
        return rc

    expected_bits = item.total_bits
    if expected_bits <= 0:
        return address.RC_INVALID_ADDRESS

    if item.transport_size == address.TS_BIT:
        if item.element_count != 1:
            return address.RC_DATA_TYPE_INCONSISTENT
        if transport != address.RSP_TS_BIT:
            return address.RC_DATA_TYPE_INCONSISTENT
        if declared_length != 1 or len(payload) < 1:
            return address.RC_DATA_TYPE_INCONSISTENT
        bit_value = payload[0] & 0x01
        try:
            memory.storePyBytes(item.byte_offset, item.bit_offset,
                                bytes((bit_value,)), 1)
        except AwlSimError:
            return address.RC_INVALID_ADDRESS
        return address.RC_SUCCESS

    if item.bit_offset != 0:
        return address.RC_INVALID_ADDRESS
    if expected_bits % 8 != 0:
        return address.RC_DATA_TYPE_INCONSISTENT
    expected_bytes = expected_bits // 8
    if len(payload) != expected_bytes:
        return address.RC_DATA_TYPE_INCONSISTENT
    try:
        memory.storePyBytes(item.byte_offset, 0,
                            bytes(payload), expected_bits)
    except AwlSimError:
        return address.RC_INVALID_ADDRESS
    return address.RC_SUCCESS


def decode_request(request_pdu):
    """Parse a Write Var Job PDU into (header, items, data_items).

    ``items`` is a list of ItemSpec, ``data_items`` is a list of
    (transport, declared_length, payload) aligned with ``items``.
    """
    header, param_bytes, data_bytes = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_JOB:
        raise WriteVarError(
            "Write Var expects Job msg_type, got 0x%02X" % header.msg_type)
    if len(param_bytes) < 2:
        raise WriteVarError("Write Var param too short")
    function = param_bytes[0]
    if function != WRITE_VAR_FUNCTION:
        raise WriteVarError(
            "Write Var function must be 0x05, got 0x%02X" % function)
    n = param_bytes[1]
    if n == 0 or n > MAX_ITEMS_PER_REQUEST:
        raise WriteVarError(
            "Write Var item count %d out of 1..%d"
            % (n, MAX_ITEMS_PER_REQUEST))
    expected = 2 + n * address.ITEM_SPEC_SIZE
    if len(param_bytes) != expected:
        raise WriteVarError(
            "Write Var param length %d != expected %d (N=%d)"
            % (len(param_bytes), expected, n))
    items = []
    offset = 2
    for _ in range(n):
        chunk = param_bytes[offset:offset + address.ITEM_SPEC_SIZE]
        items.append(address.decode_item_spec(chunk))
        offset += address.ITEM_SPEC_SIZE

    data_items = _decode_data_items(data_bytes, items)
    return header, items, data_items


def encode_request(pdu_ref, items_with_data):
    """Build a Write Var Job PDU.

    ``items_with_data`` is a list of
    ((transport_size, element_count, db_number, area, byte_off, bit_off),
     payload_bytes). Transport size picks the BIT vs BYTE path; the
    caller supplies the raw payload bytes already in the right size.
    Used by tests and (later) by the client-side helper.
    """
    if not items_with_data or len(items_with_data) > MAX_ITEMS_PER_REQUEST:
        raise WriteVarError(
            "Write Var needs 1..%d items, got %d"
            % (MAX_ITEMS_PER_REQUEST, len(items_with_data)))

    # Accumulate param + data in bytearrays to avoid O(N^2) bytes +=
    # reallocation, then convert to immutable bytes at the return
    # boundary (header + param + data concat).
    param = bytearray((WRITE_VAR_FUNCTION, len(items_with_data)))
    for (spec, _payload) in items_with_data:
        ts, n, db, area, byte_off, bit_off = spec
        param += address.encode_item_spec(ts, n, db, area, byte_off, bit_off)

    data = bytearray()
    last = len(items_with_data) - 1
    for i, (spec, payload) in enumerate(items_with_data):
        ts = spec[0]
        element_count = spec[1]
        if ts == address.TS_BIT:
            transport = address.RSP_TS_BIT
            length = element_count
        else:
            transport = address.RSP_TS_BYTE_WORD_DWORD
            length = len(payload) * 8
        # Request data items use return_code = 0x00 (reserved). Real
        # CPUs echo whatever the client sends here; we standardise on 0.
        data += struct.pack(">BBH", 0x00, transport, length)
        data += payload
        if i != last and len(payload) % 2 == 1:
            data += b"\x00"

    header = s7header.encode_job(pdu_ref, len(param), len(data))
    return header + bytes(param) + bytes(data)


def encode_response(pdu_ref, return_codes):
    """Build the Ack-Data response. Data section is N single bytes."""
    param = bytes((WRITE_VAR_FUNCTION, len(return_codes)))
    data = bytes(return_codes)
    header = s7header.encode_ack_data(pdu_ref, len(param), len(data))
    return header + param + data


def handle(session, request_pdu, cpu):
    """Server-side Write Var handler.

    Decodes the request, writes each item to CPU memory, returns an
    Ack-Data PDU with one return-code byte per item.

    PDU-level malformation (wrong function, length mismatch, truncated
    data section) raises WriteVarError for the caller to turn into an
    error Ack-Data. Per-item failures (missing DB, invalid address,
    type mismatch) surface as per-item return codes and do NOT raise.
    """
    header, items, data_items = decode_request(request_pdu)
    session.touch()

    return_codes = []
    for item, (transport, length, payload) in zip(items, data_items):
        rc = _write_one(cpu, item, transport, length, payload)
        return_codes.append(rc)

    return encode_response(header.pdu_ref, return_codes)
