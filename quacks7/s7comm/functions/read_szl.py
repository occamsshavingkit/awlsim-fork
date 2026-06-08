# -*- coding: utf-8 -*-
#
# QuackS7 — Read SZL (userdata function group 0x4, subfunction 0x01)
#
# Userdata PDUs have a richer structure than ordinary Job/Ack-Data:
#
#   S7 header (msg_type=0x07)
#     + parameter section = userdata sub-header (12 bytes)
#     + data section
#         = [ return_code | transport_size | length | payload ]
#
# For SZL, the payload is:
#   REQUEST:  [ SZL_ID(2) | SZL_INDEX(2) ]                       (4 bytes)
#   RESPONSE: [ SZL_ID(2) | SZL_INDEX(2) | LENTHDR(2) | N_DR(2)
#               | record_0 ... record_{N_DR-1} ]
#
# The data section's own "length" field (bytes 2-3) counts the bytes
# that follow it — i.e. the payload length.
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §Read SZL
# and §Userdata header.
#

import struct

from quacks7.s7comm import s7header, userdata
from quacks7.s7comm.szl.catalog import SzlNotSupportedError, SzlUnavailableError


READ_SZL_SUBFUNC = userdata.SUBFUNC_READ_SZL
READ_SZL_FG = userdata.FG_CPU_FUNCTIONS

# Data section constants.
RETURN_CODE_SUCCESS = 0xFF
RETURN_CODE_ITEM_NOT_AVAILABLE = 0x0A
TRANSPORT_OCTET_STRING = 0x09

# Userdata error codes (per 06_S7COMM_PROTOCOL_V1.md Error semantics
# and Wireshark s7comm_szl.c ref).
SZL_ERROR_NONE = 0x0000
SZL_ERROR_FUNCTION_NOT_SUPPORTED = 0xD202  # "function not supported"
SZL_ERROR_FUNCTION_UNAVAILABLE = 0xD401    # "information function unavailable"


class ReadSzlError(Exception):
    """Malformed Read-SZL request."""


def _encode_data_section(payload_bytes, return_code=RETURN_CODE_SUCCESS):
    """Wrap an SZL payload in the return-code + transport + length header."""
    return (bytes([return_code, TRANSPORT_OCTET_STRING])
            + struct.pack(">H", len(payload_bytes))
            + payload_bytes)


def _decode_data_section(data):
    """Parse the return_code/transport/length wrapper. Returns payload bytes."""
    if len(data) < 4:
        raise ReadSzlError(
            "SZL data section too short: %d bytes" % len(data))
    return_code = data[0]
    transport = data[1]
    length = struct.unpack(">H", data[2:4])[0]
    if 4 + length != len(data):
        raise ReadSzlError(
            "SZL data length mismatch: header %d, buffer %d"
            % (length, len(data) - 4))
    return return_code, transport, data[4:]


def encode_request(pdu_ref, szl_id, szl_index, sequence=0):
    """Build a full Read-SZL Job PDU.

    Layout: S7 Userdata header + userdata sub-header + data section with
    4-byte SZL request payload.
    """
    sub = userdata.build_request_subheader(
        function_group=READ_SZL_FG, subfunction=READ_SZL_SUBFUNC,
        sequence=sequence)
    param_bytes = userdata.encode(sub)

    payload = struct.pack(">HH", szl_id, szl_index)
    data_bytes = _encode_data_section(payload)

    header = s7header.encode_job(
        pdu_ref=pdu_ref,
        param_length=len(param_bytes),
        data_length=len(data_bytes),
        msg_type=s7header.S7_TYPE_USERDATA)
    return header + param_bytes + data_bytes


def encode_response(pdu_ref, szl_id, szl_index, lenthdr, records,
                    sequence=0, error_code=SZL_ERROR_NONE):
    """Build a Read-SZL response PDU.

    Response msg_type is Ack-Data (0x03). `records` is a list of byte
    strings all of length `lenthdr`.
    """
    for i, rec in enumerate(records):
        if len(rec) != lenthdr:
            raise ValueError(
                "Record %d has %d bytes, expected LENTHDR=%d"
                % (i, len(rec), lenthdr))

    sub = userdata.build_response_subheader(
        function_group=READ_SZL_FG, subfunction=READ_SZL_SUBFUNC,
        sequence=sequence, error_code=error_code)
    param_bytes = userdata.encode(sub)

    payload = (struct.pack(">HHHH", szl_id, szl_index, lenthdr, len(records))
               + b"".join(records))
    return_code = (RETURN_CODE_SUCCESS if error_code == SZL_ERROR_NONE
                   else RETURN_CODE_ITEM_NOT_AVAILABLE)
    data_bytes = _encode_data_section(payload, return_code=return_code)

    header = s7header.encode_ack_data(
        pdu_ref=pdu_ref,
        param_length=len(param_bytes),
        data_length=len(data_bytes))
    return header + param_bytes + data_bytes


def decode_request(request_pdu):
    """Parse an incoming Read-SZL request.

    Returns (header, sub_header, szl_id, szl_index).
    """
    header, param_bytes, data_bytes = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_USERDATA:
        raise ReadSzlError(
            "Read-SZL expects Userdata msg_type, got 0x%02X"
            % header.msg_type)
    sub = userdata.decode(param_bytes)
    if sub.function_group != READ_SZL_FG:
        raise ReadSzlError(
            "Read-SZL wrong function group: 0x%02X" % sub.function_group)
    if sub.subfunction != READ_SZL_SUBFUNC:
        raise ReadSzlError(
            "Read-SZL wrong subfunction: 0x%02X" % sub.subfunction)
    if sub.method != userdata.METHOD_REQUEST:
        raise ReadSzlError(
            "Read-SZL method must be 0x11 request, got 0x%02X" % sub.method)

    return_code, transport, payload = _decode_data_section(data_bytes)
    if len(payload) < 4:
        raise ReadSzlError(
            "Read-SZL payload too short: %d bytes" % len(payload))
    szl_id, szl_index = struct.unpack(">HH", payload[:4])
    return header, sub, szl_id, szl_index


def handle(session, request_pdu, catalog, config):
    """Server-side Read-SZL handler.

    Input: full S7 Userdata Job PDU. Returns the corresponding Ack-Data
    PDU bytes. The session is touched on success but otherwise unchanged.
    """
    header, sub, szl_id, szl_index = decode_request(request_pdu)
    session.touch()

    try:
        result = catalog.read(config, szl_id, szl_index)
    except SzlUnavailableError:
        # 0xD401 "information function unavailable" — matches PLCSIM behaviour
        # for SZL IDs the CPU cannot currently service (e.g. 0x0071).
        return encode_response(
            pdu_ref=header.pdu_ref,
            szl_id=szl_id, szl_index=szl_index,
            lenthdr=0, records=[],
            sequence=sub.sequence,
            error_code=SZL_ERROR_FUNCTION_UNAVAILABLE)
    except SzlNotSupportedError:
        return encode_response(
            pdu_ref=header.pdu_ref,
            szl_id=szl_id, szl_index=szl_index,
            lenthdr=0, records=[],
            sequence=sub.sequence,
            error_code=SZL_ERROR_FUNCTION_NOT_SUPPORTED)

    lenthdr = catalog.record_length(szl_id)
    if result is None:
        records = []
    elif isinstance(result, list):
        records = result
    else:
        records = [result]
    return encode_response(
        pdu_ref=header.pdu_ref,
        szl_id=szl_id, szl_index=szl_index,
        lenthdr=lenthdr, records=records,
        sequence=sub.sequence)
