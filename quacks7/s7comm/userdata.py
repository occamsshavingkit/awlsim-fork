# -*- coding: utf-8 -*-
#
# QuackS7 — S7 Userdata sub-header codec
#
# Userdata PDUs (SSL reads, force, diag) wrap their S7 header (msg_type
# 0x07) around a 12-byte sub-header that identifies the function group,
# subfunction, and request/response direction. This is the "long form"
# with parameter_length = 8; the short form (parameter_length = 4)
# exists but is not used for any v1 handler.
#
# Two sub-header forms exist on the wire:
#
# Long-form parameter sub-header (plen=0x08, 12 bytes total):
#   0-2  parameter head:    0x00 0x01 0x12 (marker)
#   3    parameter length:  0x08
#   4    method:            0x11 = request, 0x12 = response
#   5    method type (upper nibble) | function group (lower nibble):
#          req: 0x4X   resp: 0x8X
#          X=4 CPU functions, X=5 security, X=6 PBC, X=7 time
#   6    subfunction
#   7    sequence number
#   8    data unit reference
#   9    last data unit flag (0 = more, 1 = this is last)
#   10-11 error code (big-endian)
#
# Short-form parameter sub-header (plen=0x04, 8 bytes total):
#   0-2  parameter head:    0x00 0x01 0x12 (marker)
#   3    parameter length:  0x04
#   4    method:            0x11 = request
#   5    method type (upper nibble) | function group (lower nibble)
#   6    subfunction
#   7    sequence number
#   (no data_unit_ref / last_data_unit / error_code — absent from
#    request PDUs sent by real STEP 7 v5.x / SIMATIC Manager)
#
# Our own client (S7Client.read_szl) emits the long form (plen=0x08).
# Real STEP 7 / SIMATIC Manager sends the short form (plen=0x04).
# decode() accepts both; encode() always produces the long form.
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §Layer 4 / Userdata.
#

import struct


USERDATA_PARAM_MARKER = bytes([0x00, 0x01, 0x12])
USERDATA_PARAM_LONG = 0x08
USERDATA_PARAM_SHORT = 0x04
USERDATA_SUBHEADER_SIZE = 12        # long-form (plen=0x08)
USERDATA_SUBHEADER_SIZE_SHORT = 8   # short-form (plen=0x04, STEP 7 requests)

# Method direction.
METHOD_REQUEST = 0x11
METHOD_RESPONSE = 0x12

# Function group nibble values.
FG_CPU_FUNCTIONS = 0x04
FG_SECURITY = 0x05
FG_PBC = 0x06
FG_TIME = 0x07

# Method-type nibble values (upper nibble).
MTYPE_REQUEST = 0x40
MTYPE_RESPONSE = 0x80

# Subfunctions of interest.
SUBFUNC_READ_SZL = 0x01

# Data-unit flags.
LAST_DATA_UNIT_MORE = 0x00
LAST_DATA_UNIT_END = 0x01


class UserdataError(Exception):
    """Malformed userdata sub-header or payload."""


class UserdataSubHeader(object):
    __slots__ = (
        "method", "method_type", "function_group",
        "subfunction", "sequence", "data_unit_ref",
        "last_data_unit", "error_code",
    )

    def __init__(self, method, method_type, function_group,
                 subfunction, sequence=0, data_unit_ref=0,
                 last_data_unit=LAST_DATA_UNIT_END, error_code=0):
        self.method = method
        self.method_type = method_type
        self.function_group = function_group
        self.subfunction = subfunction
        self.sequence = sequence
        self.data_unit_ref = data_unit_ref
        self.last_data_unit = last_data_unit
        self.error_code = error_code

    def __repr__(self):
        return ("UserdataSubHeader(method=0x%02X type=0x%02X fg=0x%02X "
                "sub=0x%02X seq=%d err=0x%04X)"
                % (self.method, self.method_type, self.function_group,
                   self.subfunction, self.sequence, self.error_code))


def encode(sub):
    """Encode a UserdataSubHeader into 12 wire bytes."""
    mt_fg = (sub.method_type & 0xF0) | (sub.function_group & 0x0F)
    return (USERDATA_PARAM_MARKER
            + bytes([USERDATA_PARAM_LONG, sub.method, mt_fg,
                     sub.subfunction, sub.sequence,
                     sub.data_unit_ref, sub.last_data_unit])
            + struct.pack(">H", sub.error_code))


def decode(data):
    """Parse a userdata parameter sub-header.

    Accepts both the long form (plen=0x08, 12 bytes) used by our own
    client and the short form (plen=0x04, 8 bytes) sent by real STEP 7 /
    SIMATIC Manager.  The short form omits data_unit_ref, last_data_unit,
    and error_code; those fields are left at their defaults (0, END, 0).
    """
    # Need at least the marker + plen byte to identify the form.
    if len(data) < 4:
        raise UserdataError(
            "Userdata sub-header too short: %d bytes" % len(data))
    if data[:3] != USERDATA_PARAM_MARKER:
        raise UserdataError(
            "Userdata marker bytes wrong: %s" % data[:3].hex())
    plen = data[3]
    if plen == USERDATA_PARAM_SHORT:
        # Short form: 8 bytes total (marker[3] + plen[1] + 4 payload bytes).
        if len(data) < USERDATA_SUBHEADER_SIZE_SHORT:
            raise UserdataError(
                "Userdata short-form sub-header too short: %d bytes" % len(data))
        method = data[4]
        mt_fg = data[5]
        method_type = mt_fg & 0xF0
        function_group = mt_fg & 0x0F
        subfunction = data[6]
        sequence = data[7]
        return UserdataSubHeader(
            method=method, method_type=method_type,
            function_group=function_group,
            subfunction=subfunction, sequence=sequence,
            data_unit_ref=0,
            last_data_unit=LAST_DATA_UNIT_END, error_code=0)
    if plen == USERDATA_PARAM_LONG:
        # Long form: 12 bytes total.
        if len(data) < USERDATA_SUBHEADER_SIZE:
            raise UserdataError(
                "Userdata long-form sub-header too short: %d bytes" % len(data))
        method = data[4]
        mt_fg = data[5]
        method_type = mt_fg & 0xF0
        function_group = mt_fg & 0x0F
        subfunction = data[6]
        sequence = data[7]
        data_unit_ref = data[8]
        last_data_unit = data[9]
        error_code = struct.unpack(">H", data[10:12])[0]
        return UserdataSubHeader(
            method=method, method_type=method_type,
            function_group=function_group,
            subfunction=subfunction, sequence=sequence,
            data_unit_ref=data_unit_ref,
            last_data_unit=last_data_unit, error_code=error_code)
    raise UserdataError(
        "Userdata param length 0x%02X unsupported (expected 0x04 or 0x08)" % plen)


def build_request_subheader(function_group, subfunction, sequence=0):
    return UserdataSubHeader(
        method=METHOD_REQUEST, method_type=MTYPE_REQUEST,
        function_group=function_group,
        subfunction=subfunction, sequence=sequence,
        last_data_unit=LAST_DATA_UNIT_END)


def build_response_subheader(function_group, subfunction, sequence=0,
                             error_code=0):
    return UserdataSubHeader(
        method=METHOD_RESPONSE, method_type=MTYPE_RESPONSE,
        function_group=function_group,
        subfunction=subfunction, sequence=sequence,
        last_data_unit=LAST_DATA_UNIT_END,
        error_code=error_code)
