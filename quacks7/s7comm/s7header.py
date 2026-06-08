# -*- coding: utf-8 -*-
#
# QuackS7 — S7 protocol header codec (Job / Ack / Ack-Data / Userdata)
#
# Every S7 PDU begins with a 10-byte header (for Job/Userdata) or 12-byte
# header (for Ack-Data, which adds an error class + error code). After
# the header comes a parameter section whose length the header declares,
# then a data section whose length the header also declares.
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §Layer 4.
#

import struct


S7_PROTOCOL_ID = 0x32

# Message types.
S7_TYPE_JOB = 0x01
S7_TYPE_ACK = 0x02
S7_TYPE_ACK_DATA = 0x03
S7_TYPE_USERDATA = 0x07

JOB_HEADER_SIZE = 10
ACK_DATA_HEADER_SIZE = 12


class S7HeaderError(Exception):
    """Malformed S7 header."""


class S7Header(object):
    __slots__ = (
        "msg_type", "pdu_ref", "param_length", "data_length",
        "error_class", "error_code",
    )

    def __init__(self, msg_type, pdu_ref, param_length, data_length,
                 error_class=0, error_code=0):
        self.msg_type = msg_type
        self.pdu_ref = pdu_ref
        self.param_length = param_length
        self.data_length = data_length
        self.error_class = error_class
        self.error_code = error_code

    @property
    def header_size(self):
        if self.msg_type == S7_TYPE_ACK_DATA:
            return ACK_DATA_HEADER_SIZE
        return JOB_HEADER_SIZE

    def __repr__(self):
        return ("S7Header(type=0x%02X pdu_ref=0x%04X "
                "param_len=%d data_len=%d err=%02X/%02X)"
                % (self.msg_type, self.pdu_ref,
                   self.param_length, self.data_length,
                   self.error_class, self.error_code))


def encode_job(pdu_ref, param_length, data_length,
               msg_type=S7_TYPE_JOB):
    """Build a 10-byte Job or Userdata header."""
    if msg_type not in (S7_TYPE_JOB, S7_TYPE_USERDATA):
        raise S7HeaderError(
            "encode_job: msg_type must be Job or Userdata, got 0x%02X"
            % msg_type)
    return struct.pack(
        ">BBHHHH",
        S7_PROTOCOL_ID, msg_type, 0x0000,
        pdu_ref, param_length, data_length)


def encode_ack_data(pdu_ref, param_length, data_length,
                    error_class=0, error_code=0):
    """Build a 12-byte Ack-Data header."""
    return struct.pack(
        ">BBHHHHBB",
        S7_PROTOCOL_ID, S7_TYPE_ACK_DATA, 0x0000,
        pdu_ref, param_length, data_length,
        error_class, error_code)


def decode(data):
    """Parse an S7 header. Returns an S7Header (see `header_size` for length).

    Callers typically follow up by slicing the parameter + data sections
    using `header.header_size`, `header.param_length`, and
    `header.data_length`.
    """
    if len(data) < JOB_HEADER_SIZE:
        raise S7HeaderError(
            "S7 header too short: %d bytes" % len(data))
    proto_id, msg_type, reserved, pdu_ref, param_len, data_len = \
        struct.unpack(">BBHHHH", data[:JOB_HEADER_SIZE])
    if proto_id != S7_PROTOCOL_ID:
        raise S7HeaderError(
            "S7 protocol id must be 0x32, got 0x%02X" % proto_id)
    if msg_type == S7_TYPE_ACK_DATA:
        if len(data) < ACK_DATA_HEADER_SIZE:
            raise S7HeaderError(
                "Ack-Data header truncated: %d bytes" % len(data))
        error_class, error_code = struct.unpack(
            ">BB", data[JOB_HEADER_SIZE:ACK_DATA_HEADER_SIZE])
    else:
        error_class = 0
        error_code = 0
    return S7Header(
        msg_type=msg_type, pdu_ref=pdu_ref,
        param_length=param_len, data_length=data_len,
        error_class=error_class, error_code=error_code)


def split(data):
    """Split an S7 PDU into (header, param_bytes, data_bytes).

    Validates that the header's declared param_length + data_length plus
    the header size equals the buffer length.
    """
    header = decode(data)
    expected = header.header_size + header.param_length + header.data_length
    if expected != len(data):
        raise S7HeaderError(
            "S7 PDU length mismatch: header says %d, buffer is %d"
            % (expected, len(data)))
    h_end = header.header_size
    p_end = h_end + header.param_length
    return header, data[h_end:p_end], data[p_end:]


def validate_pdu_length(pdu, negotiated_pdu_length):
    """Validate that a full S7 PDU fits the negotiated session limit."""
    pdu_length = len(pdu)
    if pdu_length > negotiated_pdu_length:
        raise S7HeaderError(
            "S7 PDU length %d exceeds negotiated PDU length %d"
            % (pdu_length, negotiated_pdu_length))
