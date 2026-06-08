# -*- coding: utf-8 -*-
#
# QuackS7 — Setup Communication (S7 function 0xF0)
#
# Client sends a Setup-Communication Job immediately after COTP CC;
# server answers with an Ack-Data whose parameter section has the same
# shape. Both sides can propose Max AmQ (outstanding-job counts) and PDU
# length. The server may downgrade but not upgrade.
#
# Parameter section (8 bytes, same for request and response):
#   [ function=0xF0 | reserved=0 | max_amq_calling(2) |
#     max_amq_called(2) | pdu_length(2) ]
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §Function:
# Setup Communication.
#

import struct

from quacks7.s7comm import s7header
from quacks7.s7comm.session import (
    DEFAULT_MAX_AMQ_CALLED,
    DEFAULT_MAX_AMQ_CALLING,
    DEFAULT_PDU_LENGTH,
)


SETUP_COMM_FUNCTION = 0xF0
SETUP_COMM_PARAM_SIZE = 8

# Minimum PDU length the server will agree to. Clients asking for less
# get a protocol error — 06_S7COMM_PROTOCOL_V1.md says 240 is the
# universally-compatible minimum, and acceptance criterion 11 requires
# ≥ 240.
MIN_PDU_LENGTH = 240
MAX_SETUP_COMM_FIELD = 0xFFFF


class SetupCommError(Exception):
    """Malformed Setup Communication parameter block."""


class SetupCommParam(object):
    __slots__ = ("max_amq_calling", "max_amq_called", "pdu_length")

    def __init__(self, max_amq_calling, max_amq_called, pdu_length):
        self.max_amq_calling = max_amq_calling
        self.max_amq_called = max_amq_called
        self.pdu_length = pdu_length

    def __repr__(self):
        return ("SetupCommParam(max_amq_calling=%d max_amq_called=%d "
                "pdu_length=%d)"
                % (self.max_amq_calling, self.max_amq_called, self.pdu_length))


def encode_param(max_amq_calling, max_amq_called, pdu_length):
    """Build the 8-byte Setup-Communication parameter section."""
    return struct.pack(
        ">BBHHH",
        SETUP_COMM_FUNCTION, 0x00,
        max_amq_calling, max_amq_called, pdu_length)


def _validate_u16(name, value, source):
    if not isinstance(value, int):
        raise SetupCommError(
            "%s %s must be an integer, got %r" % (source, name, value))
    if value < 0 or value > MAX_SETUP_COMM_FIELD:
        raise SetupCommError(
            "%s %s %d outside unsigned-16-bit range"
            % (source, name, value))


def _validate_limits(param, source):
    _validate_u16("max_amq_calling", param.max_amq_calling, source)
    _validate_u16("max_amq_called", param.max_amq_called, source)
    _validate_u16("pdu_length", param.pdu_length, source)
    if param.max_amq_calling == 0:
        raise SetupCommError("%s max_amq_calling must be >= 1" % source)
    if param.max_amq_called == 0:
        raise SetupCommError("%s max_amq_called must be >= 1" % source)
    if param.pdu_length < MIN_PDU_LENGTH:
        raise SetupCommError(
            "%s PDU length %d < server minimum %d"
            % (source, param.pdu_length, MIN_PDU_LENGTH))


def decode_param(data):
    """Parse the 8-byte Setup-Communication parameter section."""
    if len(data) != SETUP_COMM_PARAM_SIZE:
        raise SetupCommError(
            "Setup-Comm param wrong size: %d, expected %d"
            % (len(data), SETUP_COMM_PARAM_SIZE))
    function, reserved, max_calling, max_called, pdu_len = \
        struct.unpack(">BBHHH", data)
    if function != SETUP_COMM_FUNCTION:
        raise SetupCommError(
            "Setup-Comm param function must be 0xF0, got 0x%02X" % function)
    if reserved != 0:
        raise SetupCommError(
            "Setup-Comm reserved byte must be 0, got 0x%02X" % reserved)
    param = SetupCommParam(
        max_amq_calling=max_calling,
        max_amq_called=max_called,
        pdu_length=pdu_len)
    _validate_limits(param, "Setup-Comm param")
    return param


def encode_request(pdu_ref, max_amq_calling, max_amq_called, pdu_length):
    """Build a full Setup-Communication Job PDU (header + param)."""
    param = encode_param(max_amq_calling, max_amq_called, pdu_length)
    header = s7header.encode_job(pdu_ref, len(param), 0)
    return header + param


def encode_response(pdu_ref, max_amq_calling, max_amq_called, pdu_length):
    """Build a full Setup-Communication Ack-Data PDU (header + param)."""
    _validate_limits(
        SetupCommParam(max_amq_calling, max_amq_called, pdu_length),
        "Setup-Comm response")
    param = encode_param(max_amq_calling, max_amq_called, pdu_length)
    header = s7header.encode_ack_data(pdu_ref, len(param), 0)
    return header + param


def negotiate(server_limits, client_param):
    """Resolve the request → response values.

    Siemens rule: server may downgrade but never upgrade. `server_limits`
    is a SetupCommParam describing what this server can handle;
    `client_param` is what the client asked for. Returns a SetupCommParam
    with the negotiated (agreed) values.
    """
    _validate_limits(server_limits, "Server Setup-Comm limit")
    _validate_limits(client_param, "Client Setup-Comm request")
    return SetupCommParam(
        max_amq_calling=min(
            server_limits.max_amq_calling, client_param.max_amq_calling),
        max_amq_called=min(
            server_limits.max_amq_called, client_param.max_amq_called),
        pdu_length=min(server_limits.pdu_length, client_param.pdu_length))


def default_server_limits():
    """What this v1 server advertises as its own ceiling."""
    return SetupCommParam(
        max_amq_calling=DEFAULT_MAX_AMQ_CALLING,
        max_amq_called=DEFAULT_MAX_AMQ_CALLED,
        pdu_length=DEFAULT_PDU_LENGTH)


def handle(session, request_pdu, server_limits=None):
    """Server-side Setup-Communication handler.

    Input: a complete S7 Job PDU (10-byte header + 8-byte param).
    Updates `session` with the negotiated values and returns the
    corresponding Ack-Data PDU bytes.
    """
    if server_limits is None:
        server_limits = default_server_limits()

    header, param_bytes, data_bytes = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_JOB:
        raise SetupCommError(
            "Setup-Comm expects Job msg_type, got 0x%02X" % header.msg_type)
    if data_bytes:
        raise SetupCommError(
            "Setup-Comm request must have no data section, got %d bytes"
            % len(data_bytes))

    client_param = decode_param(param_bytes)
    negotiated = negotiate(server_limits, client_param)
    session.on_setup_comm(
        pdu_size=negotiated.pdu_length,
        max_amq_calling=negotiated.max_amq_calling,
        max_amq_called=negotiated.max_amq_called)

    return encode_response(
        pdu_ref=header.pdu_ref,
        max_amq_calling=negotiated.max_amq_calling,
        max_amq_called=negotiated.max_amq_called,
        pdu_length=negotiated.pdu_length)
