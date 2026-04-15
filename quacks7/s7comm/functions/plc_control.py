# -*- coding: utf-8 -*-
#
# QuackS7 — PLC Control (0x28) + PLC Stop (0x29)
#
# These two functions drive the CPU's run/stop state from the wire.
# 0x29 is the historical dedicated Stop message (pre-PI-service); 0x28
# is the unified PI-service mechanism that carries warm/cold restart,
# hot restart, and memory reset commands identified by an ASCII tag
# (``P_PROGRAM``, ``_GARB``, ``_MRES``).
#
# Both handlers take a ``PlcRunController`` whose ``stop()`` /
# ``warm_start()`` / ``cold_start()`` / ``memory_reset()`` methods the
# server main loop wires into ``awlsim-server`` run-state control in
# Phase 3 S4. For Phase 3 S2 (criterion 11), the controller tracks
# state as a plain string attribute so tests can assert that a Stop
# PDU flipped state and a Control-warm-start PDU flipped it back.
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §PLC Control
# and §PLC Stop.
#

import struct

from quacks7.s7comm import s7header


STOP_FUNCTION = 0x29
CONTROL_FUNCTION = 0x28

# PLC Stop param block is fixed 16 bytes; the tail is the 9-character
# ASCII tag "P_PROGRAM" (a Siemens legacy convention; not negotiable).
STOP_PARAM_SIZE = 16
STOP_TAG = b"P_PROGRAM"
STOP_TAG_LENGTH = 9

# PI service tags. The Wireshark dissector treats the tag as arbitrary
# ASCII up to 254 chars; real Simatic Manager sends these three.
PI_WARM_RESTART = "P_PROGRAM"
PI_COLD_START = "_GARB"
PI_MEMORY_RESET = "_MRES"

# Map ASCII tag → PlcRunController method name. Looked up by the
# handler after scanning the PI-service block for one of the known
# strings.
_TAG_ACTION = {
    PI_WARM_RESTART: "warm_start",
    PI_COLD_START: "cold_start",
    PI_MEMORY_RESET: "memory_reset",
}


class PlcControlError(Exception):
    """Malformed PLC Control / Stop PDU."""


class PlcRunController(object):
    """Minimal run-state tracker the handlers mutate.

    The server main loop can subclass or replace this with something
    that talks to awlsim's ``AwlSimServer.setRunState``. The handlers
    themselves only call the four action methods below and read
    ``state``.
    """

    STATE_RUN = "run"
    STATE_STOP = "stop"
    STATE_MEMRESET = "memreset"

    __slots__ = ("state",)

    def __init__(self, state=STATE_RUN):
        self.state = state

    def stop(self):
        self.state = self.STATE_STOP

    def warm_start(self):
        self.state = self.STATE_RUN

    def cold_start(self):
        self.state = self.STATE_RUN

    def memory_reset(self):
        self.state = self.STATE_MEMRESET

    @property
    def is_running(self):
        return self.state == self.STATE_RUN


# ---------------------------------------------------------------------------
# PLC Stop (function 0x29)
# ---------------------------------------------------------------------------

def encode_stop_request(pdu_ref):
    """Build a PLC Stop Job PDU."""
    param = struct.pack(">B5xB", STOP_FUNCTION, STOP_TAG_LENGTH) + STOP_TAG
    header = s7header.encode_job(pdu_ref, len(param), 0)
    return header + param


def encode_stop_response(pdu_ref):
    """Build the empty-param Stop Ack-Data."""
    header = s7header.encode_ack_data(pdu_ref, 0, 0)
    return header


def decode_stop_request(request_pdu):
    """Parse a Stop Job PDU, returning the S7Header."""
    header, param, data = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_JOB:
        raise PlcControlError(
            "PLC Stop expects Job msg_type, got 0x%02X" % header.msg_type)
    if len(param) != STOP_PARAM_SIZE:
        raise PlcControlError(
            "PLC Stop param size %d != %d" % (len(param), STOP_PARAM_SIZE))
    if param[0] != STOP_FUNCTION:
        raise PlcControlError(
            "PLC Stop function must be 0x29, got 0x%02X" % param[0])
    if param[6] != STOP_TAG_LENGTH:
        raise PlcControlError(
            "PLC Stop tag-length byte %d != %d" % (param[6], STOP_TAG_LENGTH))
    if param[7:] != STOP_TAG:
        raise PlcControlError(
            "PLC Stop tag %r != %r" % (bytes(param[7:]), STOP_TAG))
    if data:
        raise PlcControlError(
            "PLC Stop request must have no data section")
    return header


def handle_stop(session, request_pdu, controller):
    """Server-side PLC Stop handler."""
    header = decode_stop_request(request_pdu)
    session.touch()
    controller.stop()
    return encode_stop_response(header.pdu_ref)


# ---------------------------------------------------------------------------
# PLC Control (function 0x28)
# ---------------------------------------------------------------------------

# The 0x28 param block has a 1-byte function, 7 filler bytes (last is
# 0xFD per the Wireshark dissector), 2 bytes big-endian length of the
# PI-service block, and the PI-service block itself. The PI-service
# block's byte layout varies by command but always contains the ASCII
# tag somewhere in the tail; we scan for one of the three known tags
# rather than decoding the full block structure.

CONTROL_HEADER_SIZE = 10  # function + 7 unknown + 2-byte PI length
CONTROL_UNKNOWN_TAIL = 0xFD


def encode_control_request(pdu_ref, pi_service):
    """Build a PLC Control Job PDU.

    ``pi_service`` is the ASCII tag (``P_PROGRAM``, ``_GARB``, ``_MRES``).
    The PI-service block layout we emit is the minimum Simatic Manager
    and python-snap7 accept: 1 byte unknown (0x00), 1 byte length of
    param block (0x00 — empty), 5 bytes unknown (zero), 1 byte tag
    length, then the ASCII tag.
    """
    tag = pi_service.encode("ascii")
    if len(tag) > 254:
        raise PlcControlError("PI service tag too long: %d" % len(tag))
    pi_block = bytes((0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, len(tag))) + tag
    param = (struct.pack(">B6xBH", CONTROL_FUNCTION, CONTROL_UNKNOWN_TAIL,
                         len(pi_block))
             + pi_block)
    header = s7header.encode_job(pdu_ref, len(param), 0)
    return header + param


def encode_control_response(pdu_ref):
    """Ack-Data response for PLC Control. Spec says a 1-byte param of
    0x00 follows the function byte; Wireshark and real CPUs both emit
    an empty param block, so we do the same.
    """
    header = s7header.encode_ack_data(pdu_ref, 0, 0)
    return header


def decode_control_request(request_pdu):
    """Parse a Control Job PDU, returning (header, pi_service_tag).

    Recognises the three known PI-service tags and returns the matched
    one. Unrecognised requests get rejected as PlcControlError — the
    caller turns those into an error Ack-Data.
    """
    header, param, data = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_JOB:
        raise PlcControlError(
            "PLC Control expects Job msg_type, got 0x%02X" % header.msg_type)
    if len(param) < CONTROL_HEADER_SIZE:
        raise PlcControlError(
            "PLC Control param too short: %d" % len(param))
    if param[0] != CONTROL_FUNCTION:
        raise PlcControlError(
            "PLC Control function must be 0x28, got 0x%02X" % param[0])
    pi_length = struct.unpack(">H", param[8:10])[0]
    expected_param = CONTROL_HEADER_SIZE + pi_length
    if len(param) != expected_param:
        raise PlcControlError(
            "PLC Control PI length %d mismatches param len %d (expected %d)"
            % (pi_length, len(param), expected_param))
    if data:
        raise PlcControlError(
            "PLC Control request must have no data section")
    pi_block = bytes(param[CONTROL_HEADER_SIZE:])
    tag = None
    for candidate in _TAG_ACTION:
        if candidate.encode("ascii") in pi_block:
            tag = candidate
            break
    if tag is None:
        raise PlcControlError(
            "PLC Control PI block recognises no known tag: %r" % pi_block)
    return header, tag


def handle_control(session, request_pdu, controller):
    """Server-side PLC Control handler (start / cold / memreset)."""
    header, tag = decode_control_request(request_pdu)
    session.touch()
    action_name = _TAG_ACTION[tag]
    getattr(controller, action_name)()
    return encode_control_response(header.pdu_ref)
