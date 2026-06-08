# -*- coding: utf-8 -*-
#
# QuackS7 — TPKT (RFC 1006) codec
#
# TPKT wraps every COTP PDU in a 4-byte header:
#   [ version=3 | reserved=0 | length_hi | length_lo ]
# where length is the big-endian uint16 total length *including* the 4-byte
# header. After the header comes the COTP PDU (2–N bytes). See
# docs/architecture/06_S7COMM_PROTOCOL_V1.md §Layer 2.
#

import struct


TPKT_VERSION = 3
TPKT_HEADER_SIZE = 4
TPKT_MAX_LENGTH = 0xFFFF


class TPKTError(Exception):
    """Malformed or truncated TPKT frame."""


def encode(payload):
    """Wrap `payload` (bytes) in a TPKT header. Returns the full frame bytes."""
    total = TPKT_HEADER_SIZE + len(payload)
    if total > TPKT_MAX_LENGTH:
        raise TPKTError("TPKT frame too large: %d bytes" % total)
    return struct.pack(">BBH", TPKT_VERSION, 0, total) + payload


def decode(frame):
    """Parse a complete TPKT frame. Returns the COTP payload bytes.

    Raises TPKTError if the header is malformed or the frame length
    disagrees with the buffer length.
    """
    if len(frame) < TPKT_HEADER_SIZE:
        raise TPKTError("TPKT frame too short: %d bytes" % len(frame))
    if len(frame) > TPKT_MAX_LENGTH:
        raise TPKTError("TPKT frame too large: %d bytes" % len(frame))
    version, reserved, total = struct.unpack(">BBH", frame[:TPKT_HEADER_SIZE])
    if version != TPKT_VERSION:
        raise TPKTError("TPKT bad version: 0x%02X" % version)
    if reserved != 0:
        raise TPKTError("TPKT reserved byte must be 0, got 0x%02X" % reserved)
    if total < TPKT_HEADER_SIZE:
        raise TPKTError("TPKT length < header size: %d" % total)
    if total != len(frame):
        raise TPKTError(
            "TPKT length mismatch: header says %d, buffer is %d"
            % (total, len(frame)))
    return frame[TPKT_HEADER_SIZE:]


def parse_header(header_bytes):
    """Parse just the 4-byte header, returning the declared total length.

    Used by stream readers: read 4 bytes, call this, then read (total-4)
    more bytes to assemble the full frame.
    """
    if len(header_bytes) != TPKT_HEADER_SIZE:
        raise TPKTError(
            "TPKT header must be %d bytes, got %d"
            % (TPKT_HEADER_SIZE, len(header_bytes)))
    version, reserved, total = struct.unpack(">BBH", header_bytes)
    if version != TPKT_VERSION:
        raise TPKTError("TPKT bad version: 0x%02X" % version)
    if reserved != 0:
        raise TPKTError("TPKT reserved byte must be 0, got 0x%02X" % reserved)
    if total < TPKT_HEADER_SIZE:
        raise TPKTError("TPKT length < header size: %d" % total)
    return total


def read_frame(sock_recv):
    """Read one full TPKT frame from a blocking `sock_recv(n)` callable.

    `sock_recv(n)` must return up to n bytes (standard socket.recv
    semantics). Returns the COTP payload bytes. Raises TPKTError on a
    truncated / bad frame, or ConnectionError if sock_recv returns b''
    before the frame completes.
    """
    header = _recv_exact(sock_recv, TPKT_HEADER_SIZE)
    total = parse_header(header)
    body_len = total - TPKT_HEADER_SIZE
    body = _recv_exact(sock_recv, body_len) if body_len else b""
    return body


def _recv_exact(sock_recv, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock_recv(n - len(buf))
        if not chunk:
            raise ConnectionError(
                "TPKT: connection closed after %d / %d bytes"
                % (len(buf), n))
        buf.extend(chunk)
    return bytes(buf)
