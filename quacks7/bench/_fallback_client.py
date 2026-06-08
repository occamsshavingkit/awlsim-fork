# -*- coding: utf-8 -*-
#
# Minimal snap7-compatible S7comm client for bench 3 / 4.
#
# Only used if ``python-snap7`` is not importable. Reuses the Phase 3
# TPKT / COTP / S7 codec under ``quacks7.s7comm`` so the wire format is
# identical to what a real snap7 client would send.
#
# Scope: ONLY what bench3 / bench4 need — Connect, Setup Comm, ReadArea /
# WriteArea on M and DB. Blocking-socket semantics so a single-shot
# round-trip measurement is straightforward.
#

from __future__ import annotations

import socket
import struct
from typing import Optional

from quacks7.s7comm import cotp, s7header, tpkt
from quacks7.s7comm.functions import (
    address as _address,
    read_var,
    setup_comm,
    write_var,
)


# Area codes mapped to the server's expectations
AREA_M = _address.AREA_FLAGS    # 0x83
AREA_DB = _address.AREA_DB       # 0x84
AREA_I = _address.AREA_INPUTS    # 0x81
AREA_Q = _address.AREA_OUTPUTS   # 0x82


class FallbackClientError(Exception):
    pass


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise FallbackClientError("short recv: %d of %d" % (len(buf), n))
        buf.extend(chunk)
    return bytes(buf)


def _recv_frame(sock):
    header = _recv_exact(sock, tpkt.TPKT_HEADER_SIZE)
    total = tpkt.parse_header(header)
    body = _recv_exact(sock, total - tpkt.TPKT_HEADER_SIZE)
    return header + body


class FallbackClient(object):
    """Bare-bones blocking S7comm client. API mirrors snap7.client.Client
    in the narrow subset bench 3 / 4 uses.
    """

    def __init__(self, timeout: float = 2.0):
        self.sock: Optional[socket.socket] = None
        self.timeout = timeout
        self._pdu_ref = 0x1000
        self.negotiated_pdu_length = 480

    def _next_ref(self) -> int:
        self._pdu_ref = (self._pdu_ref + 1) & 0xFFFF
        if self._pdu_ref == 0:
            self._pdu_ref = 1
        return self._pdu_ref

    def connect_to(self, host: str, port: int) -> None:
        """Open TCP, perform COTP CR/CC, then Setup Communication."""
        self.sock = socket.create_connection((host, port), timeout=self.timeout)
        # Disable Nagle — every real S7comm client (snap7, LibNoDave) does
        # this. Without it, tiny PDUs pay a full 40 ms delayed-ACK round
        # trip per request and p50 balloons to ~30 ms.
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        # COTP CR
        cr = cotp.CotpConnect(
            pdu_type=cotp.COTP_PDU_CR,
            dst_ref=0x0000, src_ref=0x0001,
            src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
        self.sock.sendall(tpkt.encode(cotp.encode_connect(cr)))
        cc_frame = _recv_frame(self.sock)
        cc = cotp.decode_connect(tpkt.decode(cc_frame))
        if cc.pdu_type != cotp.COTP_PDU_CC:
            raise FallbackClientError("no CC from server")
        # Setup Communication
        setup_req = setup_comm.encode_request(
            pdu_ref=self._next_ref(),
            max_amq_calling=8, max_amq_called=8, pdu_length=480)
        self.sock.sendall(tpkt.encode(cotp.encode_dt(setup_req)))
        ack = _recv_frame(self.sock)
        s7_ack, _ = cotp.decode_dt(tpkt.decode(ack))
        hdr = s7header.decode(s7_ack)
        if hdr.msg_type != s7header.S7_TYPE_ACK_DATA:
            raise FallbackClientError("setup comm not ack-data")
        _, param, _ = s7header.split(s7_ack)
        neg = setup_comm.decode_param(param)
        self.negotiated_pdu_length = neg.pdu_length

    def disconnect(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    # ------------------------------------------------------------------
    # Read
    # ------------------------------------------------------------------

    def read_area(self, area: int, db_number: int, start: int,
                  size_bytes: int) -> bytes:
        """Read ``size_bytes`` bytes from (area, db_number, start).

        ``area`` is an AREA_* constant (AREA_M, AREA_DB, …).
        Bit-level reads NOT supported in the fallback; use read_bit().
        """
        if self.sock is None:
            raise FallbackClientError("not connected")
        pdu_ref = self._next_ref()
        req = read_var.encode_request(
            pdu_ref=pdu_ref,
            items=[(_address.TS_BYTE, size_bytes, db_number, area, start, 0)])
        self.sock.sendall(tpkt.encode(cotp.encode_dt(req)))
        ack = _recv_frame(self.sock)
        s7_ack, _ = cotp.decode_dt(tpkt.decode(ack))
        _, _, data = s7header.split(s7_ack)
        # data layout: [ rc(1) | transport(1) | length(2) | payload | pad? ]
        if not data:
            raise FallbackClientError("empty response data")
        rc = data[0]
        if rc != _address.RC_SUCCESS:
            raise FallbackClientError(
                "read failed: rc=0x%02X" % rc)
        # Strip header; payload length-field is in bits for TS_BYTE.
        return bytes(data[4:4 + size_bytes])

    def read_bit(self, area: int, db_number: int, byte: int, bit: int) -> int:
        """Read one bit; returns 0 or 1."""
        if self.sock is None:
            raise FallbackClientError("not connected")
        pdu_ref = self._next_ref()
        req = read_var.encode_request(
            pdu_ref=pdu_ref,
            items=[(_address.TS_BIT, 1, db_number, area, byte, bit)])
        self.sock.sendall(tpkt.encode(cotp.encode_dt(req)))
        ack = _recv_frame(self.sock)
        s7_ack, _ = cotp.decode_dt(tpkt.decode(ack))
        _, _, data = s7header.split(s7_ack)
        if not data:
            raise FallbackClientError("empty response data")
        rc = data[0]
        if rc != _address.RC_SUCCESS:
            raise FallbackClientError(
                "read_bit failed: rc=0x%02X" % rc)
        return data[4] & 0x01

    # ------------------------------------------------------------------
    # Write
    # ------------------------------------------------------------------

    def write_area(self, area: int, db_number: int, start: int,
                   payload: bytes) -> None:
        if self.sock is None:
            raise FallbackClientError("not connected")
        pdu_ref = self._next_ref()
        req = write_var.encode_request(
            pdu_ref=pdu_ref,
            items_with_data=[
                ((_address.TS_BYTE, len(payload), db_number, area,
                  start, 0), payload),
            ])
        self.sock.sendall(tpkt.encode(cotp.encode_dt(req)))
        ack = _recv_frame(self.sock)
        s7_ack, _ = cotp.decode_dt(tpkt.decode(ack))
        _, _, data = s7header.split(s7_ack)
        if not data or data[0] != _address.RC_SUCCESS:
            raise FallbackClientError(
                "write failed")
