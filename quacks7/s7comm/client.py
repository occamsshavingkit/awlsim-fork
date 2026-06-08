# -*- coding: utf-8 -*-
"""
S7comm client — connects to a remote S7 server (PLC or QuackS7 instance)
and issues Read Var / Write Var requests.

Used by SFB 14 GET / SFB 15 PUT for inter-CPU communication.

Usage:
    client = S7Client()
    client.connect("192.168.1.10", 102, rack=0, slot=2)
    data = client.read_var([(address.TS_BYTE, 4, 0, address.AREA_DB, 1, 0)])
    client.write_var([((address.TS_BYTE, 4, 0, address.AREA_DB, 1, 0), b"\\x00\\x01\\x02\\x03")])
    client.disconnect()
"""

from __future__ import annotations

import socket
import struct
import threading
from typing import List, Optional, Tuple

from quacks7.s7comm import cotp, s7header, tpkt, userdata
from quacks7.s7comm.errors import ProtocolResult
from quacks7.s7comm.functions import address, read_szl, read_var, setup_comm, write_var
from quacks7.s7comm.session import CONNECTION_ROLE_CLIENT, S7Session


class S7ClientError(Exception):
    """Raised on protocol-level errors."""
    pass


class S7Client:
    """Blocking S7comm client for Read/Write Var operations."""

    # Default TSAP values for S7 communication.
    DEFAULT_SRC_TSAP = b"\x01\x00"
    # Rack/slot encoded as: 0x01, (rack << 5) | slot
    DEFAULT_TIMEOUT = 5.0

    def __init__(self, timeout: float = DEFAULT_TIMEOUT):
        self._sock: Optional[socket.socket] = None
        self._timeout = timeout
        self._pdu_ref = 0x0100
        self._max_pdu = 240
        self._lock = threading.Lock()
        self._session = S7Session(connection_role=CONNECTION_ROLE_CLIENT)

    @property
    def connected(self) -> bool:
        return self._sock is not None

    def connect(self, host: str, port: int = 102,
                rack: int = 0, slot: int = 2) -> None:
        """Establish COTP + S7 session with remote server."""
        if self._sock:
            raise S7ClientError("Already connected")

        # TCP connect
        try:
            sock = socket.create_connection((host, port), timeout=self._timeout)
        except OSError as e:
            raise S7ClientError(f"TCP connect failed: {e}")

        self._sock = sock
        self._session = S7Session(
            peer_address=(host, port),
            connection_role=CONNECTION_ROLE_CLIENT,
        )

        try:
            # COTP CR → CC
            dst_tsap = bytes([0x01, (rack << 5) | slot])
            cr = cotp.CotpConnect(
                pdu_type=cotp.COTP_PDU_CR,
                dst_ref=0x0000,
                src_ref=0x0001,
                src_tsap=self.DEFAULT_SRC_TSAP,
                dst_tsap=dst_tsap,
            )
            cc_frame = self._exchange(tpkt.encode(cotp.encode_connect(cr)))
            cc = cotp.decode_connect(tpkt.decode(cc_frame))
            if cc.pdu_type != cotp.COTP_PDU_CC:
                raise S7ClientError(
                    f"Expected CC, got PDU type 0x{cc.pdu_type:02X}")
            self._session.on_cotp_connected(
                local_ref=cc.dst_ref,
                remote_ref=cc.src_ref,
                local_tsap=self.DEFAULT_SRC_TSAP,
                remote_tsap=dst_tsap,
            )

            # Setup Communication
            ref = self._next_ref()
            setup_req = setup_comm.encode_request(
                pdu_ref=ref,
                max_amq_calling=1,
                max_amq_called=1,
                pdu_length=480,
            )
            setup_ack = self._exchange(
                tpkt.encode(cotp.encode_dt(setup_req)))
            s7_ack, _ = cotp.decode_dt(tpkt.decode(setup_ack))
            hdr = s7header.decode(s7_ack)
            if hdr.msg_type != s7header.S7_TYPE_ACK_DATA:
                raise S7ClientError(
                    f"Setup Comm rejected: msg_type=0x{hdr.msg_type:02X}")
            _, param, _ = s7header.split(s7_ack)
            negotiated = setup_comm.decode_param(param)
            self._max_pdu = negotiated.pdu_length
            self._session.on_setup_comm(
                pdu_size=negotiated.pdu_length,
                max_amq_calling=negotiated.max_amq_calling,
                max_amq_called=negotiated.max_amq_called,
            )

        except Exception:
            self._close_socket()
            raise

    def disconnect(self) -> None:
        """Close the connection."""
        self._close_socket()

    def read_var(self, items: List[Tuple]) -> List[Optional[bytes]]:
        """
        Read variables from the remote PLC.

        Args:
            items: list of address tuples:
                (transport_size, length, db_number, area, byte_offset, bit_offset)

        Returns:
            list of bytes objects (one per item), or None for failed items.
        """
        if not self._sock:
            raise S7ClientError("Not connected")

        ref = self._next_ref()
        req = read_var.encode_request(pdu_ref=ref, items=items)
        s7_ack = self._exchange_s7_job(
            tpkt.encode(cotp.encode_dt(req)), ref, "read_var")

        hdr = s7header.decode(s7_ack)
        if hdr.msg_type != s7header.S7_TYPE_ACK_DATA:
            raise S7ClientError(
                f"Read Var failed: msg_type=0x{hdr.msg_type:02X}")

        _, _, data = s7header.split(s7_ack)
        return _parse_read_response(data, len(items))

    def write_var(self, items_with_data: List[Tuple]) -> List[int]:
        """
        Write variables to the remote PLC.

        Args:
            items_with_data: list of (address_tuple, data_bytes) pairs.
                Each address_tuple is:
                (transport_size, length, db_number, area, byte_offset, bit_offset)

        Returns:
            list of return codes (0xFF = success) per item.
        """
        if not self._sock:
            raise S7ClientError("Not connected")

        ref = self._next_ref()
        req = write_var.encode_request(
            pdu_ref=ref, items_with_data=items_with_data)
        s7_ack = self._exchange_s7_job(
            tpkt.encode(cotp.encode_dt(req)), ref, "write_var")

        hdr = s7header.decode(s7_ack)
        if hdr.msg_type != s7header.S7_TYPE_ACK_DATA:
            raise S7ClientError(
                f"Write Var failed: msg_type=0x{hdr.msg_type:02X}")

        _, _, data = s7header.split(s7_ack)
        return list(data)

    def read_szl(self, szl_id: int, szl_index: int = 0x0000) -> "SzlResult":
        """
        Read an SZL (System Status List) entry from the remote PLC.

        Args:
            szl_id: SZL identifier (e.g. 0x0011 for module identification,
                    0x00A0 for diagnostic buffer).
            szl_index: SZL sub-index (default 0x0000 = all).

        Returns:
            SzlResult with szl_id, szl_index, lenthdr, records (list of bytes).

        Raises:
            S7ClientError on protocol or connection errors.
        """
        if not self._sock:
            raise S7ClientError("Not connected")

        ref = self._next_ref()
        req = read_szl.encode_request(
            pdu_ref=ref, szl_id=szl_id, szl_index=szl_index)
        s7_ack = self._exchange_s7_job(
            tpkt.encode(cotp.encode_dt(req)), ref, "read_szl")

        hdr = s7header.decode(s7_ack)
        if hdr.msg_type != s7header.S7_TYPE_ACK_DATA:
            raise S7ClientError(
                f"Read SZL failed: msg_type=0x{hdr.msg_type:02X}")

        _, param, data = s7header.split(s7_ack)

        # Check the userdata sub-header for errors.
        sub = userdata.decode(param)
        if sub.error_code != 0:
            raise S7ClientError(
                f"Read SZL error: 0x{sub.error_code:04X} "
                f"(SZL 0x{szl_id:04X} index 0x{szl_index:04X})")

        return _parse_szl_response(data, szl_id, szl_index)

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _next_ref(self) -> int:
        self._pdu_ref = (self._pdu_ref + 1) & 0xFFFF
        return self._pdu_ref

    def _exchange(self, frame: bytes) -> bytes:
        """Send a TPKT frame, receive one back."""
        with self._lock:
            self._sock.sendall(frame)
            return self._recv_one_frame()

    def _exchange_s7_job(self, frame: bytes, pdu_ref: int,
                         operation: str) -> bytes:
        """Send one ready-state S7 JOB and complete its ACK correlation."""
        self._require_ready()
        with self._lock:
            job = self._session.register_outstanding_job(
                pdu_ref=pdu_ref,
                operation=operation,
                expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
                direction="client_outbound",
            )
            if isinstance(job, ProtocolResult):
                raise S7ClientError(job.message)

            try:
                self._sock.sendall(frame)
                ack_frame = self._recv_one_frame()
                s7_ack, _ = cotp.decode_dt(tpkt.decode(ack_frame))
                hdr = s7header.decode(s7_ack)
                completed = self._session.complete_outstanding_job(hdr)
                if isinstance(completed, ProtocolResult):
                    raise S7ClientError(completed.message)
                return s7_ack
            except Exception:
                self._session.outstanding_jobs.pop(pdu_ref, None)
                raise

    def _require_ready(self) -> None:
        if not self._sock:
            raise S7ClientError("Not connected")
        if not self._session.is_ready:
            raise S7ClientError("Setup Communication not complete")

    def _recv_one_frame(self) -> bytes:
        header = self._recv_exact(tpkt.TPKT_HEADER_SIZE)
        total = tpkt.parse_header(header)
        body = self._recv_exact(total - tpkt.TPKT_HEADER_SIZE)
        return header + body

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise S7ClientError("Connection closed during recv")
            buf.extend(chunk)
        return bytes(buf)

    def _close_socket(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._session = S7Session(connection_role=CONNECTION_ROLE_CLIENT)


class SzlResult:
    """Result of a Read SZL request."""
    __slots__ = ("szl_id", "szl_index", "lenthdr", "records")

    def __init__(self, szl_id: int, szl_index: int,
                 lenthdr: int, records: List[bytes]):
        self.szl_id = szl_id
        self.szl_index = szl_index
        self.lenthdr = lenthdr
        self.records = records

    def __repr__(self) -> str:
        return (f"SzlResult(szl_id=0x{self.szl_id:04X}, "
                f"szl_index=0x{self.szl_index:04X}, "
                f"lenthdr={self.lenthdr}, "
                f"records={len(self.records)})")


def _parse_szl_response(data: bytes, szl_id: int,
                        szl_index: int) -> SzlResult:
    """Parse the data section of a Read SZL response.

    Data section layout:
        byte 0:   return code (0xFF = success)
        byte 1:   transport size (0x09 = octet string)
        bytes 2-3: payload length (BE)
        bytes 4+:  payload:
            bytes 0-1: SZL_ID (BE)
            bytes 2-3: SZL_INDEX (BE)
            bytes 4-5: LENTHDR — record length (BE)
            bytes 6-7: N_DR — number of records (BE)
            bytes 8+:  N_DR records, each LENTHDR bytes
    """
    if len(data) < 4:
        raise S7ClientError("SZL response data section too short")

    rc = data[0]
    if rc != 0xFF:
        raise S7ClientError(
            f"SZL response return code: 0x{rc:02X}")

    payload_len = struct.unpack_from(">H", data, 2)[0]
    payload = data[4:4 + payload_len]

    if len(payload) < 8:
        # Empty response (N_DR = 0, no records)
        return SzlResult(szl_id=szl_id, szl_index=szl_index,
                         lenthdr=0, records=[])

    resp_id, resp_index, lenthdr, n_dr = struct.unpack_from(
        ">HHHH", payload, 0)

    records = []
    offset = 8
    for _ in range(n_dr):
        if offset + lenthdr > len(payload):
            break
        records.append(bytes(payload[offset:offset + lenthdr]))
        offset += lenthdr

    return SzlResult(szl_id=resp_id, szl_index=resp_index,
                     lenthdr=lenthdr, records=records)


def _parse_read_response(data: bytes, num_items: int) -> List[Optional[bytes]]:
    """Parse the data portion of a Read Var response.

    Each item in the response:
        byte 0:   return code (0xFF = success)
        byte 1:   transport size
        bytes 2-3: length in bits (BE)
        bytes 4+:  payload
    Followed by a pad byte to align to 2-byte boundary.
    """
    results = []
    pos = 0
    for _ in range(num_items):
        if pos >= len(data):
            results.append(None)
            continue

        rc = data[pos]
        if rc != address.RC_SUCCESS:
            results.append(None)
            pos += 4  # skip header even on error
            continue

        ts = data[pos + 1]
        length_bits = struct.unpack_from(">H", data, pos + 2)[0]

        # Transport size 4 = BYTE → length is in bits, data is length_bits/8
        # Transport size 3 = BIT → length is in bits, data is 1 byte
        if ts == 0x04:  # BYTE transport
            n_bytes = length_bits // 8
        else:
            n_bytes = (length_bits + 7) // 8

        payload = data[pos + 4:pos + 4 + n_bytes]
        results.append(bytes(payload))

        # Advance past header + payload + optional pad byte
        pos += 4 + n_bytes
        if n_bytes % 2 == 1 and pos < len(data):
            pos += 1  # pad to 16-bit boundary

    return results
