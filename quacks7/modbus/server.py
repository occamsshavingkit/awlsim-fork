# -*- coding: utf-8 -*-
#
# quacks7.modbus.server — select-based Modbus TCP server.
#
# Follows the same pattern as quacks7/s7comm/server.py:
#   * .listen(host, port) binds the listen socket.
#   * .fds() returns sockets the outer select should watch.
#   * .handle_readable(ready) drains any FDs the outer select reports.
#   * .poll(timeout) runs one select+dispatch for standalone use.
#
# Single-threaded, no asyncio (CONTRACT-0033). pymodbus 3.x servers are
# asyncio-based so we DO NOT use them; instead we parse the MBAP header
# ourselves and reuse pymodbus's synchronous PDU codec
# (``pymodbus.pdu.DecodePDU``) for Request bodies and the request/
# response classes for encoding.
#
# Register map: each FC-03/04/01/02/06/16/05/15 request is resolved to a
# contiguous QuackS7 byte span via the server-side register_map. Reads
# call ``AwlMemory.fetch``, writes call ``AwlMemory.store``, same path as
# the S7comm Read Var / Write Var handlers. Out-of-range addresses are
# answered with Modbus exception code 0x02 (Illegal Data Address).
# Attempts to write a RO mapping are answered with 0x04 (Slave Device
# Failure) — real PLCs use 0x01 (Illegal Function) for an RO register,
# but 0x04 is friendlier because it tells the client to stop retrying.
#

from __future__ import annotations

import logging
import socket
import select as select_mod
import struct
from typing import Optional

from awlsim.core.memory import (
    AwlMemoryObject_asBytes,
    make_AwlMemoryObject_fromBytes,
)
from awlsim.core.offset import make_AwlOffset

from quacks7.modbus.config import (
    ModbusArea,
    ModbusRegisterMap,
    ModbusServerConfig,
    ModbusServerMapping,
)


log = logging.getLogger("quacks7.modbus.server")

DEFAULT_BACKLOG = 5
DEFAULT_PORT = 5020
MBAP_HEADER_SIZE = 7
MAX_PDU_SIZE = 253
MAX_ADU_SIZE = MBAP_HEADER_SIZE + MAX_PDU_SIZE
MAX_BUFFER = 4 * MAX_ADU_SIZE


# Modbus exception codes
EXC_ILLEGAL_FUNCTION = 0x01
EXC_ILLEGAL_DATA_ADDRESS = 0x02
EXC_ILLEGAL_DATA_VALUE = 0x03
EXC_SLAVE_DEVICE_FAILURE = 0x04


# Function codes we implement
FC_READ_COILS = 0x01
FC_READ_DISCRETE_INPUTS = 0x02
FC_READ_HOLDING_REGISTERS = 0x03
FC_READ_INPUT_REGISTERS = 0x04
FC_WRITE_SINGLE_COIL = 0x05
FC_WRITE_SINGLE_REGISTER = 0x06
FC_WRITE_MULTIPLE_COILS = 0x0F
FC_WRITE_MULTIPLE_REGISTERS = 0x10


class ModbusServerError(Exception):
    """Startup / configuration failure."""


class _Connection(object):
    __slots__ = ("sock", "fileno", "peer", "buffer")

    def __init__(self, sock, peer):
        self.sock = sock
        self.fileno = sock.fileno()
        self.peer = peer
        self.buffer = bytearray()


# ----------------------------------------------------------------------------
# Memory resolve
# ----------------------------------------------------------------------------


def _resolve_memory(cpu, mapping: ModbusServerMapping):
    area = mapping.area
    if area == ModbusArea.M:
        return getattr(cpu, "flags", None)
    if area == ModbusArea.I:
        return getattr(cpu, "inputs", None)
    if area == ModbusArea.Q:
        return getattr(cpu, "outputs", None)
    if area == ModbusArea.DB:
        getter = getattr(cpu, "getDB", None)
        if getter is None:
            return None
        db = getter(mapping.db_number)
        if db is None:
            return None
        inst = getattr(db, "structInstance", None)
        return getattr(inst, "memory", None) if inst is not None else None
    return None


# ----------------------------------------------------------------------------
# Server
# ----------------------------------------------------------------------------


class ModbusTcpServer(object):
    """Select-based Modbus TCP server.

    Designed to plug into the outer awlsim-server select loop via
    :meth:`fds` / :meth:`processEvents` (same hooks as
    :class:`quacks7.s7comm.server.S7commServer`). Standalone use via
    :meth:`poll` / :meth:`serve_forever`.
    """

    def __init__(self, config: ModbusServerConfig, cpu):
        self.config = config
        self.cpu = cpu
        self.listen_sock = None
        self.listen_addr = None
        self._connections = {}   # fileno -> _Connection

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def listen(self,
               host: Optional[str] = None,
               port: Optional[int] = None,
               backlog: int = DEFAULT_BACKLOG):
        if self.listen_sock is not None:
            raise ModbusServerError(
                "Already listening on %r" % (self.listen_addr,))
        bind_host = host if host is not None else self.config.bind_address
        bind_port = port if port is not None else self.config.bind_port
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setblocking(False)
            sock.bind((bind_host, bind_port))
            sock.listen(backlog)
        except OSError as e:
            sock.close()
            raise ModbusServerError(
                "Modbus TCP listen %s:%d failed: %s"
                % (bind_host, bind_port, e))
        self.listen_sock = sock
        self.listen_addr = sock.getsockname()
        return self.listen_addr

    def close(self):
        for conn in list(self._connections.values()):
            self._drop(conn)
        if self.listen_sock is not None:
            try:
                self.listen_sock.close()
            except OSError:
                pass
            self.listen_sock = None

    # ------------------------------------------------------------------
    # Embedded-mode hooks
    # ------------------------------------------------------------------

    def fds(self):
        """Return every socket we want the outer select to watch."""
        out = []
        if self.listen_sock is not None:
            out.append(self.listen_sock)
        for conn in self._connections.values():
            out.append(conn.sock)
        return out

    def handle_readable(self, ready_sockets):
        """Outer select found these readable. Dispatch them."""
        for sock in ready_sockets:
            if sock is self.listen_sock:
                self._accept()
                continue
            fileno = sock.fileno()
            if fileno < 0:
                continue
            conn = self._connections.get(fileno)
            if conn is None:
                continue
            self._drain(conn)

    # Alias to match the naming S7commServer uses in some places.
    processEvents = handle_readable

    # ------------------------------------------------------------------
    # Standalone loop
    # ------------------------------------------------------------------

    def poll(self, timeout: float = 0.0) -> int:
        rlist = self.fds()
        if not rlist:
            return 0
        ready, _, _ = select_mod.select(rlist, [], [], timeout)
        if not ready:
            return 0
        self.handle_readable(ready)
        return len(ready)

    def serve_forever(self, shutdown_predicate=None, tick: float = 0.1):
        while shutdown_predicate is None or not shutdown_predicate():
            self.poll(timeout=tick)

    # ------------------------------------------------------------------
    # Internal connection management
    # ------------------------------------------------------------------

    def _accept(self):
        try:
            sock, peer = self.listen_sock.accept()
        except OSError:
            return
        if len(self._connections) >= self.config.max_connections:
            try:
                sock.close()
            except OSError:
                pass
            return
        sock.setblocking(False)
        conn = _Connection(sock, peer)
        self._connections[conn.fileno] = conn

    def _drop(self, conn):
        self._connections.pop(conn.fileno, None)
        try:
            conn.sock.close()
        except OSError:
            pass

    def _drain(self, conn):
        try:
            chunk = conn.sock.recv(4096)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._drop(conn)
            return
        if not chunk:
            self._drop(conn)
            return
        conn.buffer.extend(chunk)
        if len(conn.buffer) > MAX_BUFFER:
            self._drop(conn)
            return

        try:
            while True:
                frame = self._peel_frame(conn.buffer)
                if frame is None:
                    break
                tid, pid, unit, pdu = frame
                response_pdu = self._handle_pdu(unit, pdu)
                if response_pdu is not None:
                    mbap = struct.pack(">HHHB", tid, pid,
                                       len(response_pdu) + 1, unit)
                    conn.sock.sendall(mbap + response_pdu)
        except _ProtocolError as e:
            log.debug("modbus server drop %r: %s", conn.peer, e)
            self._drop(conn)
        except OSError as e:
            log.debug("modbus server send failed %r: %s", conn.peer, e)
            self._drop(conn)

    @staticmethod
    def _peel_frame(buffer: bytearray):
        """Pull one MBAP+PDU frame off the buffer.

        Returns ``(tid, pid, unit, pdu_bytes)`` or ``None`` if the buffer
        doesn't hold a full frame yet. Raises ``_ProtocolError`` for
        clearly-malformed framing.
        """
        if len(buffer) < MBAP_HEADER_SIZE:
            return None
        tid, pid, length, unit = struct.unpack(">HHHB", buffer[:MBAP_HEADER_SIZE])
        if pid != 0:
            raise _ProtocolError(f"non-zero protocol id {pid}")
        if length < 2 or length > MAX_PDU_SIZE + 1:
            raise _ProtocolError(f"bad MBAP length {length}")
        total = MBAP_HEADER_SIZE + (length - 1)
        if len(buffer) < total:
            return None
        pdu = bytes(buffer[MBAP_HEADER_SIZE:total])
        del buffer[:total]
        return tid, pid, unit, pdu

    # ------------------------------------------------------------------
    # PDU dispatch
    # ------------------------------------------------------------------

    def _handle_pdu(self, unit: int, pdu: bytes) -> bytes:
        if not pdu:
            return b""
        if unit != self.config.unit_id and unit != 0:
            return _exception(pdu[0], EXC_SLAVE_DEVICE_FAILURE)

        fc = pdu[0]
        try:
            if fc == FC_READ_HOLDING_REGISTERS:
                return self._fc_read_registers(
                    pdu, self.config.register_map.holding, "holding")
            if fc == FC_READ_INPUT_REGISTERS:
                return self._fc_read_registers(
                    pdu, self.config.register_map.input_registers,
                    "input_register")
            if fc == FC_READ_COILS:
                return self._fc_read_bits(
                    pdu, self.config.register_map.coils, "coil")
            if fc == FC_READ_DISCRETE_INPUTS:
                return self._fc_read_bits(
                    pdu, self.config.register_map.discretes, "discrete")
            if fc == FC_WRITE_SINGLE_REGISTER:
                return self._fc_write_single_register(pdu)
            if fc == FC_WRITE_MULTIPLE_REGISTERS:
                return self._fc_write_multiple_registers(pdu)
            if fc == FC_WRITE_SINGLE_COIL:
                return self._fc_write_single_coil(pdu)
            if fc == FC_WRITE_MULTIPLE_COILS:
                return self._fc_write_multiple_coils(pdu)
            return _exception(fc, EXC_ILLEGAL_FUNCTION)
        except _AddressError:
            return _exception(fc, EXC_ILLEGAL_DATA_ADDRESS)
        except _ValueError:
            return _exception(fc, EXC_ILLEGAL_DATA_VALUE)
        except _FailureError:
            return _exception(fc, EXC_SLAVE_DEVICE_FAILURE)
        except _ProtocolError:
            # Malformed body — drop the connection, peel_frame already
            # caught truly malformed MBAP.
            raise
        except Exception as e:   # pragma: no cover — defensive
            log.exception("modbus dispatch: fc=0x%02X: %s", fc, e)
            return _exception(fc, EXC_SLAVE_DEVICE_FAILURE)

    # ------------------------------------------------------------------
    # Per-FC handlers
    # ------------------------------------------------------------------

    def _fc_read_registers(
            self, pdu: bytes, mappings, kind: str) -> bytes:
        if len(pdu) != 5:
            raise _ProtocolError("short read-registers PDU")
        fc, address, count = struct.unpack(">BHH", pdu)
        if count < 1 or count > 125:
            raise _ValueError("count out of range")
        mapping, reg_offset_into_mapping = _find_register_mapping(
            mappings, address, count)
        memory = _resolve_memory(self.cpu, mapping)
        if memory is None:
            raise _FailureError(f"area {mapping.area.value} unavailable")
        start_byte = mapping.byte_offset + reg_offset_into_mapping * 2
        n_bytes = count * 2
        mem_obj = memory.fetch(make_AwlOffset(start_byte, 0), n_bytes * 8)
        data = bytes(AwlMemoryObject_asBytes(mem_obj))
        return bytes([fc, n_bytes]) + data

    def _fc_read_bits(self, pdu: bytes, mappings, kind: str) -> bytes:
        if len(pdu) != 5:
            raise _ProtocolError("short read-bits PDU")
        fc, address, count = struct.unpack(">BHH", pdu)
        if count < 1 or count > 2000:
            raise _ValueError("count out of range")
        mapping, bit_offset_into_mapping = _find_bit_mapping(
            mappings, address, count)
        memory = _resolve_memory(self.cpu, mapping)
        if memory is None:
            raise _FailureError(f"area {mapping.area.value} unavailable")
        # Build output LSB-first from underlying bytes.
        n_out_bytes = (count + 7) // 8
        first_bit = mapping.byte_offset * 8 + bit_offset_into_mapping
        first_byte = first_bit // 8
        last_bit_exclusive = first_bit + count
        last_byte_exclusive = (last_bit_exclusive + 7) // 8
        n_src_bytes = last_byte_exclusive - first_byte
        src_mem = memory.fetch(make_AwlOffset(first_byte, 0), n_src_bytes * 8)
        src = bytes(AwlMemoryObject_asBytes(src_mem))
        out = bytearray(n_out_bytes)
        for i in range(count):
            abs_bit = first_bit - first_byte * 8 + i
            if src[abs_bit >> 3] & (1 << (abs_bit & 7)):
                out[i >> 3] |= (1 << (i & 7))
        return bytes([fc, n_out_bytes]) + bytes(out)

    def _fc_write_single_register(self, pdu: bytes) -> bytes:
        if len(pdu) != 5:
            raise _ProtocolError("short write-single-register PDU")
        fc, address, value = struct.unpack(">BHH", pdu)
        mapping, reg_offset = _find_register_mapping(
            self.config.register_map.holding, address, 1)
        if not mapping.writable:
            raise _FailureError("register is read-only")
        memory = _resolve_memory(self.cpu, mapping)
        if memory is None:
            raise _FailureError(f"area {mapping.area.value} unavailable")
        byte_off = mapping.byte_offset + reg_offset * 2
        mem_obj = make_AwlMemoryObject_fromBytes(
            bytes([(value >> 8) & 0xFF, value & 0xFF]), 16)
        memory.store(make_AwlOffset(byte_off, 0), mem_obj)
        # Echo of the request is the response.
        return pdu

    def _fc_write_multiple_registers(self, pdu: bytes) -> bytes:
        if len(pdu) < 6:
            raise _ProtocolError("short write-multiple-registers PDU")
        fc, address, count, byte_count = struct.unpack(">BHHB", pdu[:6])
        if count < 1 or count > 123:
            raise _ValueError("count out of range")
        if byte_count != count * 2 or len(pdu) != 6 + byte_count:
            raise _ProtocolError("write-multiple body length mismatch")
        data = pdu[6:]
        mapping, reg_offset = _find_register_mapping(
            self.config.register_map.holding, address, count)
        if not mapping.writable:
            raise _FailureError("register is read-only")
        memory = _resolve_memory(self.cpu, mapping)
        if memory is None:
            raise _FailureError(f"area {mapping.area.value} unavailable")
        byte_off = mapping.byte_offset + reg_offset * 2
        mem_obj = make_AwlMemoryObject_fromBytes(data, len(data) * 8)
        memory.store(make_AwlOffset(byte_off, 0), mem_obj)
        return struct.pack(">BHH", fc, address, count)

    def _fc_write_single_coil(self, pdu: bytes) -> bytes:
        if len(pdu) != 5:
            raise _ProtocolError("short write-single-coil PDU")
        fc, address, value = struct.unpack(">BHH", pdu)
        if value not in (0x0000, 0xFF00):
            raise _ValueError("single-coil value must be 0x0000 or 0xFF00")
        mapping, bit_offset = _find_bit_mapping(
            self.config.register_map.coils, address, 1)
        if not mapping.writable:
            raise _FailureError("coil is read-only")
        memory = _resolve_memory(self.cpu, mapping)
        if memory is None:
            raise _FailureError(f"area {mapping.area.value} unavailable")
        abs_bit = mapping.byte_offset * 8 + bit_offset
        byte_off = abs_bit // 8
        bit_in_byte = abs_bit & 7
        mem_obj = make_AwlMemoryObject_fromBytes(
            bytes([1 if value == 0xFF00 else 0]), 1)
        # AwlMemory.store expects bitOffset on the offset for 1-bit writes.
        memory.store(make_AwlOffset(byte_off, bit_in_byte), mem_obj)
        return pdu

    def _fc_write_multiple_coils(self, pdu: bytes) -> bytes:
        if len(pdu) < 6:
            raise _ProtocolError("short write-multiple-coils PDU")
        fc, address, count, byte_count = struct.unpack(">BHHB", pdu[:6])
        if count < 1 or count > 1968:
            raise _ValueError("count out of range")
        expected_bytes = (count + 7) // 8
        if byte_count != expected_bytes or len(pdu) != 6 + byte_count:
            raise _ProtocolError("write-multiple-coils body length mismatch")
        data = pdu[6:]
        mapping, bit_offset = _find_bit_mapping(
            self.config.register_map.coils, address, count)
        if not mapping.writable:
            raise _FailureError("coil is read-only")
        memory = _resolve_memory(self.cpu, mapping)
        if memory is None:
            raise _FailureError(f"area {mapping.area.value} unavailable")
        # Walk bits LSB-first from data and store them one at a time.
        for i in range(count):
            abs_bit = mapping.byte_offset * 8 + bit_offset + i
            byte_off = abs_bit // 8
            bit_in_byte = abs_bit & 7
            src_byte = data[i >> 3]
            bit_val = 1 if (src_byte & (1 << (i & 7))) else 0
            mem_obj = make_AwlMemoryObject_fromBytes(bytes([bit_val]), 1)
            memory.store(make_AwlOffset(byte_off, bit_in_byte), mem_obj)
        return struct.pack(">BHH", fc, address, count)


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------


class _ProtocolError(Exception):
    """Malformed PDU — drop the connection."""


class _AddressError(Exception):
    """Illegal Data Address — answer with exception code 0x02."""


class _ValueError(Exception):
    """Illegal Data Value — answer with exception code 0x03."""


class _FailureError(Exception):
    """Slave Device Failure — answer with exception code 0x04."""


def _exception(fc: int, code: int) -> bytes:
    """Build a Modbus exception PDU."""
    return bytes([fc | 0x80, code & 0xFF])


def _find_register_mapping(mappings, address: int, count: int
                           ) -> tuple[ModbusServerMapping, int]:
    for m in mappings:
        start = m.modbus_address
        end = start + m.count
        if address >= start and address + count <= end:
            return m, address - start
    raise _AddressError(f"register {address}..{address + count - 1} unmapped")


def _find_bit_mapping(mappings, address: int, count: int
                      ) -> tuple[ModbusServerMapping, int]:
    for m in mappings:
        start = m.modbus_address
        end = start + m.count
        if address >= start and address + count <= end:
            return m, address - start
    raise _AddressError(f"bit {address}..{address + count - 1} unmapped")
