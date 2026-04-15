# -*- coding: utf-8 -*-
#
# quacks7.modbus.master — synchronous Modbus TCP/RTU master.
#
# Wraps pymodbus's sync ModbusTcpClient / ModbusSerialClient and drives
# polls at the safe point between runCycle() calls. Each poll:
#
#   1. Reads one mapped range from the remote slave (blocking call, caps
#      at `timeout_ms`).
#   2. Packs the returned registers into bytes (holding/input: 16-bit BE;
#      coils/discretes: 1-bit LSB-first).
#   3. Writes the bytes into the configured QuackS7 memory area via
#      `AwlMemory.store`.
#
# Errors during a poll do NOT raise up to the scan loop — they are logged
# and the next poll retries. The contract: a bad Modbus link must never
# crash the PLC. (Same pattern as DP slave diagnostics.)
#
# Integration model (CONTRACT-0033):
#   * `ModbusMaster.poll_due(now_ms)` — True if any configured mapping
#     should fire this tick. Caller invokes it at the safe point.
#   * `ModbusMaster.poll(now_ms)` — drain all due polls, blocking per
#     mapping up to `timeout_ms`. Intended for the between-cycles slot.
#   * `ModbusMaster.close()` — shutdown + release socket / serial port.
#
# The master never owns the select loop. It just does blocking reads
# (bounded by timeout) at the safe point, like DP I/O.
#

from __future__ import annotations

import logging
import sys
import time
from typing import Optional

from awlsim.core.memory import (
    AwlMemoryObject_asBytes,
    make_AwlMemoryObject_fromBytes,
)
from awlsim.core.offset import make_AwlOffset

from quacks7.modbus.config import (
    ModbusArea,
    ModbusFunction,
    ModbusMasterMapping,
    ModbusRtuMasterConfig,
    ModbusTcpMasterConfig,
)


log = logging.getLogger("quacks7.modbus.master")


class ModbusMasterError(Exception):
    """Fatal startup error (bad config, library missing, etc.).

    Per-poll errors are logged and retried silently, NOT raised."""


# ----------------------------------------------------------------------------
# pymodbus client construction (lazy import to avoid a hard dep until used)
# ----------------------------------------------------------------------------


def _make_tcp_client(cfg: ModbusTcpMasterConfig):
    try:
        from pymodbus.client import ModbusTcpClient
    except ImportError as e:
        raise ModbusMasterError(
            "pymodbus is not installed. pip install pymodbus") from e
    return ModbusTcpClient(
        host=cfg.host,
        port=cfg.port,
        timeout=cfg.timeout_ms / 1000.0,
    )


def _make_rtu_client(cfg: ModbusRtuMasterConfig):
    try:
        from pymodbus.client import ModbusSerialClient
    except ImportError as e:
        raise ModbusMasterError(
            "pymodbus is not installed. pip install pymodbus") from e
    return ModbusSerialClient(
        port=cfg.port,
        baudrate=cfg.baudrate,
        parity=cfg.parity,
        stopbits=cfg.stopbits,
        bytesize=cfg.bytesize,
        timeout=cfg.timeout_ms / 1000.0,
    )


# ----------------------------------------------------------------------------
# Packing helpers
# ----------------------------------------------------------------------------


def _pack_registers(values: list[int], width_bits: int = 16) -> bytes:
    """Pack a list of 16-bit registers to big-endian bytes (standard
    Modbus wire order)."""
    buf = bytearray()
    for v in values:
        v &= 0xFFFF
        buf.append((v >> 8) & 0xFF)
        buf.append(v & 0xFF)
    return bytes(buf)


def _unpack_registers(data: bytes) -> list[int]:
    """Inverse of _pack_registers."""
    out = []
    for i in range(0, len(data), 2):
        if i + 1 < len(data):
            out.append((data[i] << 8) | data[i + 1])
        else:
            out.append(data[i] << 8)
    return out


def _pack_bits(values: list[bool]) -> bytes:
    """Pack a list of bool coils LSB-first into bytes. Modbus spec §6.1:
    byte 0 bit 0 = coil[0], byte 0 bit 7 = coil[7], byte 1 bit 0 =
    coil[8], ..."""
    n = len(values)
    n_bytes = (n + 7) // 8
    out = bytearray(n_bytes)
    for i, v in enumerate(values):
        if v:
            out[i >> 3] |= (1 << (i & 7))
    return bytes(out)


def _unpack_bits(data: bytes, count: int) -> list[bool]:
    out = []
    for i in range(count):
        byte = data[i >> 3] if (i >> 3) < len(data) else 0
        out.append(bool(byte & (1 << (i & 7))))
    return out


# ----------------------------------------------------------------------------
# Memory resolve (mirrors coreserver/memarea.py pattern)
# ----------------------------------------------------------------------------


def _resolve_memory(cpu, mapping: ModbusMasterMapping):
    """Map a mapping.area to a live AwlMemory. Returns ``None`` if the
    area isn't available on ``cpu`` (logged and treated as poll failure).
    """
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
# Master
# ----------------------------------------------------------------------------


class ModbusMaster(object):
    """One Modbus master link: one pymodbus client plus N register
    mappings with independent poll intervals.

    The master is designed to be driven from the same safe point the
    DP I/O drain runs at (between runCycle() calls). It is NOT a select
    participant — its reads block up to `timeout_ms` per mapping. That's
    fine at the safe point; it is not fine inside the scan.
    """

    def __init__(self, config, cpu, *, client=None, clock=time.monotonic):
        self.config = config
        self.cpu = cpu
        self._clock = clock
        self._last_poll_ms = {}   # mapping index -> last poll monotonic ms
        self._connected = False

        if client is not None:
            self._client = client
        elif isinstance(config, ModbusTcpMasterConfig):
            self._client = _make_tcp_client(config)
        elif isinstance(config, ModbusRtuMasterConfig):
            self._client = _make_rtu_client(config)
        else:
            raise ModbusMasterError(
                f"unknown master config type {type(config).__name__}")

    # -- lifecycle -----------------------------------------------------

    def connect(self) -> bool:
        """Attempt to open the transport. Safe to call repeatedly."""
        if self._connected:
            return True
        ok = bool(self._client.connect())
        self._connected = ok
        if not ok:
            log.warning("modbus master %r: connect failed", self.config.name)
        return ok

    def close(self) -> None:
        try:
            self._client.close()
        except Exception as e:  # pragma: no cover — defensive
            log.debug("modbus master %r close: %s", self.config.name, e)
        self._connected = False

    # -- poll scheduling -----------------------------------------------

    def _now_ms(self) -> float:
        return self._clock() * 1000.0

    def poll_due(self, now_ms: Optional[float] = None) -> bool:
        """True if at least one mapping is due."""
        if now_ms is None:
            now_ms = self._now_ms()
        interval = self.config.poll_interval_ms
        for i in range(len(self.config.mappings)):
            last = self._last_poll_ms.get(i)
            if last is None or (now_ms - last) >= interval:
                return True
        return False

    def poll(self, now_ms: Optional[float] = None) -> int:
        """Drain all due mappings. Returns the number that fired.

        Errors are logged and do NOT raise — next tick retries."""
        if now_ms is None:
            now_ms = self._now_ms()

        if not self._connected:
            if not self.connect():
                return 0

        fired = 0
        for i, m in enumerate(self.config.mappings):
            last = self._last_poll_ms.get(i)
            if last is not None and (now_ms - last) < self.config.poll_interval_ms:
                continue
            try:
                self._do_one(m)
                fired += 1
            except Exception as e:
                log.warning(
                    "modbus master %r mapping[%d] %s failed: %s",
                    self.config.name, i, m.function.value, e)
                # Transport-level failures: re-connect on next tick.
                self._connected = False
            finally:
                self._last_poll_ms[i] = now_ms
        return fired

    # -- single mapping execution --------------------------------------

    def _do_one(self, m: ModbusMasterMapping) -> None:
        fn = m.function
        unit = self.config.unit_id

        if fn == ModbusFunction.READ_HOLDING:
            rsp = self._client.read_holding_registers(
                address=m.modbus_address, count=m.count, device_id=unit)
            self._expect_no_error(rsp, fn)
            self._write_registers_to_memory(m, rsp.registers)
            return

        if fn == ModbusFunction.READ_INPUT:
            rsp = self._client.read_input_registers(
                address=m.modbus_address, count=m.count, device_id=unit)
            self._expect_no_error(rsp, fn)
            self._write_registers_to_memory(m, rsp.registers)
            return

        if fn == ModbusFunction.READ_COILS:
            rsp = self._client.read_coils(
                address=m.modbus_address, count=m.count, device_id=unit)
            self._expect_no_error(rsp, fn)
            self._write_bits_to_memory(m, rsp.bits[:m.count])
            return

        if fn == ModbusFunction.READ_DISCRETE:
            rsp = self._client.read_discrete_inputs(
                address=m.modbus_address, count=m.count, device_id=unit)
            self._expect_no_error(rsp, fn)
            self._write_bits_to_memory(m, rsp.bits[:m.count])
            return

        if fn == ModbusFunction.WRITE_HOLDING:
            regs = self._read_registers_from_memory(m)
            if m.count == 1:
                rsp = self._client.write_register(
                    address=m.modbus_address, value=regs[0], device_id=unit)
            else:
                rsp = self._client.write_registers(
                    address=m.modbus_address, values=regs, device_id=unit)
            self._expect_no_error(rsp, fn)
            return

        if fn == ModbusFunction.WRITE_COILS:
            bits = self._read_bits_from_memory(m)
            if m.count == 1:
                rsp = self._client.write_coil(
                    address=m.modbus_address, value=bits[0], device_id=unit)
            else:
                rsp = self._client.write_coils(
                    address=m.modbus_address, values=bits, device_id=unit)
            self._expect_no_error(rsp, fn)
            return

        raise ModbusMasterError(f"unsupported function: {fn}")

    @staticmethod
    def _expect_no_error(rsp, fn: ModbusFunction) -> None:
        # pymodbus returns an ExceptionResponse or raises; isError() is
        # the documented check.
        is_err = getattr(rsp, "isError", None)
        if callable(is_err) and is_err():
            code = getattr(rsp, "exception_code", None)
            raise ModbusMasterError(
                f"{fn.value}: slave responded with exception code {code}")

    # -- memory write (master read path) -------------------------------

    def _write_registers_to_memory(
            self, m: ModbusMasterMapping, registers: list) -> None:
        memory = _resolve_memory(self.cpu, m)
        if memory is None:
            raise ModbusMasterError(
                f"area {m.area.value} not available on CPU"
                + (f" DB{m.db_number}" if m.db_number is not None else ""))
        payload = _pack_registers(list(registers))
        width_bits = len(payload) * 8
        if width_bits == 0:
            return
        offset = make_AwlOffset(m.byte_offset, 0)
        mem_obj = make_AwlMemoryObject_fromBytes(payload, width_bits)
        memory.store(offset, mem_obj)

    def _write_bits_to_memory(
            self, m: ModbusMasterMapping, bits: list) -> None:
        memory = _resolve_memory(self.cpu, m)
        if memory is None:
            raise ModbusMasterError(
                f"area {m.area.value} not available on CPU"
                + (f" DB{m.db_number}" if m.db_number is not None else ""))
        payload = _pack_bits([bool(b) for b in bits])
        if not payload:
            return
        width_bits = len(payload) * 8
        offset = make_AwlOffset(m.byte_offset, 0)
        mem_obj = make_AwlMemoryObject_fromBytes(payload, width_bits)
        memory.store(offset, mem_obj)

    # -- memory read (master write path) -------------------------------

    def _read_registers_from_memory(
            self, m: ModbusMasterMapping) -> list[int]:
        memory = _resolve_memory(self.cpu, m)
        if memory is None:
            raise ModbusMasterError(
                f"area {m.area.value} not available on CPU")
        n_bytes = m.count * 2
        offset = make_AwlOffset(m.byte_offset, 0)
        mem_obj = memory.fetch(offset, n_bytes * 8)
        return _unpack_registers(AwlMemoryObject_asBytes(mem_obj))

    def _read_bits_from_memory(
            self, m: ModbusMasterMapping) -> list[bool]:
        memory = _resolve_memory(self.cpu, m)
        if memory is None:
            raise ModbusMasterError(
                f"area {m.area.value} not available on CPU")
        n_bytes = (m.count + 7) // 8
        offset = make_AwlOffset(m.byte_offset, 0)
        mem_obj = memory.fetch(offset, n_bytes * 8)
        return _unpack_bits(AwlMemoryObject_asBytes(mem_obj), m.count)
