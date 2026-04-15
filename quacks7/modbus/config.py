# -*- coding: utf-8 -*-
#
# quacks7.modbus.config — schema validation for the Modbus YAML sections.
#
# Two config groupings live under this module:
#
#   modbus_masters:     list of per-slave connection + poll specs
#   modbus_server:      optional TCP server with a register map into M/DB
#
# Validation rejects at load time:
#   * out-of-bounds addresses (M area, DB number, register ranges)
#   * overlapping ranges within a single direction (reads vs. writes
#     separately — a read range and a write range on the same M bytes is
#     fine, two read ranges touching the same byte is not)
#   * unsupported function codes / area kinds
#   * negative / zero counts
#
# Errors carry the field path plus a plain-English reason so the
# operator can find the offending line in quacks7.yaml.
#

from __future__ import annotations

from enum import Enum
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


# ============================================================================
# Enums
# ============================================================================


class ModbusArea(str, Enum):
    """Which QuackS7 memory area a Modbus mapping touches."""

    M = "M"            # flag (Merker) bytes  → M-area
    DB = "DB"          # data block bytes     → DB-area (db_number required)
    I = "I"            # input image bytes    → I-area (server-side only)
    Q = "Q"            # output image bytes   → Q-area (server-side only)


class ModbusFunction(str, Enum):
    """Master-side function code selector.

    Server exposes all four automatically from the register_map; masters
    pick one per mapping."""

    READ_HOLDING = "read_holding"      # FC 03
    READ_INPUT = "read_input"          # FC 04
    READ_COILS = "read_coils"          # FC 01
    READ_DISCRETE = "read_discrete"    # FC 02
    WRITE_HOLDING = "write_holding"    # FC 16 (multiple) / 06 (single)
    WRITE_COILS = "write_coils"        # FC 15 (multiple) / 05 (single)


# ============================================================================
# Shared range primitive
# ============================================================================


class _RangeSpec(BaseModel):
    """One contiguous Modbus register range mapped to a QuackS7 byte span.

    A Modbus 'holding register' is 16 bits — two QuackS7 bytes, big-endian.
    Coils / discrete inputs are one bit each.
    """

    model_config = ConfigDict(extra="forbid")

    # Modbus side
    modbus_address: int = Field(
        ge=0, le=0xFFFF,
        description="Zero-based Modbus address of the first register/coil.",
    )
    count: int = Field(
        ge=1, le=125,
        description=(
            "Number of registers (holding/input) or coils/discretes. "
            "125 is the hard PDU ceiling for a single read of holding/input."
        ),
    )

    # QuackS7 side
    area: ModbusArea
    db_number: Optional[int] = Field(
        default=None, ge=1, le=0xFFFF,
        description="DB number. Required when area == DB.",
    )
    byte_offset: int = Field(
        ge=0,
        description="Byte offset within the area / DB.",
    )

    @model_validator(mode="after")
    def _check_db_number(self):
        if self.area == ModbusArea.DB and self.db_number is None:
            raise ValueError(
                "area='DB' requires db_number")
        if self.area != ModbusArea.DB and self.db_number is not None:
            raise ValueError(
                f"db_number is only valid with area='DB', got area={self.area.value!r}")
        return self

    def byte_span(self, bits_per_element: int) -> tuple[int, int]:
        """Return (start_byte, end_byte_exclusive) this range covers.

        ``bits_per_element`` is 16 for holding/input registers, 1 for
        coils/discretes.
        """
        total_bits = self.count * bits_per_element
        total_bytes = (total_bits + 7) // 8
        return (self.byte_offset, self.byte_offset + total_bytes)


# ============================================================================
# Master
# ============================================================================


class ModbusMasterMapping(_RangeSpec):
    """One poll on a master: read N registers from ``modbus_address`` and
    dump them into QuackS7 memory at ``byte_offset``. ``function`` picks
    the FC.
    """

    model_config = ConfigDict(extra="forbid")

    function: ModbusFunction


class _ModbusMasterBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(
        description="Human-readable tag used in logs and error messages.")
    unit_id: int = Field(default=1, ge=0, le=247)
    poll_interval_ms: int = Field(
        default=1000, ge=10, le=600_000,
        description="Minimum interval between polls. Actual polls happen "
                    "at the safe point between runCycle() calls, so the "
                    "true rate is min(poll_interval, scan_period).")
    timeout_ms: int = Field(default=1000, ge=10, le=60_000)
    mappings: List[ModbusMasterMapping] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_mappings(self):
        _reject_overlaps(self.mappings, context=f"master {self.name!r}")
        return self


class ModbusTcpMasterConfig(_ModbusMasterBase):
    """TCP Modbus master."""

    kind: Literal["tcp"] = "tcp"
    host: str
    port: int = Field(default=502, ge=1, le=65_535)


class ModbusRtuMasterConfig(_ModbusMasterBase):
    """RTU (serial) Modbus master."""

    kind: Literal["rtu"] = "rtu"
    port: str = Field(
        description="Serial port path (/dev/ttyUSB0) or pyserial URL "
                    "(e.g. 'loop://', 'rfc2217://host:port').")
    baudrate: int = Field(default=19200, ge=300, le=921_600)
    parity: Literal["N", "E", "O"] = "N"
    stopbits: Literal[1, 2] = 1
    bytesize: Literal[7, 8] = 8


# ============================================================================
# Server
# ============================================================================


class ModbusServerMapping(_RangeSpec):
    """One contiguous Modbus range exposed by the TCP server and backed by
    QuackS7 memory. Which FC family the range serves is driven by
    ``kind``.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal["holding", "input_register", "coil", "discrete"] = "holding"
    writable: bool = Field(
        default=True,
        description="If False, the server rejects write attempts with "
                    "exception code 4 (slave device failure). "
                    "Ignored for input_register / discrete (always RO).")


class ModbusRegisterMap(BaseModel):
    """Server-side mapping: which Modbus regs/coils are served by which
    QuackS7 memory.
    """

    model_config = ConfigDict(extra="forbid")

    holding: List[ModbusServerMapping] = Field(default_factory=list)
    input_registers: List[ModbusServerMapping] = Field(default_factory=list)
    coils: List[ModbusServerMapping] = Field(default_factory=list)
    discretes: List[ModbusServerMapping] = Field(default_factory=list)

    @model_validator(mode="after")
    def _fix_kinds_and_check(self):
        # Enforce that each sub-list actually carries the right ``kind``.
        for m in self.holding:
            m.kind = "holding"
        for m in self.input_registers:
            m.kind = "input_register"
            m.writable = False
        for m in self.coils:
            m.kind = "coil"
        for m in self.discretes:
            m.kind = "discrete"
            m.writable = False

        _reject_modbus_overlap(self.holding, "holding registers")
        _reject_modbus_overlap(self.input_registers, "input registers")
        _reject_modbus_overlap(self.coils, "coils")
        _reject_modbus_overlap(self.discretes, "discrete inputs")
        _reject_overlaps(self.holding, context="server holding registers")
        _reject_overlaps(self.input_registers, context="server input registers")
        _reject_overlaps(self.coils, context="server coils")
        _reject_overlaps(self.discretes, context="server discrete inputs")
        return self


class ModbusServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    bind_address: str = "0.0.0.0"
    bind_port: int = Field(default=5020, ge=1, le=65_535)
    unit_id: int = Field(default=1, ge=0, le=247)
    max_connections: int = Field(default=8, ge=1, le=128)
    register_map: ModbusRegisterMap = Field(default_factory=ModbusRegisterMap)


# ============================================================================
# Top-level container
# ============================================================================


class ModbusConfig(BaseModel):
    """Top-level Modbus section. Slotted under ``modbus`` in quacks7.yaml."""

    model_config = ConfigDict(extra="forbid")

    masters: List[_ModbusMasterBase] = Field(default_factory=list)
    server: ModbusServerConfig = Field(default_factory=ModbusServerConfig)

    @model_validator(mode="before")
    @classmethod
    def _dispatch_master_kind(cls, values):
        """Pick TCP vs RTU master subclass based on ``kind``."""
        if not isinstance(values, dict):
            return values
        masters = values.get("masters")
        if masters is None:
            return values
        resolved = []
        for i, entry in enumerate(masters):
            if isinstance(entry, _ModbusMasterBase):
                resolved.append(entry)
                continue
            if not isinstance(entry, dict):
                raise ValueError(
                    f"masters[{i}] must be a mapping, got {type(entry).__name__}")
            kind = entry.get("kind", "tcp")
            if kind == "tcp":
                resolved.append(ModbusTcpMasterConfig.model_validate(entry))
            elif kind == "rtu":
                resolved.append(ModbusRtuMasterConfig.model_validate(entry))
            else:
                raise ValueError(
                    f"masters[{i}].kind must be 'tcp' or 'rtu', got {kind!r}")
        values["masters"] = resolved
        return values

    @model_validator(mode="after")
    def _check_master_names_unique(self):
        seen = set()
        for m in self.masters:
            if m.name in seen:
                raise ValueError(f"duplicate master name {m.name!r}")
            seen.add(m.name)
        return self


# ============================================================================
# Validation helpers
# ============================================================================


class ModbusConfigError(ValueError):
    """Raised for schema-level errors that aren't field-level (e.g. the
    overlap check spans two mappings)."""


def _reject_overlaps(mappings: list, context: str) -> None:
    """Overlaps on the QuackS7-memory side: two mappings touching the same
    byte in the same area (and same DB if DB) is rejected.

    Reads-vs-writes are checked together; a read range and a write range
    landing on the same M bytes is a real conflict because both the
    master and the PLC logic expect authoritative ownership.
    """
    bits_per = {
        "holding": 16,
        "input_register": 16,
        "coil": 1,
        "discrete": 1,
    }
    spans = []  # list of (area_key, start, end, label)
    for i, m in enumerate(mappings):
        kind = getattr(m, "kind", "holding")
        bpe = bits_per.get(kind, 16)
        fn = getattr(m, "function", None)
        if fn is not None:
            if fn in (ModbusFunction.READ_COILS,
                      ModbusFunction.READ_DISCRETE,
                      ModbusFunction.WRITE_COILS):
                bpe = 1
        start, end = m.byte_span(bpe)
        if m.area == ModbusArea.DB:
            key = (m.area.value, m.db_number)
        else:
            key = (m.area.value, None)
        label = f"[{i}] area={m.area.value}"
        if m.db_number is not None:
            label += f" db={m.db_number}"
        label += f" bytes={start}..{end - 1}"
        spans.append((key, start, end, label))

    # Sort within each key and check adjacency.
    by_key: dict = {}
    for key, start, end, label in spans:
        by_key.setdefault(key, []).append((start, end, label))
    for key, items in by_key.items():
        items.sort()
        for a, b in zip(items, items[1:]):
            if a[1] > b[0]:
                raise ModbusConfigError(
                    f"{context}: overlapping QuackS7 memory ranges in "
                    f"area={key[0]}"
                    + (f" DB{key[1]}" if key[1] is not None else "")
                    + f": {a[2]!r} overlaps {b[2]!r}")


def _reject_modbus_overlap(mappings: list, context: str) -> None:
    """Server-side check: two mappings claiming the same Modbus register
    address is ambiguous."""
    spans = []  # (start, end, label)
    for i, m in enumerate(mappings):
        spans.append(
            (m.modbus_address, m.modbus_address + m.count,
             f"[{i}] modbus[{m.modbus_address}..{m.modbus_address + m.count - 1}]"))
    spans.sort()
    for a, b in zip(spans, spans[1:]):
        if a[1] > b[0]:
            raise ModbusConfigError(
                f"Server {context} range conflict: {a[2]!r} overlaps {b[2]!r}")


def validate_modbus_config(raw: dict) -> ModbusConfig:
    """Validate a raw dict against ``ModbusConfig``. Re-raises as
    ``ModbusConfigError`` with field path, so callers can catch both
    pydantic ValidationError paths and the custom overlap path through
    one except clause.
    """
    from pydantic import ValidationError

    try:
        return ModbusConfig.model_validate(raw)
    except ValidationError as e:
        # Surface the first error with its field path.
        first = e.errors()[0]
        loc = ".".join(str(p) for p in first["loc"])
        raise ModbusConfigError(
            f"modbus config invalid at {loc!r}: {first['msg']}") from e
    except ModbusConfigError:
        raise
    except ValueError as e:
        raise ModbusConfigError(str(e)) from e
