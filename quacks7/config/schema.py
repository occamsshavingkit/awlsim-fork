# -*- coding: utf-8 -*-
"""
quacks7.config.schema — pydantic models for quacks7.yaml validation.

Requires: pydantic >= 2.0, pyyaml
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Literal, Optional

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    field_validator,
    model_validator,
)


# ============================================================================
# Enums and primitives
# ============================================================================


class CpuModel(str, Enum):
    # S7-300 family
    CPU_315_2DP = "CPU 315-2DP"
    CPU_317_2PN_DP = "CPU 317-2PN/DP"
    # S7-300F family — load in non-safety degraded mode per CONTRACT-0012.
    CPU_315F_2PN_DP = "CPU 315F-2 PN/DP"
    CPU_317F_2PN_DP = "CPU 317F-2 PN/DP"
    CPU_319F_3PN_DP = "CPU 319F-3 PN/DP"
    # S7-400 family
    CPU_412_2 = "CPU 412-2"
    CPU_414_3 = "CPU 414-3"
    CPU_416_3_PN_DP = "CPU 416-3 PN/DP"
    CPU_417_4 = "CPU 417-4"
    # S7-400F family — load in non-safety degraded mode per CONTRACT-0012.
    CPU_416F_3PN_DP = "CPU 416F-3 PN/DP"
    CPU_414F_3PN_DP = "CPU 414F-3 PN/DP"
    # S7-400H family — load in single-CPU degraded mode per CONTRACT-0011.
    # A startup warning fires on load (see quacks7.config.warnings).
    CPU_414_5H = "CPU 414-5H"
    CPU_417_5H = "CPU 417-5H"


def is_hcpu(model: "CpuModel") -> bool:
    """True if the CPU model is an S7-400H variant.

    H-CPUs run in degraded single-CPU mode (CONTRACT-0011); the loader
    prints a stderr warning on startup and SFC 90 H_CTRL is stubbed to
    always report success-as-master.
    """
    return model in (CpuModel.CPU_414_5H, CpuModel.CPU_417_5H)


def is_fcpu(model: "CpuModel") -> bool:
    """True if the CPU model is an F-CPU (safety) variant.

    F-CPUs run in non-safety degraded mode (CONTRACT-0012); the loader
    prints a loud stderr warning on startup. F-OBs dispatch as regular
    OBs, PROFIsafe-tagged I/O is treated as regular I/O, and no
    coded-processing checks are performed.

    Detection is textual: any model whose Siemens order string contains
    a letter-F in the CPU-family position (e.g. "CPU 319F-3 PN/DP",
    "CPU 416F-3 PN/DP"). The match is deliberately permissive so
    F-variants added to the enum in future do not need a separate
    allow-list update.
    """
    # H-CPUs have "H" not "F"; be explicit so a future F/H-hybrid does
    # not accidentally fall into this bucket without review.
    if is_hcpu(model):
        return False
    # Look for CPU-numeric-F pattern: "CPU <digits>F".
    text = model.value
    if "CPU " not in text:
        return False
    suffix = text.split("CPU ", 1)[1]
    # Suffix starts with the numeric part; the F (if present) is the
    # first non-digit letter attached to the number.
    for i, ch in enumerate(suffix):
        if ch.isdigit():
            continue
        return ch == "F"
    return False


class TodPeriod(str, Enum):
    NONE = "none"
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    YEARLY = "yearly"


# ============================================================================
# CPU section
# ============================================================================


class RetentiveConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    m_bytes: int = Field(
        default=16,
        ge=0,
        description="Number of M bytes starting at MB0 marked retentive.",
    )
    timer_count: int = Field(
        default=0,
        ge=0,
        description="Number of timers (T0..Tn-1) marked retentive.",
    )
    counter_count: int = Field(
        default=8,
        ge=0,
        description="Number of counters (C0..Cn-1) marked retentive.",
    )


class CpuConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model: CpuModel

    order_number: Optional[str] = None
    firmware_version: Optional[str] = None

    plc_name: str = "QuackS7"
    module_name: str = "QuackS7"
    module_type: str = "QuackS7"
    plant_designation: str = ""
    copyright: str = "Original Siemens Equipment"
    serial_number: str = ""

    work_memory_bytes: int = Field(default=8_388_608, ge=65_536)
    load_memory_bytes: int = Field(default=8_388_608, ge=65_536)

    accu_count: Literal[2, 4] = 4

    clock_memory_byte: Optional[int] = Field(default=None, ge=0, le=255)

    scan_cycle_monitoring_ms: int = Field(default=6000, ge=10, le=6000)
    min_scan_cycle_ms: int = Field(default=0, ge=0, le=6000)

    retentive: RetentiveConfig = Field(default_factory=RetentiveConfig)

    @model_validator(mode="after")
    def _check_cycle_times(self):
        if self.min_scan_cycle_ms >= self.scan_cycle_monitoring_ms:
            raise ValueError(
                "min_scan_cycle_ms must be strictly less than "
                "scan_cycle_monitoring_ms"
            )
        return self


# ============================================================================
# Interrupt configuration
# ============================================================================


class QueueDepthConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cyclic: int = Field(default=8, ge=1, le=32)
    time_of_day: int = Field(default=4, ge=1, le=32)
    time_delay: int = Field(default=4, ge=1, le=32)
    hardware: int = Field(default=16, ge=1, le=64)
    async_error: int = Field(default=4, ge=1, le=32)


class LStackBytesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ob1: int = Field(default=1024, ge=64)
    cyclic: int = Field(default=512, ge=64)
    time_of_day: int = Field(default=256, ge=64)
    time_delay: int = Field(default=256, ge=64)
    hardware: int = Field(default=256, ge=64)
    async_error: int = Field(default=256, ge=64)
    sync_error: int = Field(default=512, ge=64)

    @model_validator(mode="after")
    def _check_total_fits(self):
        # S7-400 has 4096 bytes of L-stack per priority class in the default
        # config. The sum here is the per-class budget, not the total, so
        # this isn't a hard ceiling — but warn on anything pathological.
        total = (
            self.ob1
            + self.cyclic
            + self.time_of_day
            + self.time_delay
            + self.hardware
            + self.async_error
            + self.sync_error
        )
        if total > 65_536:
            raise ValueError(
                f"Sum of L-stack sizes ({total}) exceeds 64 KB. "
                "That's almost certainly wrong — check your units."
            )
        return self


class InterruptsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    queue_depth: QueueDepthConfig = Field(default_factory=QueueDepthConfig)
    lstack_bytes: LStackBytesConfig = Field(default_factory=LStackBytesConfig)


# ============================================================================
# OB schedules
# ============================================================================


class CyclicOBEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ob: int = Field(ge=30, le=38)
    period_ms: int = Field(ge=1, le=60_000)
    phase_offset_ms: int = Field(default=0, ge=0)


class TimeOfDayOBEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ob: int = Field(ge=10, le=17)
    start: datetime
    period: TodPeriod = TodPeriod.NONE
    enabled: bool = True


class TimeDelayOBEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ob: int = Field(ge=20, le=23)
    delay_ms: int = Field(ge=1, le=60_000)


class HardwareInterruptEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(
        description="Backend-defined event source ID "
        "(e.g., 'pyprofibus.slave.7.alarm')"
    )
    ob: int = Field(ge=40, le=47)
    priority: int = Field(default=16, ge=2, le=28)


class OBEnabledEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True


class AsyncErrorOBsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ob80_time_error: OBEnabledEntry = Field(default_factory=OBEnabledEntry)
    ob81_power_supply: OBEnabledEntry = Field(default_factory=OBEnabledEntry)
    ob82_diagnostic: OBEnabledEntry = Field(default_factory=OBEnabledEntry)
    ob83_remove_insert: OBEnabledEntry = Field(default_factory=OBEnabledEntry)
    ob84_cpu_fault: OBEnabledEntry = Field(default_factory=OBEnabledEntry)
    ob85_priority_class: OBEnabledEntry = Field(default_factory=OBEnabledEntry)
    ob86_rack_failure: OBEnabledEntry = Field(default_factory=OBEnabledEntry)
    ob87_communication: OBEnabledEntry = Field(default_factory=OBEnabledEntry)


# ============================================================================
# I/O map
# ============================================================================


class IOEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    addr: str = Field(
        description="Logical S7 address like 'PIB 0', 'PIW 256', 'PQB 0'"
    )
    width: int = Field(ge=1, le=256)
    backend: str
    backend_addr: str

    @field_validator("addr")
    @classmethod
    def _validate_addr(cls, v: str) -> str:
        v = v.strip()
        parts = v.split()
        if len(parts) != 2:
            raise ValueError(f"addr must be '<TYPE> <offset>', got {v!r}")
        type_, offset = parts
        if type_ not in {"PIB", "PIW", "PID", "PQB", "PQW", "PQD"}:
            raise ValueError(
                f"addr type must be one of PIB/PIW/PID/PQB/PQW/PQD, got {type_!r}"
            )
        try:
            int(offset)
        except ValueError:
            raise ValueError(f"addr offset must be an integer, got {offset!r}")
        return v


class IoMapConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    inputs: list[IOEntry] = Field(default_factory=list)
    outputs: list[IOEntry] = Field(default_factory=list)


# ============================================================================
# Hardware backends
# ============================================================================


class HardwareBackendEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    config_file: Optional[str] = None
    options: dict = Field(default_factory=dict)


# ============================================================================
# S7comm server
# ============================================================================


class S7commServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    bind_address: str = "0.0.0.0"
    bind_port: int = Field(default=102, ge=1, le=65_535)
    max_connections: int = Field(default=16, ge=1, le=128)
    max_pdu_size: int = Field(default=240, ge=240, le=960)
    allowed_tsaps: list[int] = Field(default_factory=list)
    allow_plc_control: bool = True
    allow_live_block_download: StrictBool = False


# ============================================================================
# S7 connections (SFB 14 GET / SFB 15 PUT)
# ============================================================================


class S7ConnectionEntry(BaseModel):
    """One S7 connection to a remote CPU for SFB 14/15 inter-CPU I/O."""
    model_config = ConfigDict(extra="forbid")

    id: int = Field(ge=1, le=65535, description="Connection ID used in SFB 14/15 ID parameter")
    remote_host: str
    remote_port: int = Field(default=102, ge=1, le=65_535)
    remote_rack: int = Field(default=0, ge=0, le=7)
    remote_slot: int = Field(default=2, ge=0, le=31)


# ============================================================================
# Diagnostic buffer
# ============================================================================


class DiagBufferConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    size: int = Field(default=100, ge=10, le=3200)
    persist_to_file: Optional[str] = None


# ============================================================================
# Top-level schema
# ============================================================================


class QuackS7Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    quacks7_version: Literal[1] = 1

    cpu: CpuConfig

    interrupts: InterruptsConfig = Field(default_factory=InterruptsConfig)

    cyclic_obs: list[CyclicOBEntry] = Field(default_factory=list)
    time_of_day_obs: list[TimeOfDayOBEntry] = Field(default_factory=list)
    time_delay_obs: list[TimeDelayOBEntry] = Field(default_factory=list)
    hardware_interrupts: list[HardwareInterruptEntry] = Field(default_factory=list)
    async_error_obs: AsyncErrorOBsConfig = Field(default_factory=AsyncErrorOBsConfig)

    io_map: IoMapConfig = Field(default_factory=IoMapConfig)

    hardware_backends: list[HardwareBackendEntry] = Field(default_factory=list)

    s7comm_server: S7commServerConfig = Field(default_factory=S7commServerConfig)

    s7_connections: list[S7ConnectionEntry] = Field(default_factory=list)

    diag_buffer: DiagBufferConfig = Field(default_factory=DiagBufferConfig)

    @model_validator(mode="after")
    def _check_cyclic_obs_unique(self):
        seen = set()
        for entry in self.cyclic_obs:
            if entry.ob in seen:
                raise ValueError(f"cyclic OB{entry.ob} declared more than once")
            seen.add(entry.ob)
        return self

    @model_validator(mode="after")
    def _check_tod_obs_unique(self):
        seen = set()
        for entry in self.time_of_day_obs:
            if entry.ob in seen:
                raise ValueError(f"time-of-day OB{entry.ob} declared more than once")
            seen.add(entry.ob)
        return self


# ============================================================================
# Loader
# ============================================================================


def load_config(path: str | Path) -> QuackS7Config:
    """Load and validate a QuackS7 config from a YAML file.

    Raises:
        FileNotFoundError: if path doesn't exist.
        yaml.YAMLError: if the file isn't valid YAML.
        pydantic.ValidationError: if the content doesn't match schema.
            The exception message includes the field path and reason.
    """
    import yaml

    class QuackS7YamlLoader(yaml.SafeLoader):
        pass

    QuackS7YamlLoader.yaml_implicit_resolvers = {
        ch: [
            (tag, regexp)
            for tag, regexp in resolvers
            if tag != "tag:yaml.org,2002:bool"
        ]
        for ch, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }
    QuackS7YamlLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool",
        re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
        list("tTfF"))

    path = Path(path)
    with path.open("r", encoding="utf-8") as f:
        raw = yaml.load(f, Loader=QuackS7YamlLoader)

    if raw is None:
        raise ValueError(f"Config file {path} is empty")

    return QuackS7Config.model_validate(raw)


def load_config_with_defaults(path: str | Path) -> QuackS7Config:
    """Load config, apply CPU-model-specific defaults, fire degraded-mode
    warnings.

    Defaults come from quacks7.config.defaults. The degraded-mode warning
    (INV-0009) goes to stderr for H-CPU / F-CPU models. This is the
    function you usually want at startup.
    """
    from quacks7.config.defaults import apply_cpu_defaults
    from quacks7.config.warnings import print_degraded_mode_warnings

    cfg = load_config(path)
    cfg = apply_cpu_defaults(cfg)
    print_degraded_mode_warnings(cfg)
    return cfg


if __name__ == "__main__":
    # Smoke test — validate the example file.
    import sys

    if len(sys.argv) != 2:
        print("Usage: python schema.py <quacks7.yaml>")
        sys.exit(2)

    cfg = load_config(sys.argv[1])
    print(f"OK: {cfg.cpu.model.value}")
    print(f"  cyclic OBs: {[e.ob for e in cfg.cyclic_obs]}")
    print(f"  s7comm bind: {cfg.s7comm_server.bind_address}:{cfg.s7comm_server.bind_port}")
