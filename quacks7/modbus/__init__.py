# -*- coding: utf-8 -*-
#
# QuackS7 — Modbus TCP / RTU master + Modbus TCP server.
#
# Synchronous pymodbus only (CONTRACT-0033: no asyncio, no threads).
# - Master polls run at the safe point between runCycle() calls, same slot
#   as the DP I/O and S7comm request drain.
# - Server plugs into the existing select loop via fds() / processEvents().
#
# Reference: docs/architecture/00_PHASES.md §Track E, criteria 19–22.
#

from quacks7.modbus.config import (
    ModbusArea,
    ModbusRegisterMap,
    ModbusServerConfig,
    ModbusTcpMasterConfig,
    ModbusRtuMasterConfig,
    ModbusConfig,
    ModbusConfigError,
    validate_modbus_config,
)

__all__ = [
    "ModbusArea",
    "ModbusRegisterMap",
    "ModbusServerConfig",
    "ModbusTcpMasterConfig",
    "ModbusRtuMasterConfig",
    "ModbusConfig",
    "ModbusConfigError",
    "validate_modbus_config",
]
