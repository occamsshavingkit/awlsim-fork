# -*- coding: utf-8 -*-
#
# Phase 4 Track E - acceptance criterion 20.
#
# Modbus RTU master reads holding registers from a simulated serial
# slave; the values appear in the configured M-area bytes.
#
# The fixture uses a stub client (a minimal object exposing the few
# pymodbus methods the master calls). The stub simulates exactly one
# slave with a fixed holding-register map. This keeps the test free of
# socat/PTY plumbing (the Raspberry Pi test host has no socat) while
# still exercising ModbusRtuMasterConfig construction, the RTU path
# through ``ModbusMaster.poll()``, and the register-to-M-byte unpack.
#
# A separate smoke test instantiates the real ``ModbusSerialClient``
# against a pyserial ``loop://`` URL to prove the factory wiring in
# ``_make_rtu_client`` accepts a representative RTU config without
# raising at construction time.
#

from __future__ import annotations

import unittest

from quacks7.modbus.config import (
    ModbusFunction,
    ModbusMasterMapping,
    ModbusRtuMasterConfig,
)
from quacks7.modbus.master import ModbusMaster

from quacks7.tests.modbus._common import FakeCpu


class _StubResponse(object):
    """pymodbus-like response carrying holding-register values."""

    def __init__(self, registers=None, error=False):
        self.registers = list(registers or [])
        self._error = error

    def isError(self):
        return self._error


class _StubRtuClient(object):
    """Stub with the minimum surface ModbusMaster needs for RTU reads
    of holding registers. Simulates a single slave's register bank.
    """

    def __init__(self, holding_values, unit_id=1):
        self._holding = list(holding_values)
        self._unit_id = unit_id
        self.connected = False
        self.read_calls = []     # list of (address, count, device_id)

    # -- transport --
    def connect(self):
        self.connected = True
        return True

    def close(self):
        self.connected = False

    # -- function codes used by ModbusMaster --
    def read_holding_registers(self, *, address, count, device_id=1):
        self.read_calls.append((address, count, device_id))
        if device_id != self._unit_id:
            return _StubResponse(error=True)
        if address < 0 or (address + count) > len(self._holding):
            return _StubResponse(error=True)
        return _StubResponse(
            registers=self._holding[address:address + count])


class ModbusRtuMasterTests(unittest.TestCase):
    """Criterion 20: RTU master poll() populates M-area."""

    def test_rtu_config_accepts_serial_settings(self):
        cfg = ModbusRtuMasterConfig(
            name="meter-rtu",
            port="/dev/ttyS0",
            baudrate=9600,
            parity="E",
            stopbits=1,
            bytesize=8,
            unit_id=7,
            poll_interval_ms=100,
            timeout_ms=500,
            mappings=[
                ModbusMasterMapping(
                    function=ModbusFunction.READ_HOLDING,
                    modbus_address=0, count=4,
                    area="M", byte_offset=0),
            ],
        )
        self.assertEqual(cfg.kind, "rtu")
        self.assertEqual(cfg.baudrate, 9600)
        self.assertEqual(cfg.parity, "E")

    def test_rtu_poll_reads_into_m_area(self):
        cfg = ModbusRtuMasterConfig(
            name="meter-rtu",
            port="/dev/ttyS0",
            baudrate=19200,
            unit_id=3,
            poll_interval_ms=10,
            timeout_ms=200,
            mappings=[
                ModbusMasterMapping(
                    function=ModbusFunction.READ_HOLDING,
                    modbus_address=0, count=4,
                    area="M", byte_offset=30),
            ],
        )
        cpu = FakeCpu()
        client = _StubRtuClient(
            holding_values=[0x0001, 0x1234, 0xBEEF, 0xCAFE, 0xDEAD],
            unit_id=3)
        master = ModbusMaster(cfg, cpu, client=client)

        self.assertTrue(master.connect())
        fired = master.poll()
        self.assertEqual(fired, 1)
        self.assertEqual(client.read_calls,
                         [(0, 4, 3)])
        # Big-endian pack of regs 0..3 at M30..M37.
        self.assertEqual(
            bytes(cpu.flags.buf[30:38]),
            bytes([0x00, 0x01, 0x12, 0x34, 0xBE, 0xEF, 0xCA, 0xFE]))

    def test_rtu_poll_wrong_unit_id_logs_no_data(self):
        cfg = ModbusRtuMasterConfig(
            name="meter-rtu",
            port="/dev/ttyS0",
            unit_id=99,  # stub only answers for 3
            poll_interval_ms=10,
            timeout_ms=200,
            mappings=[
                ModbusMasterMapping(
                    function=ModbusFunction.READ_HOLDING,
                    modbus_address=0, count=2,
                    area="M", byte_offset=0),
            ],
        )
        cpu = FakeCpu()
        client = _StubRtuClient(
            holding_values=[0x1111, 0x2222], unit_id=3)
        master = ModbusMaster(cfg, cpu, client=client)
        master.connect()
        master.poll()  # exception response from the stub -> no write
        # M-area stays zero.
        self.assertEqual(bytes(cpu.flags.buf[:4]), bytes(4))

    def test_rtu_poll_exception_counts_attempt_and_respects_interval(self):
        cfg = ModbusRtuMasterConfig(
            name="meter-rtu",
            port="/dev/ttyS0",
            unit_id=99,  # stub only answers for 3
            poll_interval_ms=1000,
            timeout_ms=200,
            mappings=[
                ModbusMasterMapping(
                    function=ModbusFunction.READ_HOLDING,
                    modbus_address=0, count=2,
                    area="M", byte_offset=0),
            ],
        )
        ticks = [0.0]

        def clock():
            return ticks[0]

        cpu = FakeCpu()
        client = _StubRtuClient(
            holding_values=[0x1111, 0x2222], unit_id=3)
        master = ModbusMaster(cfg, cpu, client=client, clock=clock)
        master.connect()

        self.assertEqual(master.poll(), 1)
        self.assertEqual(client.read_calls, [(0, 2, 99)])
        ticks[0] = 0.5
        self.assertEqual(master.poll(), 0)
        self.assertEqual(client.read_calls, [(0, 2, 99)])
        ticks[0] = 1.0
        self.assertEqual(master.poll(), 1)
        self.assertEqual(client.read_calls, [(0, 2, 99), (0, 2, 99)])
        self.assertEqual(bytes(cpu.flags.buf[:4]), bytes(4))

    def test_rtu_client_factory_accepts_loopback_port(self):
        """Smoke test: the real pymodbus ModbusSerialClient accepts the
        RTU config without raising, using pyserial's in-process
        'loop://' URL. This proves ``_make_rtu_client`` wires the
        config fields through correctly — no wire traffic is exchanged.
        """
        cfg = ModbusRtuMasterConfig(
            name="smoke",
            port="loop://",
            baudrate=19200,
            parity="N",
            stopbits=1,
            bytesize=8,
            unit_id=1,
            poll_interval_ms=100,
            timeout_ms=50,
            mappings=[
                ModbusMasterMapping(
                    function=ModbusFunction.READ_HOLDING,
                    modbus_address=0, count=1,
                    area="M", byte_offset=0),
            ],
        )
        cpu = FakeCpu()
        # Let ModbusMaster build the real pymodbus client for us.
        master = ModbusMaster(cfg, cpu)
        try:
            # connect() may succeed (loop:// never fails to open), but a
            # poll() will time out reading from its own echo. That's fine -
            # the master should swallow the error and return 0.
            master.connect()
            fired = master.poll()
            self.assertEqual(fired, 1,
                             "poll records the attempt even on timeout")
            # M-area stays zero because no response arrived.
            self.assertEqual(bytes(cpu.flags.buf[:2]), bytes(2))
        finally:
            master.close()


if __name__ == "__main__":
    unittest.main()
