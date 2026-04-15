# -*- coding: utf-8 -*-
#
# Phase 4 Track E - acceptance criterion 21.
#
# Modbus TCP server exposes M/DB byte ranges as Modbus holding registers
# and coils. An external pymodbus test client reads and writes; the
# values round-trip through QuackS7 memory.
#
# The server under test is quacks7.modbus.server.ModbusTcpServer, which
# is a select-based synchronous implementation (CONTRACT-0033). The test
# drives it from a background ServerThread and uses the pymodbus
# synchronous client on the main thread.
#

from __future__ import annotations

import socket
import threading
import time
import unittest

from pymodbus.client import ModbusTcpClient

from quacks7.modbus.config import (
    ModbusArea,
    ModbusRegisterMap,
    ModbusServerConfig,
    ModbusServerMapping,
)
from quacks7.modbus.server import ModbusTcpServer

from quacks7.tests.modbus._common import FakeCpu, ServerThread


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_listen(host, port, deadline_s=3.0):
    deadline = time.monotonic() + deadline_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.02)
    return False


class ModbusServerRoundTripTests(unittest.TestCase):
    """Criterion 21: external client reads + writes round-trip through M / DB."""

    def _build_server(self, register_map: ModbusRegisterMap):
        port = _pick_free_port()
        cfg = ModbusServerConfig(
            enabled=True,
            bind_address="127.0.0.1",
            bind_port=port,
            unit_id=1,
            register_map=register_map,
        )
        cpu = FakeCpu()
        server = ModbusTcpServer(cfg, cpu)
        server.listen()
        pump = ServerThread(server, tick=0.02)
        pump.start()
        self.assertTrue(_wait_for_listen("127.0.0.1", port))
        return cpu, server, pump, port

    def _shutdown(self, server, pump):
        pump.stop()
        server.close()
        pump.join(timeout=2.0)
        self.assertFalse(pump.is_alive())

    def test_read_holding_from_m_area(self):
        regmap = ModbusRegisterMap(
            holding=[
                ModbusServerMapping(
                    modbus_address=0, count=4,
                    area=ModbusArea.M, byte_offset=10),
            ],
        )
        cpu, server, pump, port = self._build_server(regmap)
        try:
            # Seed M10..M17 with 4 big-endian 16-bit values.
            cpu.flags.buf[10:18] = bytes(
                [0x12, 0x34, 0xBE, 0xEF, 0xCA, 0xFE, 0x00, 0x42])
            client = ModbusTcpClient("127.0.0.1", port=port, timeout=2.0)
            self.assertTrue(client.connect())
            try:
                rsp = client.read_holding_registers(
                    address=0, count=4, device_id=1)
                self.assertFalse(rsp.isError(), "read_holding error: %r" % rsp)
                self.assertEqual(
                    rsp.registers,
                    [0x1234, 0xBEEF, 0xCAFE, 0x0042])
            finally:
                client.close()
        finally:
            self._shutdown(server, pump)

    def test_write_holding_lands_in_m_area(self):
        regmap = ModbusRegisterMap(
            holding=[
                ModbusServerMapping(
                    modbus_address=0, count=2,
                    area=ModbusArea.M, byte_offset=100, writable=True),
            ],
        )
        cpu, server, pump, port = self._build_server(regmap)
        try:
            client = ModbusTcpClient("127.0.0.1", port=port, timeout=2.0)
            self.assertTrue(client.connect())
            try:
                rsp = client.write_registers(
                    address=0, values=[0xDEAD, 0xBEEF], device_id=1)
                self.assertFalse(rsp.isError(),
                                 "write_registers error: %r" % rsp)
            finally:
                client.close()
            # M100..M103 received big-endian bytes.
            self.assertEqual(
                bytes(cpu.flags.buf[100:104]),
                bytes([0xDE, 0xAD, 0xBE, 0xEF]))
        finally:
            self._shutdown(server, pump)

    def test_round_trip_via_db(self):
        regmap = ModbusRegisterMap(
            holding=[
                ModbusServerMapping(
                    modbus_address=0, count=2,
                    area=ModbusArea.DB, db_number=5,
                    byte_offset=0, writable=True),
            ],
        )
        cpu, server, pump, port = self._build_server(regmap)
        try:
            cpu.addDB(5, size=64)
            client = ModbusTcpClient("127.0.0.1", port=port, timeout=2.0)
            self.assertTrue(client.connect())
            try:
                wr = client.write_registers(
                    address=0, values=[0x0102, 0x0304], device_id=1)
                self.assertFalse(wr.isError())
                rd = client.read_holding_registers(
                    address=0, count=2, device_id=1)
                self.assertFalse(rd.isError())
                self.assertEqual(rd.registers, [0x0102, 0x0304])
            finally:
                client.close()
            db_mem = cpu.getDB(5).structInstance.memory
            self.assertEqual(bytes(db_mem.buf[0:4]),
                             bytes([0x01, 0x02, 0x03, 0x04]))
        finally:
            self._shutdown(server, pump)

    def test_out_of_range_read_returns_exception(self):
        """Registers outside the configured map -> exception code 0x02."""
        regmap = ModbusRegisterMap(
            holding=[
                ModbusServerMapping(
                    modbus_address=0, count=2,
                    area=ModbusArea.M, byte_offset=0),
            ],
        )
        cpu, server, pump, port = self._build_server(regmap)
        try:
            client = ModbusTcpClient("127.0.0.1", port=port, timeout=2.0)
            self.assertTrue(client.connect())
            try:
                # Address 100 is outside the 2-register window.
                rsp = client.read_holding_registers(
                    address=100, count=1, device_id=1)
                self.assertTrue(rsp.isError(),
                                "expected exception response, got %r" % rsp)
            finally:
                client.close()
        finally:
            self._shutdown(server, pump)

    def test_read_coils_from_m_area(self):
        regmap = ModbusRegisterMap(
            coils=[
                ModbusServerMapping(
                    modbus_address=0, count=16,
                    area=ModbusArea.M, byte_offset=50),
            ],
        )
        cpu, server, pump, port = self._build_server(regmap)
        try:
            # M50 = 0b01010101, M51 = 0b10101010
            cpu.flags.buf[50] = 0x55
            cpu.flags.buf[51] = 0xAA
            client = ModbusTcpClient("127.0.0.1", port=port, timeout=2.0)
            self.assertTrue(client.connect())
            try:
                rsp = client.read_coils(address=0, count=16, device_id=1)
                self.assertFalse(rsp.isError(), "read_coils err: %r" % rsp)
                expected = [
                    True, False, True, False, True, False, True, False,
                    False, True, False, True, False, True, False, True,
                ]
                self.assertEqual(list(rsp.bits[:16]), expected)
            finally:
                client.close()
        finally:
            self._shutdown(server, pump)


if __name__ == "__main__":
    unittest.main()
