# -*- coding: utf-8 -*-
#
# Phase 4 Track E — acceptance criterion 19.
#
# The Modbus TCP master reads holding registers from a pymodbus test
# server; the values appear in the configured M-area bytes before the
# next ``runCycle``.
#
# The fixture server is a real ``pymodbus.server.ModbusTcpServer`` (via
# ``StartTcpServer``) running in a background thread. That server is
# asyncio-based, but it lives ONLY in the test fixture and runs on its
# own thread — QuackS7 production code (master + our own server) is
# purely synchronous per CONTRACT-0033.
#

import socket
import threading
import time
import unittest

from pymodbus.client import ModbusTcpClient
from pymodbus.server import ServerStop, StartTcpServer

try:
    from pymodbus.simulator import DataType, SimData, SimDevice
    HAS_PYMODBUS_SIMULATOR_API = True
except ImportError:
    HAS_PYMODBUS_SIMULATOR_API = False

from quacks7.modbus.config import (
    ModbusFunction,
    ModbusTcpMasterConfig,
    ModbusMasterMapping,
)
from quacks7.modbus.master import ModbusMaster

from quacks7.tests.modbus._common import FakeCpu


# ----------------------------------------------------------------------------
# Test fixture — asyncio pymodbus server in a background thread
# ----------------------------------------------------------------------------


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _PyModbusServerFixture(object):
    """Wraps a background-thread pymodbus server.

    Pymodbus 3.x servers are asyncio-based; ``StartTcpServer`` runs
    ``asyncio.run`` internally. We keep that on a daemon thread and
    shut it down with ``ServerStop()`` at teardown. This is fixture-only
    asyncio — production QuackS7 stays on the select loop.
    """

    def __init__(self, host="127.0.0.1", port=None,
                 holding_values=None, coil_values=None):
        self.host = host
        self.port = port if port is not None else _pick_free_port()
        self.holding_values = list(holding_values or [])
        self.coil_values = list(coil_values or [])
        self._thread = None

    def start(self):
        simdata = []
        if self.holding_values:
            simdata.append(SimData(
                0, values=self.holding_values, datatype=DataType.UINT16))
        if self.coil_values:
            # SimData needs explicit registers; use BITS datatype.
            simdata.append(SimData(
                0, values=[bool(b) for b in self.coil_values],
                datatype=DataType.BITS))
        device = SimDevice(1, simdata=simdata)
        host, port = self.host, self.port

        def run():
            try:
                StartTcpServer(device, address=(host, port))
            except Exception:
                pass

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()
        # Wait for the listen socket to accept — poll, don't sleep.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(
                        (self.host, self.port), timeout=0.2):
                    return self
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(
            "pymodbus server fixture failed to listen on %s:%d"
            % (self.host, self.port))

    def stop(self):
        try:
            ServerStop()
        except RuntimeError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)


# ----------------------------------------------------------------------------
# Tests
# ----------------------------------------------------------------------------


@unittest.skipUnless(
    HAS_PYMODBUS_SIMULATOR_API,
    "pymodbus>=3.12 simulator API not available",
)
class ModbusTcpMasterReadHoldingTests(unittest.TestCase):
    """Criterion 19: TCP master reads holding registers, values appear in M."""

    def setUp(self):
        self.cpu = FakeCpu()
        self.server = _PyModbusServerFixture(
            holding_values=[0x1234, 0xBEEF, 0xCAFE, 0x0042],
        ).start()

    def tearDown(self):
        self.server.stop()

    def test_read_holding_to_m_area(self):
        cfg = ModbusTcpMasterConfig(
            name="meter1",
            host=self.server.host,
            port=self.server.port,
            poll_interval_ms=10,
            timeout_ms=1000,
            mappings=[
                ModbusMasterMapping(
                    function=ModbusFunction.READ_HOLDING,
                    modbus_address=0, count=4,
                    area="M", byte_offset=20,
                ),
            ],
        )
        master = ModbusMaster(cfg, self.cpu)
        try:
            self.assertTrue(master.connect())
            # Run one poll — simulates a safe-point tick.
            fired = master.poll()
            self.assertEqual(fired, 1)
        finally:
            master.close()

        # The four registers at modbus_address=0 should land as 8 M-bytes
        # starting at M20, big-endian packed.
        expected = bytes([
            0x12, 0x34, 0xBE, 0xEF, 0xCA, 0xFE, 0x00, 0x42,
        ])
        self.assertEqual(bytes(self.cpu.flags.buf[20:28]), expected)

    def test_poll_respects_interval(self):
        """poll() should not fire twice within poll_interval_ms."""
        cfg = ModbusTcpMasterConfig(
            name="meter1",
            host=self.server.host,
            port=self.server.port,
            poll_interval_ms=1000,
            mappings=[
                ModbusMasterMapping(
                    function=ModbusFunction.READ_HOLDING,
                    modbus_address=0, count=1,
                    area="M", byte_offset=0,
                ),
            ],
        )
        # Controllable clock.
        ticks = [0.0]
        def clock():
            return ticks[0]
        master = ModbusMaster(cfg, self.cpu, clock=clock)
        try:
            self.assertTrue(master.connect())
            self.assertEqual(master.poll(), 1)
            self.assertFalse(master.poll_due())
            # Advance by 500ms — still too soon.
            ticks[0] = 0.5
            self.assertFalse(master.poll_due())
            self.assertEqual(master.poll(), 0)
            # Advance by another 600ms — now due.
            ticks[0] = 1.1
            self.assertTrue(master.poll_due())
            self.assertEqual(master.poll(), 1)
        finally:
            master.close()

    def test_read_holding_to_db(self):
        """Holding registers landing in a DB byte range."""
        self.cpu.addDB(5, size=64)
        cfg = ModbusTcpMasterConfig(
            name="meter1",
            host=self.server.host,
            port=self.server.port,
            poll_interval_ms=10,
            mappings=[
                ModbusMasterMapping(
                    function=ModbusFunction.READ_HOLDING,
                    modbus_address=1, count=2,  # regs 1,2 -> 0xBEEF, 0xCAFE
                    area="DB", db_number=5, byte_offset=10,
                ),
            ],
        )
        master = ModbusMaster(cfg, self.cpu)
        try:
            self.assertTrue(master.connect())
            master.poll()
        finally:
            master.close()

        db_mem = self.cpu.getDB(5).structInstance.memory
        self.assertEqual(bytes(db_mem.buf[10:14]),
                         bytes([0xBE, 0xEF, 0xCA, 0xFE]))


class ModbusTcpMasterFailureModeTests(unittest.TestCase):
    """A poll against a dead server must not crash the scan loop; the
    master should log the failure and keep running."""

    def test_poll_on_unreachable_server_returns_zero(self):
        cfg = ModbusTcpMasterConfig(
            name="dead",
            host="127.0.0.1",
            port=_pick_free_port(),  # Nothing listening.
            poll_interval_ms=10,
            timeout_ms=200,
            mappings=[
                ModbusMasterMapping(
                    function=ModbusFunction.READ_HOLDING,
                    modbus_address=0, count=2,
                    area="M", byte_offset=0,
                ),
            ],
        )
        cpu = FakeCpu()
        master = ModbusMaster(cfg, cpu)
        try:
            # Connect fails, poll() returns 0 gracefully.
            fired = master.poll()
            self.assertEqual(fired, 0)
            # M-area untouched.
            self.assertEqual(bytes(cpu.flags.buf[:4]), bytes(4))
        finally:
            master.close()


if __name__ == "__main__":
    unittest.main()
