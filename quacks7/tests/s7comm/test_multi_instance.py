# -*- coding: utf-8 -*-
"""
Multi-instance integration test: two QuackS7 S7comm servers communicating
via SFB 14 (GET) and SFB 15 (PUT) through the S7 connection manager.

This validates Phase 5 Track B criterion 9: "Two QuackS7 instances
exchange data via GET/PUT without errors."

Setup:
    CPU-A (port A) ←→ CPU-B (port B)
    CPU-A's program does GET from CPU-B's flags area
    CPU-A's program does PUT into CPU-B's flags area
"""

import threading
import time
import unittest

from quacks7.s7comm.client import S7Client
from quacks7.s7comm.conn_manager import S7Connection, S7ConnectionManager
from quacks7.s7comm.functions import address
from quacks7.s7comm.server import S7commServer

from quacks7.tests.s7comm.test_server_integration import (
    FakeCpu, FakeCpuConfig, _ServerThread,
)

from awlsim.core.systemblocks.system_sfb_14 import (
    SFB14, _write_local_data, _read_local_data,
    _STATUS_OK,
)
from awlsim.core.systemblocks.system_sfb_15 import SFB15

from awlsim.core.memory import (
    AwlMemoryObject_asScalar,
    make_AwlMemoryObject_fromScalar,
)


# Reuse the SFB test harness from the unit tests.
# Field widths for SFB 14/15 interface fields.
_FIELD_WIDTHS = {
    "REQ": 1, "REQ_OLD": 1, "BUSY": 1,
    "NDR": 1, "DONE": 1, "ERROR": 1,
    "ID": 16, "ADDR_DB": 16, "ADDR_AREA": 8,
    "ADDR_START": 32, "ADDR_LEN": 16,
    "STATUS": 32, "RD_1": 32, "SD_1": 32,
}


class _MockStatusWord:
    def __init__(self):
        self.BIE = 0


class _LocalCpu:
    """Minimal CPU with flags memory and connection manager."""
    def __init__(self, conn_mgr):
        self.statusWord = _MockStatusWord()
        self._quacks7_conn_mgr = conn_mgr
        self.flags = _FlatMemory(256)
        self.dbs = {}


class _FlatMemory:
    def __init__(self, size):
        self._buf = bytearray(size)

    def getDataBytes(self):
        return self._buf


class _SFBHarness:
    """Lightweight SFB harness using real AwlMemoryObjects."""
    def __init__(self, sfb_class, cpu):
        self._scalars = {}
        self.cpu = cpu
        self.sfb = object.__new__(sfb_class)
        self.sfb.cpu = cpu
        self.sfb.fetchInterfaceFieldByName = self._fetch
        self.sfb.storeInterfaceFieldByName = self._store

    def _fetch(self, name):
        return make_AwlMemoryObject_fromScalar(
            self._scalars.get(name, 0), _FIELD_WIDTHS.get(name, 32))

    def _store(self, name, memObj):
        self._scalars[name] = AwlMemoryObject_asScalar(memObj)

    def set_field(self, name, value):
        self._scalars[name] = value

    def get_field(self, name):
        return self._scalars.get(name, 0)

    def run(self):
        self.sfb.run()


class MultiInstanceTest(unittest.TestCase):
    """Two S7comm servers + cross-CPU GET/PUT."""

    def _start_server(self, name="TestCPU"):
        cpu = FakeCpu()
        config = FakeCpuConfig(plc_name=name)
        server = S7commServer(cpu=cpu, config=config)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port, cpu

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def test_two_servers_start(self):
        """Two S7comm servers can listen on different ports simultaneously."""
        s_a, t_a, h_a, p_a, cpu_a = self._start_server("CPU-A")
        s_b, t_b, h_b, p_b, cpu_b = self._start_server("CPU-B")
        try:
            self.assertNotEqual(p_a, p_b)
            # Both accept connections
            c_a = S7Client(timeout=2.0)
            c_a.connect(h_a, p_a)
            c_b = S7Client(timeout=2.0)
            c_b.connect(h_b, p_b)
            self.assertTrue(c_a.connected)
            self.assertTrue(c_b.connected)
            c_a.disconnect()
            c_b.disconnect()
        finally:
            self._stop(s_a, t_a)
            self._stop(s_b, t_b)

    def test_get_from_remote(self):
        """CPU-A reads from CPU-B's flags using SFB 14 GET."""
        s_b, t_b, h_b, p_b, remote_cpu = self._start_server("CPU-B")
        # Set up data on the remote CPU
        remote_cpu.flags._buf[0] = 0xCA
        remote_cpu.flags._buf[1] = 0xFE
        remote_cpu.flags._buf[2] = 0xBA
        remote_cpu.flags._buf[3] = 0xBE
        try:
            mgr = S7ConnectionManager()
            mgr.add_connection(1, h_b, p_b)

            local_cpu = _LocalCpu(mgr)
            get = _SFBHarness(SFB14, local_cpu)
            get.set_field("REQ", 1)
            get.set_field("REQ_OLD", 0)
            get.set_field("ID", 1)
            get.set_field("ADDR_DB", 0)
            get.set_field("ADDR_AREA", address.AREA_FLAGS)
            get.set_field("ADDR_START", 0)
            get.set_field("ADDR_LEN", 4)
            get.set_field("RD_1", (0 << 16) | 100)  # local flags[100..103]
            get.run()

            self.assertEqual(get.get_field("NDR"), 1)
            self.assertEqual(get.get_field("ERROR"), 0)
            self.assertEqual(
                bytes(local_cpu.flags._buf[100:104]),
                b"\xCA\xFE\xBA\xBE",
            )
        finally:
            mgr.close_all()
            self._stop(s_b, t_b)

    def test_put_to_remote(self):
        """CPU-A writes to CPU-B's flags using SFB 15 PUT."""
        s_b, t_b, h_b, p_b, remote_cpu = self._start_server("CPU-B")
        try:
            mgr = S7ConnectionManager()
            mgr.add_connection(1, h_b, p_b)

            local_cpu = _LocalCpu(mgr)
            # Data to send
            local_cpu.flags._buf[0] = 0xDE
            local_cpu.flags._buf[1] = 0xAD

            put = _SFBHarness(SFB15, local_cpu)
            put.set_field("REQ", 1)
            put.set_field("REQ_OLD", 0)
            put.set_field("ID", 1)
            put.set_field("ADDR_DB", 0)
            put.set_field("ADDR_AREA", address.AREA_FLAGS)
            put.set_field("ADDR_START", 20)
            put.set_field("ADDR_LEN", 2)
            put.set_field("SD_1", (0 << 16) | 0)  # local flags[0..1]
            put.run()

            self.assertEqual(put.get_field("DONE"), 1)
            self.assertEqual(put.get_field("ERROR"), 0)
            self.assertEqual(remote_cpu.flags._buf[20], 0xDE)
            self.assertEqual(remote_cpu.flags._buf[21], 0xAD)
        finally:
            mgr.close_all()
            self._stop(s_b, t_b)

    def test_bidirectional_exchange(self):
        """CPU-A and CPU-B exchange data in both directions."""
        s_a, t_a, h_a, p_a, cpu_a_remote = self._start_server("CPU-A")
        s_b, t_b, h_b, p_b, cpu_b_remote = self._start_server("CPU-B")
        try:
            # CPU-A connection to CPU-B
            mgr_a = S7ConnectionManager()
            mgr_a.add_connection(1, h_b, p_b)

            # CPU-B connection to CPU-A
            mgr_b = S7ConnectionManager()
            mgr_b.add_connection(1, h_a, p_a)

            local_a = _LocalCpu(mgr_a)
            local_b = _LocalCpu(mgr_b)

            # CPU-A writes 0xAAAA to CPU-B's flags[0..1]
            local_a.flags._buf[0] = 0xAA
            local_a.flags._buf[1] = 0xAA
            put_a = _SFBHarness(SFB15, local_a)
            put_a.set_field("REQ", 1)
            put_a.set_field("REQ_OLD", 0)
            put_a.set_field("ID", 1)
            put_a.set_field("ADDR_DB", 0)
            put_a.set_field("ADDR_AREA", address.AREA_FLAGS)
            put_a.set_field("ADDR_START", 0)
            put_a.set_field("ADDR_LEN", 2)
            put_a.set_field("SD_1", (0 << 16) | 0)
            put_a.run()
            self.assertEqual(put_a.get_field("DONE"), 1)

            # CPU-B writes 0xBBBB to CPU-A's flags[0..1]
            local_b.flags._buf[0] = 0xBB
            local_b.flags._buf[1] = 0xBB
            put_b = _SFBHarness(SFB15, local_b)
            put_b.set_field("REQ", 1)
            put_b.set_field("REQ_OLD", 0)
            put_b.set_field("ID", 1)
            put_b.set_field("ADDR_DB", 0)
            put_b.set_field("ADDR_AREA", address.AREA_FLAGS)
            put_b.set_field("ADDR_START", 0)
            put_b.set_field("ADDR_LEN", 2)
            put_b.set_field("SD_1", (0 << 16) | 0)
            put_b.run()
            self.assertEqual(put_b.get_field("DONE"), 1)

            # Verify: CPU-B received 0xAAAA, CPU-A received 0xBBBB
            self.assertEqual(cpu_b_remote.flags._buf[0], 0xAA)
            self.assertEqual(cpu_b_remote.flags._buf[1], 0xAA)
            self.assertEqual(cpu_a_remote.flags._buf[0], 0xBB)
            self.assertEqual(cpu_a_remote.flags._buf[1], 0xBB)

            # CPU-A reads back what CPU-B received
            get_a = _SFBHarness(SFB14, local_a)
            get_a.set_field("REQ", 1)
            get_a.set_field("REQ_OLD", 0)
            get_a.set_field("ID", 1)
            get_a.set_field("ADDR_DB", 0)
            get_a.set_field("ADDR_AREA", address.AREA_FLAGS)
            get_a.set_field("ADDR_START", 0)
            get_a.set_field("ADDR_LEN", 2)
            get_a.set_field("RD_1", (0 << 16) | 200)
            get_a.run()
            self.assertEqual(get_a.get_field("NDR"), 1)
            self.assertEqual(local_a.flags._buf[200], 0xAA)
            self.assertEqual(local_a.flags._buf[201], 0xAA)
        finally:
            mgr_a.close_all()
            mgr_b.close_all()
            self._stop(s_a, t_a)
            self._stop(s_b, t_b)

    def test_multiple_get_cycles(self):
        """Multiple GET cycles with edge detection."""
        s_b, t_b, h_b, p_b, remote_cpu = self._start_server("CPU-B")
        try:
            mgr = S7ConnectionManager()
            mgr.add_connection(1, h_b, p_b)
            local_cpu = _LocalCpu(mgr)

            get = _SFBHarness(SFB14, local_cpu)
            get.set_field("ID", 1)
            get.set_field("ADDR_DB", 0)
            get.set_field("ADDR_AREA", address.AREA_FLAGS)
            get.set_field("ADDR_START", 0)
            get.set_field("ADDR_LEN", 1)
            get.set_field("RD_1", (0 << 16) | 50)

            # Cycle 1: first GET
            remote_cpu.flags._buf[0] = 0x11
            get.set_field("REQ", 1)
            get.set_field("REQ_OLD", 0)
            get.run()
            self.assertEqual(get.get_field("NDR"), 1)
            self.assertEqual(local_cpu.flags._buf[50], 0x11)

            # Cycle 2: no new edge (REQ stays 1)
            get.run()
            self.assertEqual(get.get_field("NDR"), 0)

            # Cycle 3: drop REQ
            get.set_field("REQ", 0)
            get.run()
            self.assertEqual(get.get_field("NDR"), 0)

            # Cycle 4: new rising edge, data changed
            remote_cpu.flags._buf[0] = 0x22
            get.set_field("REQ", 1)
            get.run()
            self.assertEqual(get.get_field("NDR"), 1)
            self.assertEqual(local_cpu.flags._buf[50], 0x22)
        finally:
            mgr.close_all()
            self._stop(s_b, t_b)

    def test_connection_reuse(self):
        """Subsequent GET/PUT calls reuse the same TCP connection."""
        s_b, t_b, h_b, p_b, remote_cpu = self._start_server("CPU-B")
        try:
            mgr = S7ConnectionManager()
            mgr.add_connection(1, h_b, p_b)
            local_cpu = _LocalCpu(mgr)

            # First GET — establishes connection
            remote_cpu.flags._buf[0] = 0x33
            get = _SFBHarness(SFB14, local_cpu)
            get.set_field("REQ", 1)
            get.set_field("REQ_OLD", 0)
            get.set_field("ID", 1)
            get.set_field("ADDR_DB", 0)
            get.set_field("ADDR_AREA", address.AREA_FLAGS)
            get.set_field("ADDR_START", 0)
            get.set_field("ADDR_LEN", 1)
            get.set_field("RD_1", (0 << 16) | 0)
            get.run()
            self.assertEqual(get.get_field("NDR"), 1)

            conn = mgr.get_connection(1)
            client1 = conn._client

            # Second GET with new edge
            get.set_field("REQ", 0)
            get.run()
            get.set_field("REQ", 1)
            get.run()
            self.assertEqual(get.get_field("NDR"), 1)

            # Same client object = same TCP connection
            self.assertIs(conn._client, client1)
        finally:
            mgr.close_all()
            self._stop(s_b, t_b)


if __name__ == "__main__":
    unittest.main()
