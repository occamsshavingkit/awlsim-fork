# -*- coding: utf-8 -*-
"""
Integration tests for SFB 14 (GET) and SFB 15 (PUT).

Tests the SFB logic against a live S7commServer, using a mock CPU
interface to bypass awlsim's full symbol resolution.
"""

import threading
import unittest
from unittest.mock import MagicMock

from quacks7.s7comm.conn_manager import S7ConnectionManager
from quacks7.s7comm.functions import address
from quacks7.s7comm.server import S7commServer

from quacks7.tests.s7comm.test_server_integration import (
    FakeCpu, FakeCpuConfig, _ServerThread,
)

from awlsim.core.systemblocks.system_sfb_14 import (
    SFB14, _write_local_data, _read_local_data,
    _STATUS_OK, _STATUS_NO_CONN, _STATUS_NO_MGR, _STATUS_COMM_ERR,
)
from awlsim.core.systemblocks.system_sfb_15 import SFB15

from awlsim.core.memory import (
    AwlMemoryObject, AwlMemoryObject_asScalar,
    make_AwlMemoryObject_fromScalar,
)


# ---------------------------------------------------------------------------
# Helpers for mocking the SFB interface
# ---------------------------------------------------------------------------

# Map field name → width in bits (must match interfaceFields definitions).
_FIELD_WIDTHS = {
    "REQ": 1, "REQ_OLD": 1, "BUSY": 1,
    "NDR": 1, "DONE": 1, "ERROR": 1,
    "ID": 16, "ADDR_DB": 16, "ADDR_AREA": 8,
    "ADDR_START": 32, "ADDR_LEN": 16,
    "STATUS": 32, "RD_1": 32, "SD_1": 32,
}


class _MockStatusWord:
    """Stand-in for S7StatusWord."""
    def __init__(self):
        self.BIE = 0


class _MockCpu:
    """Minimal CPU mock with flags area and connection manager."""

    def __init__(self, conn_mgr=None):
        self.statusWord = _MockStatusWord()
        self._quacks7_conn_mgr = conn_mgr
        # Flat memory for flags area (used by _write/_read_local_data)
        self.flags = _FlatMemory(256)
        self.dbs = {}


class _FlatMemory:
    """Byte-array memory that exposes getDataBytes()."""

    def __init__(self, size):
        self._buf = bytearray(size)

    def getDataBytes(self):
        return self._buf


class _SFBHarness:
    """Wraps an SFB instance and provides field-level get/set.

    Bypasses awlsim's resolveSymbols() by storing interface field values
    in a plain dict and monkey-patching fetch/store.  Uses real
    AwlMemoryObject instances so the SFB's AwlMemoryObject_asScalar /
    make_AwlMemoryObject_fromScalar calls work correctly.
    """

    def __init__(self, sfb_class, cpu):
        self._scalars = {}   # name → int (scalar value)
        self.cpu = cpu
        # Build a thin wrapper without the full __init__.
        self.sfb = object.__new__(sfb_class)
        self.sfb.cpu = cpu

        # Patch interface methods
        self.sfb.fetchInterfaceFieldByName = self._fetch
        self.sfb.storeInterfaceFieldByName = self._store

    def _fetch(self, name):
        val = self._scalars.get(name, 0)
        width = _FIELD_WIDTHS.get(name, 32)
        return make_AwlMemoryObject_fromScalar(val, width)

    def _store(self, name, memObj):
        self._scalars[name] = AwlMemoryObject_asScalar(memObj)

    def set_field(self, name, value):
        self._scalars[name] = value

    def get_field(self, name):
        return self._scalars.get(name, 0)

    def run(self):
        self.sfb.run()


# ---------------------------------------------------------------------------
# Tests for _write_local_data / _read_local_data helpers
# ---------------------------------------------------------------------------

class LocalDataHelpersTest(unittest.TestCase):
    """Test the local memory read/write helpers in SFB 14."""

    def test_write_flags_area(self):
        cpu = _MockCpu()
        _write_local_data(cpu, 0, 10, b"\xAB\xCD")
        self.assertEqual(cpu.flags._buf[10], 0xAB)
        self.assertEqual(cpu.flags._buf[11], 0xCD)

    def test_read_flags_area(self):
        cpu = _MockCpu()
        cpu.flags._buf[5] = 0x42
        data = _read_local_data(cpu, 0, 5, 1)
        self.assertEqual(data, b"\x42")

    def test_round_trip_flags(self):
        cpu = _MockCpu()
        _write_local_data(cpu, 0, 0, b"\x01\x02\x03\x04")
        result = _read_local_data(cpu, 0, 0, 4)
        self.assertEqual(result, b"\x01\x02\x03\x04")

    def test_write_db_raises_if_missing(self):
        cpu = _MockCpu()
        with self.assertRaises(ValueError):
            _write_local_data(cpu, 100, 0, b"\xFF")

    def test_read_db_raises_if_missing(self):
        cpu = _MockCpu()
        with self.assertRaises(ValueError):
            _read_local_data(cpu, 100, 0, 1)


# ---------------------------------------------------------------------------
# SFB 14 GET tests
# ---------------------------------------------------------------------------

class SFB14GetTest(unittest.TestCase):
    """SFB 14 GET integration tests."""

    def _start_server(self):
        cpu = FakeCpu()
        config = FakeCpuConfig()
        server = S7commServer(cpu=cpu, config=config)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port, cpu

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def test_no_req_edge_clears_outputs(self):
        """Without rising edge, NDR/ERROR/BUSY stay clear."""
        cpu = _MockCpu()
        harness = _SFBHarness(SFB14, cpu)
        harness.set_field("REQ", 0)
        harness.set_field("REQ_OLD", 0)
        harness.run()

        self.assertEqual(harness.get_field("NDR"), 0)
        self.assertEqual(harness.get_field("ERROR"), 0)
        self.assertEqual(harness.get_field("BUSY"), 0)
        self.assertEqual(cpu.statusWord.BIE, 1)

    def test_no_conn_mgr_sets_error(self):
        """If no connection manager is attached, ERROR is set."""
        cpu = _MockCpu(conn_mgr=None)
        harness = _SFBHarness(SFB14, cpu)
        harness.set_field("REQ", 1)
        harness.set_field("REQ_OLD", 0)  # rising edge
        harness.run()

        self.assertEqual(harness.get_field("NDR"), 0)
        self.assertEqual(harness.get_field("ERROR"), 1)
        self.assertEqual(harness.get_field("STATUS"), _STATUS_NO_MGR)
        self.assertEqual(cpu.statusWord.BIE, 0)

    def test_missing_connection_sets_error(self):
        """If connection ID not in table, ERROR is set."""
        mgr = S7ConnectionManager()  # empty table
        cpu = _MockCpu(conn_mgr=mgr)
        harness = _SFBHarness(SFB14, cpu)
        harness.set_field("REQ", 1)
        harness.set_field("REQ_OLD", 0)
        harness.set_field("ID", 99)
        harness.run()

        self.assertEqual(harness.get_field("ERROR"), 1)
        self.assertEqual(harness.get_field("STATUS"), _STATUS_NO_CONN)

    def test_get_reads_remote_flags(self):
        """SFB 14 reads flags from remote server."""
        server, thread, host, port, remote_cpu = self._start_server()
        remote_cpu.flags._buf[5] = 0xBE
        remote_cpu.flags._buf[6] = 0xEF
        try:
            mgr = S7ConnectionManager()
            mgr.add_connection(1, host, port)

            local_cpu = _MockCpu(conn_mgr=mgr)
            harness = _SFBHarness(SFB14, local_cpu)
            harness.set_field("REQ", 1)
            harness.set_field("REQ_OLD", 0)
            harness.set_field("ID", 1)
            harness.set_field("ADDR_DB", 0)
            harness.set_field("ADDR_AREA", address.AREA_FLAGS)
            harness.set_field("ADDR_START", 5)
            harness.set_field("ADDR_LEN", 2)
            # RD_1: local DB=0, offset=10 → store in flags[10..11]
            harness.set_field("RD_1", (0 << 16) | 10)

            harness.run()

            self.assertEqual(harness.get_field("NDR"), 1)
            self.assertEqual(harness.get_field("ERROR"), 0)
            self.assertEqual(harness.get_field("BUSY"), 0)
            self.assertEqual(local_cpu.statusWord.BIE, 1)
            # Verify data landed in local flags
            self.assertEqual(local_cpu.flags._buf[10], 0xBE)
            self.assertEqual(local_cpu.flags._buf[11], 0xEF)
        finally:
            mgr.close_all()
            self._stop(server, thread)

    def test_edge_detection_blocks_repeat(self):
        """Second call with REQ still high should not re-trigger."""
        server, thread, host, port, remote_cpu = self._start_server()
        remote_cpu.flags._buf[0] = 0xAA
        try:
            mgr = S7ConnectionManager()
            mgr.add_connection(1, host, port)

            local_cpu = _MockCpu(conn_mgr=mgr)
            harness = _SFBHarness(SFB14, local_cpu)

            # First call: rising edge
            harness.set_field("REQ", 1)
            harness.set_field("REQ_OLD", 0)
            harness.set_field("ID", 1)
            harness.set_field("ADDR_DB", 0)
            harness.set_field("ADDR_AREA", address.AREA_FLAGS)
            harness.set_field("ADDR_START", 0)
            harness.set_field("ADDR_LEN", 1)
            harness.set_field("RD_1", (0 << 16) | 0)
            harness.run()
            self.assertEqual(harness.get_field("NDR"), 1)

            # Second call: REQ still high, REQ_OLD now 1
            # (REQ_OLD was updated by the first run)
            harness.run()
            self.assertEqual(harness.get_field("NDR"), 0)
            self.assertEqual(harness.get_field("ERROR"), 0)
        finally:
            mgr.close_all()
            self._stop(server, thread)


# ---------------------------------------------------------------------------
# SFB 15 PUT tests
# ---------------------------------------------------------------------------

class SFB15PutTest(unittest.TestCase):
    """SFB 15 PUT integration tests."""

    def _start_server(self):
        cpu = FakeCpu()
        config = FakeCpuConfig()
        server = S7commServer(cpu=cpu, config=config)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port, cpu

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def test_no_req_edge_clears_outputs(self):
        """Without rising edge, DONE/ERROR/BUSY stay clear."""
        cpu = _MockCpu()
        harness = _SFBHarness(SFB15, cpu)
        harness.set_field("REQ", 0)
        harness.set_field("REQ_OLD", 0)
        harness.run()

        self.assertEqual(harness.get_field("DONE"), 0)
        self.assertEqual(harness.get_field("ERROR"), 0)
        self.assertEqual(harness.get_field("BUSY"), 0)
        self.assertEqual(cpu.statusWord.BIE, 1)

    def test_no_conn_mgr_sets_error(self):
        """If no connection manager, ERROR is set."""
        cpu = _MockCpu(conn_mgr=None)
        harness = _SFBHarness(SFB15, cpu)
        harness.set_field("REQ", 1)
        harness.set_field("REQ_OLD", 0)
        harness.run()

        self.assertEqual(harness.get_field("DONE"), 0)
        self.assertEqual(harness.get_field("ERROR"), 1)
        self.assertEqual(harness.get_field("STATUS"), _STATUS_NO_MGR)

    def test_put_writes_remote_flags(self):
        """SFB 15 writes local data to remote server."""
        server, thread, host, port, remote_cpu = self._start_server()
        try:
            mgr = S7ConnectionManager()
            mgr.add_connection(1, host, port)

            local_cpu = _MockCpu(conn_mgr=mgr)
            # Put data in local flags that we want to send
            local_cpu.flags._buf[20] = 0x12
            local_cpu.flags._buf[21] = 0x34

            harness = _SFBHarness(SFB15, local_cpu)
            harness.set_field("REQ", 1)
            harness.set_field("REQ_OLD", 0)
            harness.set_field("ID", 1)
            harness.set_field("ADDR_DB", 0)
            harness.set_field("ADDR_AREA", address.AREA_FLAGS)
            harness.set_field("ADDR_START", 0)
            harness.set_field("ADDR_LEN", 2)
            # SD_1: local DB=0, offset=20 → read from flags[20..21]
            harness.set_field("SD_1", (0 << 16) | 20)

            harness.run()

            self.assertEqual(harness.get_field("DONE"), 1)
            self.assertEqual(harness.get_field("ERROR"), 0)
            self.assertEqual(harness.get_field("BUSY"), 0)
            self.assertEqual(local_cpu.statusWord.BIE, 1)
            # Verify data arrived at remote
            self.assertEqual(remote_cpu.flags._buf[0], 0x12)
            self.assertEqual(remote_cpu.flags._buf[1], 0x34)
        finally:
            mgr.close_all()
            self._stop(server, thread)

    def test_get_then_put_round_trip(self):
        """Write data to remote with PUT, read it back with GET."""
        server, thread, host, port, remote_cpu = self._start_server()
        try:
            mgr = S7ConnectionManager()
            mgr.add_connection(1, host, port)

            local_cpu = _MockCpu(conn_mgr=mgr)
            # Source data at flags[0..3]
            local_cpu.flags._buf[0] = 0xDE
            local_cpu.flags._buf[1] = 0xAD
            local_cpu.flags._buf[2] = 0xBE
            local_cpu.flags._buf[3] = 0xEF

            # PUT: write flags[0..3] to remote flags[10..13]
            put_harness = _SFBHarness(SFB15, local_cpu)
            put_harness.set_field("REQ", 1)
            put_harness.set_field("REQ_OLD", 0)
            put_harness.set_field("ID", 1)
            put_harness.set_field("ADDR_DB", 0)
            put_harness.set_field("ADDR_AREA", address.AREA_FLAGS)
            put_harness.set_field("ADDR_START", 10)
            put_harness.set_field("ADDR_LEN", 4)
            put_harness.set_field("SD_1", (0 << 16) | 0)
            put_harness.run()
            self.assertEqual(put_harness.get_field("DONE"), 1)

            # GET: read remote flags[10..13] to local flags[100..103]
            get_harness = _SFBHarness(SFB14, local_cpu)
            get_harness.set_field("REQ", 1)
            get_harness.set_field("REQ_OLD", 0)
            get_harness.set_field("ID", 1)
            get_harness.set_field("ADDR_DB", 0)
            get_harness.set_field("ADDR_AREA", address.AREA_FLAGS)
            get_harness.set_field("ADDR_START", 10)
            get_harness.set_field("ADDR_LEN", 4)
            get_harness.set_field("RD_1", (0 << 16) | 100)
            get_harness.run()
            self.assertEqual(get_harness.get_field("NDR"), 1)

            # Verify round-trip
            self.assertEqual(bytes(local_cpu.flags._buf[100:104]),
                             b"\xDE\xAD\xBE\xEF")
        finally:
            mgr.close_all()
            self._stop(server, thread)


if __name__ == "__main__":
    unittest.main()
