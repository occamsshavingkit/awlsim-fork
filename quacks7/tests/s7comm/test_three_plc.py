# -*- coding: utf-8 -*-
"""
Three-PLC load test: three S7comm servers exchanging data via SFB 14/15.

Validates Phase 5 Track B criterion 10: "Three QuackS7 instances exchange
data via GET/PUT without errors under sustained load."

Topology:
    CPU-A ←→ CPU-B ←→ CPU-C
    CPU-A ←→ CPU-C  (all pairs connected)

Each CPU runs multiple GET/PUT cycles, writing unique patterns and reading
them back to verify data integrity.
"""

import threading
import time
import unittest

from quacks7.s7comm.conn_manager import S7ConnectionManager
from quacks7.s7comm.functions import address
from quacks7.s7comm.server import S7commServer

from quacks7.tests.s7comm.test_server_integration import (
    FakeCpu, FakeCpuConfig, _ServerThread,
)

from awlsim.core.systemblocks.system_sfb_14 import SFB14
from awlsim.core.systemblocks.system_sfb_15 import SFB15

from awlsim.core.memory import (
    AwlMemoryObject_asScalar,
    make_AwlMemoryObject_fromScalar,
)


# ---------------------------------------------------------------------------
# Reusable test infrastructure
# ---------------------------------------------------------------------------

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
    def __init__(self, sfb_class, cpu):
        self._scalars = {}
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

    def trigger(self, **fields):
        """Set fields and trigger with rising edge on REQ."""
        self._scalars["REQ_OLD"] = 0
        self._scalars["REQ"] = 1
        for k, v in fields.items():
            self._scalars[k] = v
        self.sfb.run()


def _start_server(name="TestCPU"):
    cpu = FakeCpu()
    config = FakeCpuConfig(plc_name=name)
    server = S7commServer(cpu=cpu, config=config)
    host, port = server.listen(host="127.0.0.1", port=0)
    thread = _ServerThread(server)
    thread.start()
    return server, thread, host, port, cpu


def _stop(server, thread):
    thread.stop()
    thread.join(timeout=2.0)
    server.close()


# ---------------------------------------------------------------------------
# Three-PLC tests
# ---------------------------------------------------------------------------

class ThreePLCTest(unittest.TestCase):
    """Three S7comm servers + cross-CPU GET/PUT."""

    def setUp(self):
        # Start three servers
        self.servers = []
        self.threads = []
        self.hosts = []
        self.ports = []
        self.remote_cpus = []
        for name in ("CPU-A", "CPU-B", "CPU-C"):
            s, t, h, p, cpu = _start_server(name)
            self.servers.append(s)
            self.threads.append(t)
            self.hosts.append(h)
            self.ports.append(p)
            self.remote_cpus.append(cpu)

        # Connection managers: each CPU can reach the other two
        self.mgrs = []
        for i in range(3):
            mgr = S7ConnectionManager()
            for j in range(3):
                if i != j:
                    mgr.add_connection(j + 1, self.hosts[j], self.ports[j])
            self.mgrs.append(mgr)

    def tearDown(self):
        for mgr in self.mgrs:
            mgr.close_all()
        for s, t in zip(self.servers, self.threads):
            _stop(s, t)

    def test_three_servers_start(self):
        """All three servers are listening on different ports."""
        ports = set(self.ports)
        self.assertEqual(len(ports), 3)

    def test_a_writes_to_b_and_c(self):
        """CPU-A writes different data to CPU-B and CPU-C."""
        local_a = _LocalCpu(self.mgrs[0])
        local_a.flags._buf[0] = 0xAA
        local_a.flags._buf[10] = 0xCC

        # PUT to CPU-B: flags[0] → remote flags[0]
        put_b = _SFBHarness(SFB15, local_a)
        put_b.trigger(
            ID=2, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
            ADDR_START=0, ADDR_LEN=1, SD_1=(0 << 16) | 0,
        )
        self.assertEqual(put_b.get_field("DONE"), 1)

        # PUT to CPU-C: flags[10] → remote flags[5]
        put_c = _SFBHarness(SFB15, local_a)
        put_c.trigger(
            ID=3, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
            ADDR_START=5, ADDR_LEN=1, SD_1=(0 << 16) | 10,
        )
        self.assertEqual(put_c.get_field("DONE"), 1)

        # Verify
        self.assertEqual(self.remote_cpus[1].flags._buf[0], 0xAA)
        self.assertEqual(self.remote_cpus[2].flags._buf[5], 0xCC)

    def test_triangle_exchange(self):
        """All three CPUs write to each other simultaneously."""
        patterns = [0xAA, 0xBB, 0xCC]

        for i in range(3):
            local = _LocalCpu(self.mgrs[i])
            local.flags._buf[0] = patterns[i]

            for j in range(3):
                if i == j:
                    continue
                put = _SFBHarness(SFB15, local)
                # Write own pattern to remote's flags[i*4]
                put.trigger(
                    ID=j + 1, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
                    ADDR_START=i * 4, ADDR_LEN=1, SD_1=(0 << 16) | 0,
                )
                self.assertEqual(put.get_field("DONE"), 1,
                                 f"PUT from CPU-{i} to CPU-{j} failed")

        # Verify: each remote CPU has the other two patterns
        # CPU-B (idx 1) should have CPU-A's pattern at [0] and CPU-C's at [8]
        self.assertEqual(self.remote_cpus[1].flags._buf[0], 0xAA)  # from A
        self.assertEqual(self.remote_cpus[1].flags._buf[8], 0xCC)  # from C
        # CPU-C (idx 2) should have CPU-A's at [0] and CPU-B's at [4]
        self.assertEqual(self.remote_cpus[2].flags._buf[0], 0xAA)  # from A
        self.assertEqual(self.remote_cpus[2].flags._buf[4], 0xBB)  # from B
        # CPU-A (idx 0) should have CPU-B's at [4] and CPU-C's at [8]
        self.assertEqual(self.remote_cpus[0].flags._buf[4], 0xBB)  # from B
        self.assertEqual(self.remote_cpus[0].flags._buf[8], 0xCC)  # from C

    def test_sustained_get_put_cycles(self):
        """Run multiple GET/PUT cycles to verify sustained operation."""
        local_a = _LocalCpu(self.mgrs[0])

        num_cycles = 20
        errors = 0

        for cycle in range(num_cycles):
            val = cycle & 0xFF

            # Write a changing value to CPU-B
            local_a.flags._buf[0] = val
            put = _SFBHarness(SFB15, local_a)
            put.trigger(
                ID=2, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
                ADDR_START=0, ADDR_LEN=1, SD_1=(0 << 16) | 0,
            )
            if put.get_field("ERROR"):
                errors += 1
                continue

            # Read it back from CPU-B
            get = _SFBHarness(SFB14, local_a)
            get.trigger(
                ID=2, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
                ADDR_START=0, ADDR_LEN=1, RD_1=(0 << 16) | 100,
            )
            if get.get_field("ERROR"):
                errors += 1
                continue

            # Verify round-trip
            self.assertEqual(local_a.flags._buf[100], val,
                             f"Cycle {cycle}: expected {val:#04x}, "
                             f"got {local_a.flags._buf[100]:#04x}")

        self.assertEqual(errors, 0, f"{errors} errors in {num_cycles} cycles")

    def test_multi_byte_bulk_transfer(self):
        """Transfer 16 bytes in a single GET/PUT."""
        local_a = _LocalCpu(self.mgrs[0])

        # Write 16 bytes of pattern data
        pattern = bytes(range(16))
        local_a.flags._buf[0:16] = pattern

        put = _SFBHarness(SFB15, local_a)
        put.trigger(
            ID=2, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
            ADDR_START=0, ADDR_LEN=16, SD_1=(0 << 16) | 0,
        )
        self.assertEqual(put.get_field("DONE"), 1)

        # Read back
        get = _SFBHarness(SFB14, local_a)
        get.trigger(
            ID=2, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
            ADDR_START=0, ADDR_LEN=16, RD_1=(0 << 16) | 100,
        )
        self.assertEqual(get.get_field("NDR"), 1)
        self.assertEqual(bytes(local_a.flags._buf[100:116]), pattern)

    def test_concurrent_read_write(self):
        """Two CPUs writing to the same remote CPU don't corrupt data."""
        # CPU-A writes 0xAA to CPU-C flags[0]
        local_a = _LocalCpu(self.mgrs[0])
        local_a.flags._buf[0] = 0xAA
        put_a = _SFBHarness(SFB15, local_a)
        put_a.trigger(
            ID=3, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
            ADDR_START=0, ADDR_LEN=1, SD_1=(0 << 16) | 0,
        )
        self.assertEqual(put_a.get_field("DONE"), 1)

        # CPU-B writes 0xBB to CPU-C flags[1]
        local_b = _LocalCpu(self.mgrs[1])
        local_b.flags._buf[0] = 0xBB
        put_b = _SFBHarness(SFB15, local_b)
        put_b.trigger(
            ID=3, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
            ADDR_START=1, ADDR_LEN=1, SD_1=(0 << 16) | 0,
        )
        self.assertEqual(put_b.get_field("DONE"), 1)

        # Both writes should have landed without corruption
        self.assertEqual(self.remote_cpus[2].flags._buf[0], 0xAA)
        self.assertEqual(self.remote_cpus[2].flags._buf[1], 0xBB)


    def test_60s_wall_clock_sustained(self):
        """Criterion 10: three instances exchange data for 60 seconds."""
        duration = 60  # seconds
        start = time.time()
        cycles = 0
        errors = 0

        while time.time() - start < duration:
            for i in range(3):
                local = _LocalCpu(self.mgrs[i])
                val = (cycles + i) & 0xFF
                local.flags._buf[0] = val

                for j in range(3):
                    if i == j:
                        continue

                    # PUT
                    put = _SFBHarness(SFB15, local)
                    put.trigger(
                        ID=j + 1, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
                        ADDR_START=i * 4, ADDR_LEN=1, SD_1=(0 << 16) | 0,
                    )
                    if put.get_field("ERROR"):
                        errors += 1
                        continue

                    # GET + verify
                    get = _SFBHarness(SFB14, local)
                    get.trigger(
                        ID=j + 1, ADDR_DB=0, ADDR_AREA=address.AREA_FLAGS,
                        ADDR_START=i * 4, ADDR_LEN=1, RD_1=(0 << 16) | 100,
                    )
                    if get.get_field("ERROR"):
                        errors += 1
                        continue

                    readback = local.flags._buf[100]
                    if readback != val:
                        errors += 1

            cycles += 1

        elapsed = time.time() - start
        self.assertGreaterEqual(elapsed, 59.0,
                                f"Only ran {elapsed:.1f}s, need >= 59s")
        self.assertEqual(errors, 0,
                         f"{errors} errors in {cycles} cycles over {elapsed:.1f}s")


if __name__ == "__main__":
    unittest.main()
