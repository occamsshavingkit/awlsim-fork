# -*- coding: utf-8 -*-
#
# QuackS7 -- Phase 5 criterion 13: S7comm client connects, reads
# variables, reads SZL 0x0011 (module identification), and reads the
# diagnostic buffer (SZL 0x00A0) with QuackS7-generated entries.
#
# Exercises the full client-server round trip over a real TCP socket,
# proving that Simatic Manager (or any S7comm tool) can:
#   - connect and negotiate a session
#   - read process variables
#   - query the CPU identification (order number + firmware version)
#   - read the diagnostic buffer and see user-generated entries
#
# Uses FakeCpu and FakeCpuConfig from test_server_integration.py.
#

import struct
import unittest

from quacks7.s7comm.client import S7Client, S7ClientError, SzlResult
from quacks7.s7comm.functions import address
from quacks7.s7comm.server import S7commServer
from quacks7.s7comm.szl.diagbuf import SZL_00A0_RECORD_SIZE, SZL_ID_DIAG_BUFFER
from quacks7.s7comm.szl.identification import (
    DEFAULT_ORDER_NUMBER,
    MLFB_SIZE,
    SZL_0011_RECORD_SIZE,
    SZL_ID_MODULE_IDENT,
)
from quacks7.s7comm.szl.mode import (
    MODE_RUN,
    MODE_STOP,
    SZL_0124_RECORD_SIZE,
    SZL_ID_MODE,
)

from quacks7.tests.s7comm.test_server_integration import (
    FakeCpu,
    FakeCpuConfig,
    _ServerThread,
)


def _make_diag_entry(event_id, timestamp_bytes=None):
    """Build a 20-byte diagnostic buffer entry.

    Layout (per SFC_e ch 13.4):
      bytes 0-1:  event ID (WORD, big-endian)
      bytes 2-19: timestamp + additional info (zero-filled here)
    """
    rec = bytearray(SZL_00A0_RECORD_SIZE)
    struct.pack_into(">H", rec, 0, event_id)
    if timestamp_bytes is not None:
        rec[2:2 + len(timestamp_bytes)] = timestamp_bytes[:18]
    return bytes(rec)


class DiagClientBaselineTest(unittest.TestCase):
    """Baseline: client connects, reads variables, disconnects."""

    def _start_server(self, cpu=None, config=None, diag_buffer=None):
        cpu = cpu or FakeCpu()
        config = config or FakeCpuConfig()
        server = S7commServer(
            cpu=cpu, config=config, diag_buffer=diag_buffer)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port, cpu

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def test_connect_read_var_disconnect(self):
        """Client can connect, read a merker byte, and disconnect."""
        cpu = FakeCpu()
        cpu.flags._buf[5] = 0x77
        server, thread, host, port, _ = self._start_server(cpu=cpu)
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port, rack=0, slot=2)
            try:
                self.assertTrue(client.connected)
                results = client.read_var([
                    (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 5, 0),
                ])
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0], b"\x77")
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)


class DiagClientSzl0011Test(unittest.TestCase):
    """Read SZL 0x0011 (module identification) via S7Client.read_szl()."""

    def _start_server(self, config=None):
        cpu = FakeCpu()
        config = config or FakeCpuConfig()
        server = S7commServer(cpu=cpu, config=config)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def test_read_szl_0011_index_1_returns_plcsim_mlfb(self):
        """SZL 0x0011 index 0x0001 returns PLCSIM verbatim bytes."""
        # Identity is static (not config-driven); config arg is ignored.
        config = FakeCpuConfig(order_number="6ES7 416-3ER05-0AB0")
        server, thread, host, port = self._start_server(config=config)
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                result = client.read_szl(SZL_ID_MODULE_IDENT, 0x0001)
                self.assertIsInstance(result, SzlResult)
                self.assertEqual(result.szl_id, SZL_ID_MODULE_IDENT)
                self.assertEqual(result.szl_index, 0x0001)
                self.assertEqual(result.lenthdr, SZL_0011_RECORD_SIZE)
                self.assertEqual(len(result.records), 1)

                rec = result.records[0]
                self.assertEqual(len(rec), SZL_0011_RECORD_SIZE)
                self.assertEqual(struct.unpack(">H", rec[:2])[0], 0x0001)
                # PLCSIM verbatim: MLFB = "6ES7 841-0CC05-0YA5 "
                mlfb = rec[2:2 + MLFB_SIZE]
                self.assertTrue(
                    mlfb.startswith(DEFAULT_ORDER_NUMBER.encode("ascii")),
                    f"MLFB must be PLCSIM identity, got: {mlfb!r}")
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_read_szl_0011_index_7_returns_plcsim_firmware(self):
        """SZL 0x0011 index 0x0007 returns PLCSIM verbatim bytes (V5.6)."""
        # Identity is static; config firmware_version arg is ignored.
        config = FakeCpuConfig(firmware_version="V4.2.1")
        server, thread, host, port = self._start_server(config=config)
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                result = client.read_szl(SZL_ID_MODULE_IDENT, 0x0007)
                self.assertEqual(len(result.records), 1)

                rec = result.records[0]
                # PLCSIM verbatim: Ausbg1=0x5605 (V5.6), Ausbg2=0x0408
                ausbg1 = struct.unpack(">H", rec[24:26])[0]
                self.assertEqual(ausbg1, 0x5605)
                ausbg2 = struct.unpack(">H", rec[26:28])[0]
                self.assertEqual(ausbg2, 0x0408)
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_read_szl_0011_default_order_number(self):
        """Identity is always PLCSIM verbatim regardless of config."""
        config = FakeCpuConfig()
        config.order_number = None
        server, thread, host, port = self._start_server(config=config)
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                result = client.read_szl(SZL_ID_MODULE_IDENT, 0x0001)
                rec = result.records[0]
                mlfb = rec[2:2 + MLFB_SIZE]
                self.assertTrue(
                    mlfb.startswith(DEFAULT_ORDER_NUMBER.encode("ascii")),
                    f"Expected PLCSIM MLFB, got: {mlfb!r}")
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_read_szl_unknown_id_raises(self):
        """Requesting an unknown SZL ID raises S7ClientError."""
        server, thread, host, port = self._start_server()
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                with self.assertRaises(S7ClientError) as cm:
                    client.read_szl(0xDEAD, 0x0000)
                self.assertIn("0xD202", str(cm.exception))
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)


class DiagClientSzl00A0Test(unittest.TestCase):
    """Read SZL 0x00A0 (diagnostic buffer) via S7Client.read_szl()."""

    def _start_server(self, diag_buffer=None, config=None):
        cpu = FakeCpu()
        config = config or FakeCpuConfig()
        server = S7commServer(
            cpu=cpu, config=config, diag_buffer=diag_buffer)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def test_empty_diag_buffer(self):
        """Empty diag buffer returns zero records."""
        server, thread, host, port = self._start_server(diag_buffer=[])
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                result = client.read_szl(SZL_ID_DIAG_BUFFER, 0x0000)
                self.assertEqual(result.szl_id, SZL_ID_DIAG_BUFFER)
                self.assertEqual(len(result.records), 0)
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_diag_buffer_with_entries(self):
        """Diag buffer entries are returned newest-first."""
        entries = [
            _make_diag_entry(0x0001),
            _make_diag_entry(0x0002),
            _make_diag_entry(0x0003),
        ]
        server, thread, host, port = self._start_server(diag_buffer=entries)
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                result = client.read_szl(SZL_ID_DIAG_BUFFER, 0x0000)
                self.assertEqual(result.szl_id, SZL_ID_DIAG_BUFFER)
                self.assertEqual(result.lenthdr, SZL_00A0_RECORD_SIZE)
                self.assertEqual(len(result.records), 3)

                # Newest first: event_id 0x0003, 0x0002, 0x0001.
                ids = [struct.unpack(">H", r[:2])[0] for r in result.records]
                self.assertEqual(ids, [0x0003, 0x0002, 0x0001])
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_diag_buffer_quacks7_generated_entries(self):
        """Entries generated by QuackS7 (SFC 52 WR_USMSG style) are
        readable through the S7comm wire protocol.

        This simulates what criterion 13 requires: user-generated
        diagnostic messages written via SFC 52 are visible to an
        S7comm client polling the diagnostic buffer.
        """
        # Simulate QuackS7-generated entries with realistic event IDs.
        # Event class 0xA (user diagnostic) + event number.
        user_event_1 = _make_diag_entry(0xA001)  # User event 1.
        user_event_2 = _make_diag_entry(0xA002)  # User event 2.
        system_event = _make_diag_entry(0x4100)   # System: CPU RUN.

        entries = [system_event, user_event_1, user_event_2]
        server, thread, host, port = self._start_server(diag_buffer=entries)
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                result = client.read_szl(SZL_ID_DIAG_BUFFER, 0x0000)
                self.assertEqual(len(result.records), 3)

                # Verify all three events are present (newest first).
                ids = [struct.unpack(">H", r[:2])[0] for r in result.records]
                self.assertEqual(ids, [0xA002, 0xA001, 0x4100])

                # Each record is exactly 20 bytes.
                for rec in result.records:
                    self.assertEqual(len(rec), SZL_00A0_RECORD_SIZE)
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_diag_buffer_caps_at_21(self):
        """More than 21 entries are truncated to the newest 21."""
        entries = [_make_diag_entry(i) for i in range(30)]
        server, thread, host, port = self._start_server(diag_buffer=entries)
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                result = client.read_szl(SZL_ID_DIAG_BUFFER, 0x0000)
                self.assertEqual(len(result.records), 21)
                # Newest 21 entries in reverse: 29, 28, ..., 9.
                ids = [struct.unpack(">H", r[:2])[0]
                       for r in result.records]
                self.assertEqual(ids, list(range(29, 8, -1)))
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)


class DiagClientModeTest(unittest.TestCase):
    """Read SZL 0x0124 (operating mode) via S7Client.read_szl()."""

    def _start_server(self, config=None):
        cpu = FakeCpu()
        config = config or FakeCpuConfig()
        server = S7commServer(cpu=cpu, config=config)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port, server

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def test_mode_reports_run(self):
        """Default mode is RUN."""
        server, thread, host, port, srv = self._start_server()
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                result = client.read_szl(SZL_ID_MODE, 0x0000)
                self.assertEqual(len(result.records), 1)
                rec = result.records[0]
                self.assertEqual(len(rec), SZL_0124_RECORD_SIZE)
                # Byte 2 is the current mode.
                self.assertEqual(rec[2], MODE_RUN)
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_mode_reports_stop_after_stop(self):
        """After PLC Stop, mode switches to STOP."""
        server, thread, host, port, srv = self._start_server()
        try:
            # Manually set the run controller to STOP.
            srv.run_controller.state = "stop"
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                result = client.read_szl(SZL_ID_MODE, 0x0000)
                rec = result.records[0]
                self.assertEqual(rec[2], MODE_STOP)
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)


class DiagClientFullSessionTest(unittest.TestCase):
    """Full session: connect, read var, read SZL 0x0011, read diag buf,
    read mode, disconnect. This is the Phase 5 criterion 13 acceptance
    proof.
    """

    def test_full_diagnostic_session(self):
        """Complete diagnostic session exercising all criterion 13 paths."""
        cpu = FakeCpu()
        cpu.flags._buf[0] = 0xDE
        cpu.flags._buf[1] = 0xAD

        config = FakeCpuConfig(
            order_number="6ES7 416-3ER05-0AB0",
            firmware_version="V6.0.3",
        )

        diag_entries = [
            _make_diag_entry(0x4100),  # CPU transition to RUN.
            _make_diag_entry(0xA001),  # User diagnostic message 1.
            _make_diag_entry(0xA002),  # User diagnostic message 2.
        ]

        server = S7commServer(
            cpu=cpu, config=config, diag_buffer=diag_entries)
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()

        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port, rack=0, slot=2)
            try:
                # -- Step 1: Read variables (baseline) --
                results = client.read_var([
                    (address.TS_BYTE, 2, 0, address.AREA_FLAGS, 0, 0),
                ])
                self.assertEqual(results[0], b"\xDE\xAD")

                # -- Step 2: Read SZL 0x0011 (module identification) --
                ident = client.read_szl(SZL_ID_MODULE_IDENT, 0x0001)
                self.assertEqual(ident.szl_id, SZL_ID_MODULE_IDENT)
                self.assertEqual(len(ident.records), 1)
                mlfb = ident.records[0][2:2 + MLFB_SIZE]
                # PLCSIM verbatim identity (config order_number ignored)
                self.assertTrue(mlfb.startswith(DEFAULT_ORDER_NUMBER.encode("ascii")))

                # Firmware version via index 0x0007: PLCSIM Ausbg1=0x5605
                fw = client.read_szl(SZL_ID_MODULE_IDENT, 0x0007)
                ausbg1 = struct.unpack(">H", fw.records[0][24:26])[0]
                self.assertEqual(ausbg1, 0x5605)

                # -- Step 3: Read SZL 0x00A0 (diagnostic buffer) --
                diag = client.read_szl(SZL_ID_DIAG_BUFFER, 0x0000)
                self.assertEqual(diag.szl_id, SZL_ID_DIAG_BUFFER)
                self.assertEqual(len(diag.records), 3)
                event_ids = [struct.unpack(">H", r[:2])[0]
                             for r in diag.records]
                # Newest first.
                self.assertEqual(event_ids, [0xA002, 0xA001, 0x4100])
                # Verify user events are present.
                self.assertIn(0xA001, event_ids)
                self.assertIn(0xA002, event_ids)

                # -- Step 4: Read SZL 0x0124 (operating mode) --
                mode = client.read_szl(SZL_ID_MODE, 0x0000)
                self.assertEqual(mode.records[0][2], MODE_RUN)

            finally:
                client.disconnect()
        finally:
            thread.stop()
            thread.join(timeout=2.0)
            server.close()


if __name__ == "__main__":
    unittest.main()
