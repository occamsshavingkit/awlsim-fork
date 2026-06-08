# -*- coding: utf-8 -*-
"""
Tests for S7ConnectionManager — connection table for SFB 14/15.
"""

import threading
import unittest

from quacks7.s7comm.conn_manager import S7Connection, S7ConnectionManager
from quacks7.s7comm.functions import address
from quacks7.s7comm.server import S7commServer

from quacks7.tests.s7comm.test_server_integration import (
    FakeCpu, FakeCpuConfig, _ServerThread,
)


class ConnectionManagerTest(unittest.TestCase):
    """Unit tests for the connection table."""

    def test_add_and_lookup(self):
        mgr = S7ConnectionManager()
        mgr.add_connection(1, "127.0.0.1", 9102)
        conn = mgr.get_connection(1)
        self.assertIsNotNone(conn)
        self.assertEqual(conn.remote_host, "127.0.0.1")
        self.assertEqual(conn.remote_port, 9102)

    def test_missing_connection_returns_none(self):
        mgr = S7ConnectionManager()
        self.assertIsNone(mgr.get_connection(99))

    def test_from_config_dicts(self):
        cfg = [
            {"id": 1, "remote_host": "10.0.0.1", "remote_port": 102},
            {"id": 2, "remote_host": "10.0.0.2"},
        ]
        mgr = S7ConnectionManager.from_config(cfg)
        self.assertIsNotNone(mgr.get_connection(1))
        self.assertIsNotNone(mgr.get_connection(2))
        self.assertEqual(mgr.get_connection(2).remote_port, 102)

    def test_from_config_pydantic(self):
        """Build from pydantic S7ConnectionEntry models."""
        from quacks7.config.schema import S7ConnectionEntry
        entries = [
            S7ConnectionEntry(id=1, remote_host="192.168.1.10"),
            S7ConnectionEntry(id=2, remote_host="192.168.1.20", remote_port=9102,
                              remote_rack=1, remote_slot=3),
        ]
        mgr = S7ConnectionManager.from_config(entries)
        c1 = mgr.get_connection(1)
        c2 = mgr.get_connection(2)
        self.assertEqual(c1.remote_host, "192.168.1.10")
        self.assertEqual(c1.remote_port, 102)  # default
        self.assertEqual(c2.remote_port, 9102)
        self.assertEqual(c2.remote_rack, 1)
        self.assertEqual(c2.remote_slot, 3)

    def test_close_all(self):
        mgr = S7ConnectionManager()
        mgr.add_connection(1, "127.0.0.1")
        mgr.close_all()  # should not raise even without active connections


class ConnectionReadWriteTest(unittest.TestCase):
    """Integration: S7Connection reads/writes against a live server."""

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

    def test_read_via_connection(self):
        """S7Connection.read_var() fetches data from remote server."""
        server, thread, host, port, cpu = self._start_server()
        cpu.flags._buf[5] = 0xBE
        try:
            conn = S7Connection(1, host, port)
            results = conn.read_var([
                (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 5, 0),
            ])
            self.assertEqual(results[0], b"\xBE")
        finally:
            conn.close()
            self._stop(server, thread)

    def test_write_via_connection(self):
        """S7Connection.write_var() sends data to remote server."""
        server, thread, host, port, cpu = self._start_server()
        try:
            conn = S7Connection(1, host, port)
            rcs = conn.write_var([
                ((address.TS_BYTE, 1, 0, address.AREA_FLAGS, 10, 0),
                 b"\xCD"),
            ])
            self.assertEqual(rcs[0], address.RC_SUCCESS)
            self.assertEqual(cpu.flags._buf[10], 0xCD)
        finally:
            conn.close()
            self._stop(server, thread)

    def test_lazy_connect(self):
        """Connection is established lazily on first I/O."""
        server, thread, host, port, cpu = self._start_server()
        try:
            conn = S7Connection(1, host, port)
            self.assertIsNone(conn._client)  # not connected yet
            conn.read_var([
                (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 0, 0),
            ])
            self.assertIsNotNone(conn._client)  # now connected
        finally:
            conn.close()
            self._stop(server, thread)

    def test_read_write_round_trip(self):
        """Write then read via the same connection."""
        server, thread, host, port, cpu = self._start_server()
        try:
            conn = S7Connection(1, host, port)
            conn.write_var([
                ((address.TS_BYTE, 2, 0, address.AREA_FLAGS, 0, 0),
                 b"\xAB\xCD"),
            ])
            results = conn.read_var([
                (address.TS_BYTE, 2, 0, address.AREA_FLAGS, 0, 0),
            ])
            self.assertEqual(results[0], b"\xAB\xCD")
        finally:
            conn.close()
            self._stop(server, thread)

    def test_exposes_client_owned_session_lifecycle(self):
        """S7Connection exposes the active S7Client session without mirroring it."""
        server, thread, host, port, cpu = self._start_server()
        try:
            conn = S7Connection(1, host, port)
            self.assertIsNone(conn.session)
            self.assertFalse(hasattr(conn, "accepted_route"))

            conn.read_var([
                (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 0, 0),
            ])
            session = conn.session
            self.assertIs(session, conn._client._session)
            self.assertTrue(session.is_ready)

            session.configure_redundant_routes(
                expected_role="active",
                active_tsap=session.tsap_local,
                standby_tsap=b"\x01\x23",
                evidence_ref="EV-001:s7-400h-route-validation",
            )
            session.validate_redundant_route(
                route_source="TSAP",
                redundancy_id=0x0000,
            )
            accepted = session.accepted_route

            conn.write_var([
                ((address.TS_BYTE, 1, 0, address.AREA_FLAGS, 1, 0),
                 b"\x5A"),
            ])
            self.assertIs(conn.session, session)
            self.assertIs(session.accepted_route, accepted)

            conn.close()
            self.assertIsNone(conn.session)

            conn.read_var([
                (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 1, 0),
            ])
            self.assertIsNot(conn.session, session)
            self.assertTrue(conn.session.is_ready)
            self.assertIsNone(conn.session.accepted_route)
        finally:
            conn.close()
            self._stop(server, thread)


if __name__ == "__main__":
    unittest.main()
