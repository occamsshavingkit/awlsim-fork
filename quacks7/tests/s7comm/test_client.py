# -*- coding: utf-8 -*-
"""
Integration test for S7Client — connects to a local S7commServer and
exercises Read Var / Write Var round-trips.
"""

import threading
import time
import unittest

from quacks7.s7comm.client import S7Client, S7ClientError
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import address
from quacks7.s7comm.server import S7commServer

# Reuse FakeCpu/FakeCpuConfig from the server integration test.
from quacks7.tests.s7comm.test_server_integration import (
    FakeCpu, FakeCpuConfig, _ServerThread,
)


class _NoIoSocket(object):
    def __init__(self):
        self.sent = []
        self.closed = False

    def sendall(self, data):
        self.sent.append(data)
        raise AssertionError("operation attempted network I/O")

    def close(self):
        self.closed = True


class S7ClientIntegrationTest(unittest.TestCase):
    """End-to-end client ↔ server tests."""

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

    def test_connect_disconnect(self):
        """Client connects, negotiates, and disconnects cleanly."""
        server, thread, host, port, cpu = self._start_server()
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port, rack=0, slot=2)
            self.assertTrue(client.connected)
            client.disconnect()
            self.assertFalse(client.connected)
        finally:
            self._stop(server, thread)

    def test_read_var_byte(self):
        """Read a single merker byte via S7Client."""
        server, thread, host, port, cpu = self._start_server()
        cpu.flags._buf[10] = 0xAB
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                results = client.read_var([
                    (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 10, 0),
                ])
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0], b"\xAB")
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_read_var_word(self):
        """Read a merker word (2 bytes)."""
        server, thread, host, port, cpu = self._start_server()
        cpu.flags._buf[20] = 0x12
        cpu.flags._buf[21] = 0x34
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                results = client.read_var([
                    (address.TS_BYTE, 2, 0, address.AREA_FLAGS, 20, 0),
                ])
                self.assertEqual(results[0], b"\x12\x34")
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_write_var_byte(self):
        """Write a merker byte and verify it landed."""
        server, thread, host, port, cpu = self._start_server()
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                rcs = client.write_var([
                    ((address.TS_BYTE, 1, 0, address.AREA_FLAGS, 30, 0),
                     b"\x99"),
                ])
                self.assertEqual(rcs[0], address.RC_SUCCESS)
                self.assertEqual(cpu.flags._buf[30], 0x99)
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_write_read_round_trip(self):
        """Write a value, then read it back."""
        server, thread, host, port, cpu = self._start_server()
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                # Write MW10 = 0x1234 (FakeMemory is 32 bytes)
                client.write_var([
                    ((address.TS_BYTE, 2, 0, address.AREA_FLAGS, 10, 0),
                     b"\x12\x34"),
                ])
                # Read it back
                results = client.read_var([
                    (address.TS_BYTE, 2, 0, address.AREA_FLAGS, 10, 0),
                ])
                self.assertEqual(results[0], b"\x12\x34")
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_multi_item_read(self):
        """Read multiple items in one request."""
        server, thread, host, port, cpu = self._start_server()
        cpu.flags._buf[0] = 0xAA
        cpu.flags._buf[1] = 0xBB
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                results = client.read_var([
                    (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 0, 0),
                    (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 1, 0),
                ])
                self.assertEqual(len(results), 2)
                self.assertEqual(results[0], b"\xAA")
                self.assertEqual(results[1], b"\xBB")
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_connect_twice_raises(self):
        """Connecting when already connected raises."""
        server, thread, host, port, cpu = self._start_server()
        try:
            client = S7Client(timeout=2.0)
            client.connect(host, port)
            try:
                with self.assertRaises(S7ClientError):
                    client.connect(host, port)
            finally:
                client.disconnect()
        finally:
            self._stop(server, thread)

    def test_read_before_connect_raises(self):
        """Reading before connect raises."""
        client = S7Client()
        with self.assertRaises(S7ClientError):
            client.read_var([
                (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 0, 0),
            ])

    def test_operations_require_setup_completion(self):
        """S7 operations are rejected until Setup Communication completes."""
        client = S7Client()
        fake_sock = _NoIoSocket()
        client._sock = fake_sock

        operations = (
            lambda: client.read_var([
                (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 0, 0),
            ]),
            lambda: client.write_var([
                ((address.TS_BYTE, 1, 0, address.AREA_FLAGS, 0, 0), b"\x01"),
            ]),
            lambda: client.read_szl(0x0011),
        )
        for operation in operations:
            with self.assertRaisesRegex(
                    S7ClientError, "Setup Communication"):
                operation()

        self.assertEqual(fake_sock.sent, [])

    def test_client_outbound_queue_overflow_rejects_before_send(self):
        """Outbound JOB registration enforces negotiated max_amq_calling."""
        client = S7Client()
        fake_sock = _NoIoSocket()
        client._sock = fake_sock
        client._session.on_cotp_connected(
            local_ref=0x0001,
            remote_ref=0x0100,
            local_tsap=S7Client.DEFAULT_SRC_TSAP,
            remote_tsap=b"\x01\x02",
        )
        client._session.on_setup_comm(
            pdu_size=480,
            max_amq_calling=1,
            max_amq_called=1,
        )
        client._session.register_outstanding_job(
            pdu_ref=0x2201,
            operation="existing_read",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=5.0,
            direction="client_outbound",
        )

        with self.assertRaisesRegex(S7ClientError, "max_amq_calling"):
            client.read_var([
                (address.TS_BYTE, 1, 0, address.AREA_FLAGS, 0, 0),
            ])

        self.assertEqual(fake_sock.sent, [])


if __name__ == "__main__":
    unittest.main()
