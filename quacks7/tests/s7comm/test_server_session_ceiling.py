# -*- coding: utf-8 -*-
#
# QuackS7 — Unit tests for the concurrent-session ceiling on the
# S7comm server.
#
# Covers UB-0034: per ADR-0085 + Q-MAC-010 (strict-OSADL ratification
# 2026-04-26) the server accepts at most 16 concurrent sessions and
# rejects the 17th. Rejection is delivered as an immediate TCP-level
# close on accept (equivalent to S7 error class 0x85 "resource
# unavailable"; the probe + ADR explicitly accept TCP RST as the
# rejection signal at this handshake stage). Decrement of the
# session counter on disconnect releases a slot for a new accept.
#

import socket
import threading
import time
import unittest

from quacks7.s7comm.server import S7commServer


class _ServerThread(threading.Thread):
    """Pump server.poll() at 20 Hz until stop() is called."""

    def __init__(self, server):
        super().__init__(daemon=True)
        self.server = server
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    def run(self):
        while not self._stop_event.is_set():
            try:
                self.server.poll(timeout=0.05)
            except Exception:  # noqa: BLE001
                pass


class ServerSessionCeilingTest(unittest.TestCase):

    # Use a smaller ceiling for the tests so they stay fast and stable
    # without hammering 17 sockets at OS level. The behaviour is the
    # same; the exact integer is parameterised.
    CEILING = 4

    def _start_server(self):
        server = S7commServer()
        server.MAX_CONCURRENT_SESSIONS = self.CEILING
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def _wait_until(self, predicate, timeout_s=2.0):
        end = time.monotonic() + timeout_s
        while time.monotonic() < end:
            if predicate():
                return True
            time.sleep(0.01)
        return False

    def test_server_accepts_up_to_ceiling(self):
        """Sessions 1..N succeed and increment the active counter."""
        server, thread, host, port = self._start_server()
        clients = []
        try:
            for _ in range(self.CEILING):
                sock = socket.socket(
                    socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2.0)
                sock.connect((host, port))
                clients.append(sock)
            self.assertTrue(self._wait_until(
                lambda: server._active_session_count == self.CEILING),
                "Active session count did not reach ceiling")
            self.assertEqual(
                len(server._connections), self.CEILING)
        finally:
            for s in clients:
                s.close()
            self._stop(server, thread)

    def test_server_rejects_session_above_ceiling(self):
        """The (CEILING+1)-th accept closes the socket immediately;
        the connecting client observes EOF on its first recv."""
        server, thread, host, port = self._start_server()
        clients = []
        try:
            for _ in range(self.CEILING):
                sock = socket.socket(
                    socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2.0)
                sock.connect((host, port))
                clients.append(sock)
            # Wait until the server has consumed all CEILING accepts.
            self.assertTrue(self._wait_until(
                lambda: server._active_session_count == self.CEILING))

            # The (CEILING+1)-th client connects (TCP succeeds at the
            # OS level) but the server's _accept closes immediately,
            # so the first blocking recv returns 0 bytes (EOF).
            extra = socket.socket(
                socket.AF_INET, socket.SOCK_STREAM)
            extra.settimeout(2.0)
            try:
                extra.connect((host, port))
                # Give the server a tick to run _accept.
                self.assertTrue(self._wait_until(
                    lambda: True, timeout_s=0.2))
                data = extra.recv(1)
                self.assertEqual(
                    data, b"",
                    "Server must close the (CEILING+1)-th socket; "
                    "expected EOF on recv")
            finally:
                extra.close()

            # Active count did not grow past the ceiling.
            self.assertEqual(
                server._active_session_count, self.CEILING)
            self.assertEqual(
                len(server._connections), self.CEILING)
        finally:
            for s in clients:
                s.close()
            self._stop(server, thread)

    def test_server_session_count_decrements_on_disconnect(self):
        """Closing a client frees a slot — a new accept beyond the
        original ceiling now succeeds and re-fills the slot."""
        server, thread, host, port = self._start_server()
        clients = []
        try:
            for _ in range(self.CEILING):
                sock = socket.socket(
                    socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2.0)
                sock.connect((host, port))
                clients.append(sock)
            self.assertTrue(self._wait_until(
                lambda: server._active_session_count == self.CEILING))

            # Close one client. Server's poll() will see the FD-
            # readable + zero-byte recv and call _drop, decrementing
            # the counter.
            clients[0].close()
            self.assertTrue(self._wait_until(
                lambda: server._active_session_count
                == self.CEILING - 1),
                "Counter did not decrement after client disconnect")

            # New accept now succeeds.
            new_sock = socket.socket(
                socket.AF_INET, socket.SOCK_STREAM)
            new_sock.settimeout(2.0)
            new_sock.connect((host, port))
            clients.append(new_sock)
            self.assertTrue(self._wait_until(
                lambda: server._active_session_count == self.CEILING),
                "New accept after disconnect did not refill slot")
        finally:
            for s in clients:
                try:
                    s.close()
                except OSError:
                    pass
            self._stop(server, thread)


if __name__ == "__main__":
    unittest.main()
