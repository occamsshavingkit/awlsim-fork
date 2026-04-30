# -*- coding: utf-8 -*-
#
# QuackS7 — Unit tests for socket-option behaviour on accepted sockets.
#
# Covers UB-0033: server-accepted sockets must run with SO_KEEPALIVE
# on plus the ADR-0084 § "Subtleties" #7 KEEPIDLE/INTVL/CNT band on
# Linux. Non-Linux platforms only get the SO_KEEPALIVE-on path
# verified (kernel constants TCP_KEEPIDLE etc. are Linux-specific).
#

import platform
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


class ServerAcceptedSocketKeepaliveTest(unittest.TestCase):
    """UB-0033: KEEPALIVE band on accepted sockets per ADR-0084 #7."""

    def _start_server(self):
        server = S7commServer()
        host, port = server.listen(host="127.0.0.1", port=0)
        thread = _ServerThread(server)
        thread.start()
        return server, thread, host, port

    def _stop(self, server, thread):
        thread.stop()
        thread.join(timeout=2.0)
        server.close()

    def _wait_for_accept(self, server, deadline_s=2.0):
        """Poll until the server has at least one accepted connection."""
        end = time.monotonic() + deadline_s
        while time.monotonic() < end:
            if server._connections:
                return
            time.sleep(0.01)
        self.fail("Server did not register accepted connection in time")

    def test_server_accepted_socket_has_keepalive_band(self):
        server, thread, host, port = self._start_server()
        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.settimeout(2.0)
            try:
                client.connect((host, port))
                self._wait_for_accept(server)
                conns = list(server._connections.values())
                self.assertEqual(len(conns), 1)
                accepted = conns[0].sock

                # SO_KEEPALIVE on every platform.
                ka = accepted.getsockopt(
                    socket.SOL_SOCKET, socket.SO_KEEPALIVE)
                self.assertNotEqual(
                    ka, 0,
                    "SO_KEEPALIVE must be enabled on accepted socket")

                # Linux KEEPIDLE / KEEPINTVL / KEEPCNT band per
                # ADR-0084 #7.
                if platform.system() == "Linux" and hasattr(
                        socket, "TCP_KEEPIDLE"):
                    self.assertEqual(
                        accepted.getsockopt(
                            socket.IPPROTO_TCP, socket.TCP_KEEPIDLE),
                        30)
                    self.assertEqual(
                        accepted.getsockopt(
                            socket.IPPROTO_TCP, socket.TCP_KEEPINTVL),
                        5)
                    self.assertEqual(
                        accepted.getsockopt(
                            socket.IPPROTO_TCP, socket.TCP_KEEPCNT),
                        3)
            finally:
                client.close()
        finally:
            self._stop(server, thread)


if __name__ == "__main__":
    unittest.main()
