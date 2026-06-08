# -*- coding: utf-8 -*-

import threading
import unittest

from quacks7.s7comm.server import S7commPollThread


class _FakeSim(object):

    def __init__(self):
        self.run_cycle_calls = 0

    def runCycle(self):
        self.run_cycle_calls += 1


class _FakeServer(object):

    def __init__(self, stop_after):
        self.poll_calls = 0
        self.stop_after = stop_after
        self.stop_event = threading.Event()

    def poll(self, timeout=0.0):
        self.poll_calls += 1
        if self.poll_calls >= self.stop_after:
            self.stop_event.set()
        return 0


class S7commPollThreadTest(unittest.TestCase):

    def test_no_scan_mode_polls_server_without_running_cpu_cycles(self):
        sim = _FakeSim()
        server = _FakeServer(stop_after=3)
        thread = S7commPollThread(
            server=server,
            sim=sim,
            poll_timeout=0.0,
            run_scan=False,
            stop_event=server.stop_event)

        thread.start()
        thread.join(timeout=1.0)

        self.assertFalse(thread.is_alive())
        self.assertEqual(server.poll_calls, 3)
        self.assertEqual(sim.run_cycle_calls, 0)


if __name__ == "__main__":
    unittest.main()
