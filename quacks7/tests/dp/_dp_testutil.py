# -*- coding: utf-8 -*-
#
# QuackS7 — Shared helpers for DP integration tests.
#
# Keeps the individual test modules under 200 lines. Gives each test a
# fresh DpBackendRegistry and a lightweight fake backend that honours the
# DpBackend contract without needing a running pyprofibus master.
#

from __future__ import division, absolute_import, print_function, unicode_literals

import os
import sys

# Ensure pyprofibus is importable from the vendored submodule — the Pi
# doesn't have a pip-installed copy because pyprofibus's setup.py requires
# Cython at install time.
_HERE = os.path.dirname(os.path.abspath(__file__))
_PYPROFIBUS = os.path.abspath(os.path.join(
    _HERE, "..", "..", "..", "submodules", "pyprofibus"))
# Fall back to the sibling worktree's submodule when running from inside
# /home/abe/QuackS7-wt/track-b (where submodules/pyprofibus is stubbed).
_PYPROFIBUS_CANDIDATES = [
    _PYPROFIBUS,
    os.path.abspath(os.path.join(
        _HERE, "..", "..", "..", "..", "..",
        "QuackS7", "awlsim", "submodules", "pyprofibus")),
]
for cand in _PYPROFIBUS_CANDIDATES:
    init_file = os.path.join(cand, "pyprofibus", "__init__.py")
    if os.path.isfile(init_file):
        if cand not in sys.path:
            sys.path.insert(0, cand)
        break


GSD_DIR = os.path.abspath(os.path.join(
    _HERE, "..", "..", "..", "tests", "fixtures", "gsd"))


def gsd_path(name):
    return os.path.join(GSD_DIR, name)


class FakeDpBackend(object):
    """Minimal DpBackend that lets SFC 13/14/15 tests run without a live
    pyprofibus master. The caller seeds input/diag payloads and reads
    back the output payload that the SFC wrote.
    """

    name = "fake"

    def __init__(self):
        self.inputs = {}    # slave_addr -> bytearray
        self.outputs = {}   # slave_addr -> bytearray (last write)
        self.diags = {}     # slave_addr -> bytearray
        self.responding = {}
        self.write_count = 0
        self.fail_write = False

    def read_consistent(self, slave, length):
        data = self.inputs.get(slave.slave_addr)
        if data is None:
            return None
        return bytearray(data)

    def write_consistent(self, slave, data):
        if self.fail_write:
            return False
        self.outputs[slave.slave_addr] = bytearray(data)
        self.write_count += 1
        return True

    def read_diagnostic(self, slave):
        d = self.diags.get(slave.slave_addr)
        if d is None:
            return None
        return bytearray(d)

    def is_slave_responding(self, slave):
        return self.responding.get(slave.slave_addr, False)


def fresh_registry():
    """Swap a brand-new registry in for the duration of a test, returning
    it. The caller is responsible for restoring it in tearDown if the
    test module is paranoid — most tests are happy to leak into the
    next test because fresh_registry resets on each call.
    """
    from quacks7.dp.registry import set_registry, DpBackendRegistry
    registry = DpBackendRegistry()
    set_registry(registry)
    return registry
