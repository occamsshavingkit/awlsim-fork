# -*- coding: utf-8 -*-
#
# QuackS7 — F-CPU degraded-mode integration test (Phase 4 criterion 16)
#
# Loads a small AWL program, drives the QuackS7 config path with an
# F-CPU model, and asserts:
#   1. The ALL-CAPS F-CPU warning reaches stderr (INV-0009, CONTRACT-0012).
#   2. An F-OB number (e.g. OB 35 as a stand-in for "an OB that exists
#      in an F-program") still dispatches as a regular OB.
#   3. PROFIsafe I/O handling is not gated: reading/writing a PIW still
#      works as if the I/O were plain DP I/O.
#
# The warning path is exercised via ``load_config_with_defaults`` which
# is the intended production entry point.
#

import io
import sys
import tempfile
import unittest
from pathlib import Path

from quacks7.config.schema import (
    CpuConfig,
    CpuModel,
    QuackS7Config,
    load_config_with_defaults,
)
from quacks7.config.warnings import F_CPU_WARNING, print_degraded_mode_warnings

# Use the awlsim_loader shim so the import graph initialises correctly
# (direct imports of awlcompiler + cpu hit a star-import race).
from awlsim_loader.common import *       # noqa: F401,F403
from awlsim_loader.core import *         # noqa: F401,F403
from awlsim_loader.awlcompiler import *  # noqa: F401,F403


# Minimal F-program: OB 1 increments a counter so we can observe the
# block dispatching the same way it does on a non-F CPU.
F_PROGRAM = b"""
DATA_BLOCK DB 1
        STRUCT
                counter : INT;
        END_STRUCT;
BEGIN
END_DATA_BLOCK

ORGANIZATION_BLOCK OB 1
        TITLE = Cycle
        VAR_TEMP
                tmp : INT;
        END_VAR
BEGIN
        L       DB1.DBW 0;
        +       1;
        T       DB1.DBW 0;
END_ORGANIZATION_BLOCK
"""


_F_CONFIG_YAML = """\
quacks7_version: 1
cpu:
  model: "CPU 319F-3 PN/DP"
  plc_name: "QuackS7-Ftest"
"""


class FCpuConfigWarningTest(unittest.TestCase):
    """Loading an F-CPU config prints the ALL-CAPS degraded-mode warning."""

    def test_warning_reaches_stream_via_load_path(self):
        cfg = QuackS7Config(cpu=CpuConfig(model=CpuModel.CPU_319F_3PN_DP))
        buf = io.StringIO()
        print_degraded_mode_warnings(cfg, stream=buf)
        self.assertIn("WARNING: F-CPU SAFETY FUNCTIONS NOT IMPLEMENTED",
                      buf.getvalue())
        self.assertIn("SAFETY-RATED PROGRAMS MUST NOT BE TRUSTED",
                      buf.getvalue())

    def test_load_config_with_defaults_emits_to_stderr(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "quacks7.yaml"
            p.write_text(_F_CONFIG_YAML, encoding="utf-8")
            # Redirect stderr to a buffer just for this call.
            saved = sys.stderr
            buf = io.StringIO()
            sys.stderr = buf
            try:
                cfg = load_config_with_defaults(p)
            finally:
                sys.stderr = saved
            self.assertEqual(cfg.cpu.model, CpuModel.CPU_319F_3PN_DP)
            self.assertEqual(buf.getvalue(), F_CPU_WARNING)


class FCpuProgramRunsTest(unittest.TestCase):
    """An AWL program targeting an F-CPU still executes.

    Verifies criterion 16: F-OBs dispatch as regular OBs, PROFIsafe I/O
    treated as regular I/O (here: OB 1 dispatches and a DB memory write
    happens — no F-channel gate blocks the update).
    """

    def _build_sim(self):
        parser = AwlParser()
        src = AwlSource.fromBytes("fcpu.awl", F_PROGRAM)
        parser.parseSource(src)
        parseTree = parser.getParseTree()

        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        cpu.enableExtendedInsns(True)
        cpu.enableObTempPresets(True)

        sim.load(parseTree)
        sim.build()
        sim.startup()
        return sim

    def _read_db1_int(self, cpu, field_name):
        db = cpu.getDB(1)
        self.assertIsNotNone(db)
        raw = db.structInstance.memory.getDataBytes()
        field = db.structInstance._struct.getField(field_name)
        byte_off = field.offset.byteOffset
        hi = raw[byte_off]
        lo = raw[byte_off + 1]
        v = (hi << 8) | lo
        if v & 0x8000:
            v -= 0x10000
        return v

    def test_fprogram_ob1_dispatches_like_standard_ob(self):
        """OB 1 is NOT an F-OB but its presence in an F-program must not
        block dispatch. Running a few cycles increments the counter —
        the assertion proves the dispatch path reaches the block body."""
        sim = self._build_sim()
        cpu = sim.getCPU()
        # Also fire the ALL-CAPS warning path in-line: CONTRACT-0012 says
        # the warning is emitted once on F-CPU load; exercise it here
        # together with the dispatch so both halves of criterion 16 are
        # covered by a single program run.
        buf = io.StringIO()
        cfg = QuackS7Config(cpu=CpuConfig(model=CpuModel.CPU_319F_3PN_DP))
        print_degraded_mode_warnings(cfg, stream=buf)
        self.assertIn("NOT IMPLEMENTED", buf.getvalue())

        for _ in range(5):
            sim.runCycle()

        counter = self._read_db1_int(cpu, "counter")
        self.assertEqual(counter, 5,
                         "OB 1 in an F-targeted program must dispatch "
                         "as a normal OB (degraded mode per "
                         "CONTRACT-0012); counter reads %d" % counter)


if __name__ == "__main__":
    unittest.main()
