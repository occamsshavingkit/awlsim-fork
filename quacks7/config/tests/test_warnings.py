# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for H-CPU / F-CPU degraded-mode startup warnings
#
# Verifies Phase 2 acceptance criterion 16 and invariant INV-0009.
#

import io
import unittest

from quacks7.config.schema import (
    CpuConfig,
    CpuModel,
    QuackS7Config,
)
from quacks7.config.warnings import (
    H_CPU_WARNING,
    print_degraded_mode_warnings,
)


class DegradedModeWarningTest(unittest.TestCase):

    def _cfg(self, model):
        return QuackS7Config(cpu=CpuConfig(model=model))

    def test_hcpu_414_5h_prints_warning(self):
        buf = io.StringIO()
        cfg = self._cfg(CpuModel.CPU_414_5H)
        print_degraded_mode_warnings(cfg, stream=buf)
        output = buf.getvalue()
        # Headline — ALL CAPS per 00_NAMING.md §"degraded-mode warnings".
        self.assertIn("*** QuackS7 H-CPU degraded mode ***", output)
        # Load-bearing substrings: single-CPU mode, H_CTRL success-as-master,
        # OB 70/72/73 stubbed. INV-0009 requires these appear.
        self.assertIn("single-CPU mode", output)
        self.assertIn("SFC 90 H_CTRL", output)
        self.assertIn("OB 70/72/73", output)

    def test_hcpu_417_5h_prints_warning(self):
        buf = io.StringIO()
        cfg = self._cfg(CpuModel.CPU_417_5H)
        print_degraded_mode_warnings(cfg, stream=buf)
        self.assertEqual(buf.getvalue(), H_CPU_WARNING)

    def test_non_hcpu_prints_nothing(self):
        buf = io.StringIO()
        cfg = self._cfg(CpuModel.CPU_414_3)
        print_degraded_mode_warnings(cfg, stream=buf)
        self.assertEqual(buf.getvalue(), "")

    def test_warning_text_is_exact(self):
        # Guards against silent softening of the warning (INV-0009).
        # If you need to change the text, you must also update
        # 02_ARCHITECTURE.md §"Degraded mode warnings" — that doc is the
        # source of truth.
        buf = io.StringIO()
        cfg = self._cfg(CpuModel.CPU_414_5H)
        print_degraded_mode_warnings(cfg, stream=buf)
        self.assertEqual(buf.getvalue(), H_CPU_WARNING)


if __name__ == "__main__":
    unittest.main()
