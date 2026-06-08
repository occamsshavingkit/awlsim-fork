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
    is_fcpu,
    is_hcpu,
)
from quacks7.config.warnings import (
    F_CPU_WARNING,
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


class FCpuDegradedModeWarningTest(unittest.TestCase):
    """CONTRACT-0012 and INV-0009 — F-CPU ALL-CAPS safety warning."""

    def _cfg(self, model):
        return QuackS7Config(cpu=CpuConfig(model=model))

    def test_is_fcpu_matches_safety_variants(self):
        self.assertTrue(is_fcpu(CpuModel.CPU_319F_3PN_DP))
        self.assertTrue(is_fcpu(CpuModel.CPU_317F_2PN_DP))
        self.assertTrue(is_fcpu(CpuModel.CPU_315F_2PN_DP))
        self.assertTrue(is_fcpu(CpuModel.CPU_416F_3PN_DP))
        self.assertTrue(is_fcpu(CpuModel.CPU_414F_3PN_DP))

    def test_is_fcpu_rejects_standard_and_h_cpus(self):
        self.assertFalse(is_fcpu(CpuModel.CPU_315_2DP))
        self.assertFalse(is_fcpu(CpuModel.CPU_317_2PN_DP))
        self.assertFalse(is_fcpu(CpuModel.CPU_416_3_PN_DP))
        self.assertFalse(is_fcpu(CpuModel.CPU_414_3))
        # H-CPU must not trigger the F-CPU branch.
        self.assertFalse(is_fcpu(CpuModel.CPU_414_5H))
        self.assertFalse(is_fcpu(CpuModel.CPU_417_5H))

    def test_fcpu_319f_prints_warning(self):
        buf = io.StringIO()
        cfg = self._cfg(CpuModel.CPU_319F_3PN_DP)
        print_degraded_mode_warnings(cfg, stream=buf)
        output = buf.getvalue()
        # Headline — ALL CAPS per INV-0009.
        self.assertIn("*** QuackS7 F-CPU degraded mode ***", output)
        # Load-bearing ALL-CAPS phrase proving safety functions not
        # implemented and the program must not be trusted for safety.
        self.assertIn(
            "WARNING: F-CPU SAFETY FUNCTIONS NOT IMPLEMENTED", output)
        self.assertIn("SAFETY-RATED PROGRAMS MUST NOT BE TRUSTED", output)
        self.assertIn("NOT A FUNCTIONAL SAFETY DEVICE", output)

    def test_fcpu_416f_prints_warning(self):
        buf = io.StringIO()
        cfg = self._cfg(CpuModel.CPU_416F_3PN_DP)
        print_degraded_mode_warnings(cfg, stream=buf)
        self.assertEqual(buf.getvalue(), F_CPU_WARNING)

    def test_fcpu_warning_text_is_exact(self):
        # Guards against silent softening (INV-0009).
        buf = io.StringIO()
        cfg = self._cfg(CpuModel.CPU_319F_3PN_DP)
        print_degraded_mode_warnings(cfg, stream=buf)
        self.assertEqual(buf.getvalue(), F_CPU_WARNING)

    def test_non_fcpu_prints_nothing(self):
        buf = io.StringIO()
        cfg = self._cfg(CpuModel.CPU_317_2PN_DP)
        print_degraded_mode_warnings(cfg, stream=buf)
        self.assertEqual(buf.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
