# -*- coding: utf-8 -*-
"""
quacks7.config.warnings — startup degraded-mode warnings.

Prints the H-CPU and F-CPU degraded-mode warnings from
docs/architecture/02_ARCHITECTURE.md §"Degraded mode warnings — H-CPU
and F-CPU" when the loaded configuration targets a degraded CPU variant.

The warning text is load-bearing per INV-0009 and CONTRACT-0011 /
CONTRACT-0012 and must not be softened or made suppressible.
"""

from __future__ import annotations

import sys
from typing import TextIO

from quacks7.config.schema import QuackS7Config, is_fcpu, is_hcpu


H_CPU_WARNING = (
    "*** QuackS7 H-CPU degraded mode ***\n"
    "QuackS7 does not implement the S7-400H sync protocol. The program is\n"
    "loading in single-CPU mode. SFC 90 H_CTRL returns success-as-master.\n"
    "OB 70/72/73 are stubbed as never-triggered. No actual redundancy exists.\n"
)


# F-CPU warning text. ALL-CAPS per INV-0009 because an F-CPU program
# running without PROFIsafe coded-processing is a functional-safety
# hazard if anyone mistakes the simulator for a certified device.
# Keep the text exact — test_warnings.py guards against silent softening.
F_CPU_WARNING = (
    "*** QuackS7 F-CPU degraded mode ***\n"
    "WARNING: F-CPU SAFETY FUNCTIONS NOT IMPLEMENTED "
    "— RUNNING IN DEGRADED MODE.\n"
    "SAFETY-RATED PROGRAMS MUST NOT BE TRUSTED. "
    "QuackS7 IS NOT A FUNCTIONAL SAFETY DEVICE.\n"
    "DO NOT USE FOR ANY APPLICATION WHERE INCORRECT OUTPUTS "
    "COULD HARM PERSONS,\n"
    "PROPERTY, OR ENVIRONMENT. F-OBs dispatch as regular OBs; "
    "PROFIsafe I/O is\n"
    "treated as regular I/O. No coded-processing checks are "
    "performed.\n"
)


def print_degraded_mode_warnings(
    cfg: QuackS7Config,
    stream: TextIO | None = None,
) -> None:
    """Print degraded-mode warnings to stderr for the given config.

    Covers H-CPU (CONTRACT-0011) and F-CPU (CONTRACT-0012). A hybrid
    F/H model would print both warnings (the helpers are mutually
    exclusive today, but the call order is H then F so the reader
    sees the stronger safety warning last).

    Called from startup paths (load_config_with_defaults by default).
    Call sites that load a config without going through that helper must
    invoke this themselves.
    """
    if stream is None:
        stream = sys.stderr

    if is_hcpu(cfg.cpu.model):
        stream.write(H_CPU_WARNING)
        stream.flush()
    if is_fcpu(cfg.cpu.model):
        stream.write(F_CPU_WARNING)
        stream.flush()
