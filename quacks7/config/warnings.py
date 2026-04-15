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

from quacks7.config.schema import QuackS7Config, is_hcpu


H_CPU_WARNING = (
    "*** QuackS7 H-CPU degraded mode ***\n"
    "QuackS7 does not implement the S7-400H sync protocol. The program is\n"
    "loading in single-CPU mode. SFC 90 H_CTRL returns success-as-master.\n"
    "OB 70/72/73 are stubbed as never-triggered. No actual redundancy exists.\n"
)


def print_degraded_mode_warnings(
    cfg: QuackS7Config,
    stream: TextIO | None = None,
) -> None:
    """Print degraded-mode warnings to stderr for the given config.

    Currently covers H-CPU (CONTRACT-0011). F-CPU coverage lands when
    F-CPU models are added to the schema (Phase 3 per 00_PHASES.md).

    Called from startup paths (load_config_with_defaults by default).
    Call sites that load a config without going through that helper must
    invoke this themselves.
    """
    if stream is None:
        stream = sys.stderr

    if is_hcpu(cfg.cpu.model):
        stream.write(H_CPU_WARNING)
        stream.flush()
