# -*- coding: utf-8 -*-
"""
quacks7.config.defaults — per-CPU-model default overrides.

Full implementation (memory sizes, retentive ranges, scan-cycle caps per
CPU model) is scheduled for a later phase. Until then, this is a no-op
passthrough so ``load_config_with_defaults`` can be wired up without
blocking on the per-model tables.
"""

from __future__ import annotations

from quacks7.config.schema import QuackS7Config


def apply_cpu_defaults(cfg: QuackS7Config) -> QuackS7Config:
    """Return cfg with CPU-model-specific defaults applied.

    Currently a passthrough; see docstring for scope.
    """
    return cfg
