# -*- coding: utf-8 -*-
#
# QuackS7 — Profibus-DP integration helpers
#
# Copyright 2026 QuackS7 contributors
# Licensed under GPLv2+
#
# This package owns the cross-boundary registry that lets Tier 4 DP SFCs
# (13/14/15) reach the running pyprofibus master without creating a
# top-level import dependency from awlsim.core into awlsimhw_pyprofibus.
#
# See feedback_upstream_fork_lazy_import.md — upstream-fork code uses the
# mutable-cell singleton pattern to avoid import cycles.
#

from __future__ import division, absolute_import, print_function, unicode_literals

from quacks7.dp.registry import (
    DpBackend,
    DpSlaveHandle,
    DpBackendRegistry,
    get_registry,
    set_registry,
    register_backend,
    unregister_backend,
    find_slave_by_laddr,
)


__all__ = [
    "DpBackend",
    "DpSlaveHandle",
    "DpBackendRegistry",
    "get_registry",
    "set_registry",
    "register_backend",
    "unregister_backend",
    "find_slave_by_laddr",
]
