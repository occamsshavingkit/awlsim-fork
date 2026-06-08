# -*- coding: utf-8 -*-
#
# QuackS7 — Profibus-DP backend registry
#
# Copyright 2026 QuackS7 contributors
# Licensed under GPLv2+
#
# A process-global registry that maps LADDR (logical I/O base address, as
# passed by AWL programs to SFC 13/14/15) back to a running DP backend and a
# specific slave handle. The pyprofibus hardware module registers entries
# here at startup; the DP SFCs read from here.
#
# The registry is populated from the hardware-module side because only the
# hardware module knows how its slaves map into the process image. From the
# SFC side we simply want to ask "for this LADDR, give me the backend +
# slave pair" and then call read/write/diag on that handle.
#
# DP LADDR convention
# -------------------
# On a real S7 CPU, LADDR is the I or Q base byte address of the slave's
# process-image window (as laid out by HW Config / the system data block).
# QuackS7 layers its hardware modules over the process image using
# ``inputAddressBase`` + running offset. So LADDR lookup is an exact match on
# that base byte address — either the input base or the output base produces
# the same (input_size, output_size, slave) tuple.
#
# Error codes (per Siemens SFC manual ch. Tier 4 DP SFCs)
# -------------------------------------------------------
# - 0x0000 — OK
# - 0x8090 — logical address specified does not exist / not configured
# - 0x8092 — wrong ANY type / size mismatch
# - 0x80A0–0x80A3 — slave/module diagnostic-dependent errors
# - 0x80B1 — length (RECORD) too long / too short for configured slave window
# - 0x80B2 — logical address points to a slot that is not configured
# - 0x8xC3 — transient busy / resource not available
#
# DP SFCs return the sub-code via RET_VAL (INT in S7, wire-level uint16).
#

from __future__ import division, absolute_import, print_function, unicode_literals

from awlsim.common.compat import *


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


class DpSlaveHandle(object):
    """One entry in the registry: a DP slave visible to SFC 13/14/15.

    Fields:
      - ``backend`` — the DpBackend that owns this slave.
      - ``slave_addr`` — the Profibus station number (1–126).
      - ``input_laddr`` — I base byte address in the process image.
      - ``input_size`` — I window width (bytes).
      - ``output_laddr`` — Q base byte address.
      - ``output_size`` — Q window width (bytes).
      - ``rack`` — the "rack" byte Siemens puts in OB 86 start info (module
        rack + DP subnet id). For a single-line master this is 0.
      - ``subnet`` — DP subnet id (OB 86 start info byte).
      - ``ident_number`` — GSD ident for diag correlation (uint16).
    """

    __slots__ = (
        "backend",
        "slave_addr",
        "input_laddr",
        "input_size",
        "output_laddr",
        "output_size",
        "rack",
        "subnet",
        "ident_number",
    )

    def __init__(self, backend, slave_addr,
                 input_laddr, input_size,
                 output_laddr, output_size,
                 rack=0, subnet=0, ident_number=0):
        self.backend = backend
        self.slave_addr = int(slave_addr)
        self.input_laddr = int(input_laddr)
        self.input_size = int(input_size)
        self.output_laddr = int(output_laddr)
        self.output_size = int(output_size)
        self.rack = int(rack)
        self.subnet = int(subnet)
        self.ident_number = int(ident_number) & 0xFFFF

    def matches_laddr(self, laddr):
        """True iff ``laddr`` is either the input or output base for this
        slave. S7 AWL uses the same LADDR for DPRD_DAT and DPWR_DAT when
        input and output base coincide; else SFC 14 uses the input base and
        SFC 15 the output base.
        """
        laddr = int(laddr) & 0xFFFF
        return laddr == self.input_laddr or laddr == self.output_laddr


class DpBackend(object):
    """Protocol that a DP hardware backend exposes to the SFC layer.

    The real implementation lives in ``awlsimhw_pyprofibus.main``. Mock
    implementations sit in the test suite. Methods raise ``DpBackendError``
    on transient protocol errors; higher-level SFC code translates those to
    Siemens sub-codes.
    """

    name = "abstract"

    # ----- Consistent data access -------------------------------------------

    def read_consistent(self, slave, length):
        """SFC 14 primitive. Return ``bytearray`` of exactly ``length`` bytes
        drawn from the slave's most-recent Data_Exchange input payload, or
        ``None`` if no data has arrived yet. ``length`` must match the
        configured input window; caller validates.
        """
        raise NotImplementedError

    def write_consistent(self, slave, data):
        """SFC 15 primitive. Queue ``data`` (bytearray) for the next
        Data_Exchange output cycle. ``len(data)`` must equal the configured
        output window; caller validates. Returns True on accept.
        """
        raise NotImplementedError

    def read_diagnostic(self, slave):
        """SFC 13 primitive. Return the most recent slave-diagnostic payload
        as bytes, following the DP slave-diag telegram layout:
        ``[stationStatus1, stationStatus2, stationStatus3, masterAddr,
           identHi, identLo, ...ext diag...]``
        or ``None`` if no diag has been captured yet.
        """
        raise NotImplementedError

    # ----- Health -----------------------------------------------------------

    def is_slave_responding(self, slave):
        """True iff the slave is currently in Data_Exchange (or the dummy
        PHY equivalent). When this transitions False→True→False the event
        source infrastructure dispatches OB 86.
        """
        raise NotImplementedError


class DpBackendError(Exception):
    """Raised by DpBackend methods on transient protocol failures."""


class DpBackendRegistry(object):
    """Process-wide registry of DP slaves.

    Thread-safety: not protected; the SFC layer and the hardware module both
    run on the QuackS7 scan thread. If a future async bridge lands, wrap the
    registry in a lock.
    """

    def __init__(self):
        self._slaves = []   # list of DpSlaveHandle
        self._backends = [] # list of (name, DpBackend)

    def clear(self):
        self._slaves = []
        self._backends = []

    def register(self, backend, slave):
        """Register a slave handle. If the backend has not been seen yet, it
        is recorded; duplicate LADDR entries overwrite the old one (late
        reconfigure wins — matches how Siemens STEP 7 pushes SDBs).
        """
        if not isinstance(slave, DpSlaveHandle):
            raise TypeError("register() expects a DpSlaveHandle")
        # Replace any existing handle for this (backend, slave_addr) pair.
        self._slaves = [s for s in self._slaves
                        if not (s.backend is backend and
                                s.slave_addr == slave.slave_addr)]
        self._slaves.append(slave)
        if not any(b is backend for _, b in self._backends):
            self._backends.append((getattr(backend, "name", "anon"), backend))

    def unregister_backend(self, backend):
        self._slaves = [s for s in self._slaves if s.backend is not backend]
        self._backends = [(n, b) for (n, b) in self._backends if b is not backend]

    def find_by_laddr(self, laddr):
        """Return the DpSlaveHandle whose input or output window starts at
        ``laddr``, or None.
        """
        laddr = int(laddr) & 0xFFFF
        for s in self._slaves:
            if s.matches_laddr(laddr):
                return s
        return None

    def iter_slaves(self):
        return iter(self._slaves)

    def __len__(self):
        return len(self._slaves)


# Mutable-cell singleton — matches the pattern used for the SFC 51 SZL
# catalog. One-element list is cimport-friendly (you can reassign the
# element from a cpdef method without touching a module-level name).
_REGISTRY = [None]


def get_registry():
    """Return the process-wide DpBackendRegistry, constructing on demand."""
    if _REGISTRY[0] is None:
        _REGISTRY[0] = DpBackendRegistry()
    return _REGISTRY[0]


def set_registry(registry):
    """Install an explicit registry. Used by tests; the default is lazy."""
    _REGISTRY[0] = registry


def register_backend(backend, slave):
    get_registry().register(backend, slave)


def unregister_backend(backend):
    get_registry().unregister_backend(backend)


def find_slave_by_laddr(laddr):
    return get_registry().find_by_laddr(laddr)
