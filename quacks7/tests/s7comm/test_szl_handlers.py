# -*- coding: utf-8 -*-
#
# QuackS7 — Unit tests for SZL handlers beyond the 0x0011 case
# already covered by test_read_szl.py.
#
# Covers Phase 3 acceptance criteria:
#   * 8  — SZL 0x001C indices 0x0001..0x0005 carry configured names
#   * 9  — SZL 0x00A0 returns diag-buffer entries as 20-byte records
#   * 10 — SZL 0x0024 and 0x0124 report current operating mode
#   * 12 — SFC 51 and Read-SZL userdata produce identical bytes for
#          the same (SSL_ID, INDEX) — the shared-catalog invariant
#

import struct
import unittest

from quacks7.s7comm.functions.plc_control import PlcRunController
from quacks7.s7comm.szl.catalog import (
    SzlCatalog,
    SzlNotSupportedError,
    default_catalog,
)
from quacks7.s7comm.szl.cpu_features import (
    SZL_0132_RECORD_SIZE,
    SZL_ID_COMM_STATUS,
    build_0132_record,
)
from quacks7.s7comm.szl.diagbuf import (
    MAX_RECORDS_PER_RESPONSE,
    SZL_00A0_RECORD_SIZE,
    SZL_ID_DIAG_BUFFER,
    build_00A0_records,
)
from quacks7.s7comm.szl.identification import (
    SZL_001C_RECORD_SIZE,
    SZL_ID_COMPONENT_IDENT,
    build_001C_record,
)
from quacks7.s7comm.szl.mode import (
    MODE_RUN,
    MODE_RUN_LEGACY,
    MODE_STOP,
    SZL_0024_RECORD_SIZE,
    SZL_0124_RECORD_SIZE,
    SZL_ID_MODE,
    SZL_ID_MODE_LEGACY,
    build_0024_record,
    build_0124_record,
)


class FakeCpuConfig(object):
    """Minimal stand-in for CpuConfig. Only attributes accessed via
    getattr are needed; default behaviour (unset attribute → fallback)
    is covered by FakeCpuConfig() with no kwargs.
    """

    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)


# ---------------------------------------------------------------------------
# SZL 0x001C — Component identification (criterion 8)
# ---------------------------------------------------------------------------

class Szl001CRecordTest(unittest.TestCase):

    def _payload(self, rec):
        """Return the ASCII payload portion, stripped of trailing nulls."""
        return rec[2:].rstrip(b"\x00")

    def test_record_length(self):
        cfg = FakeCpuConfig()
        self.assertEqual(
            len(build_001C_record(cfg, 0x0001)),
            SZL_001C_RECORD_SIZE)

    def test_index_is_first_two_bytes(self):
        cfg = FakeCpuConfig()
        rec = build_001C_record(cfg, 0x0003)
        self.assertEqual(rec[:2], b"\x00\x03")

    def test_plc_name_carried(self):
        cfg = FakeCpuConfig(plc_name="BRAUMAT-42")
        rec = build_001C_record(cfg, 0x0001)
        self.assertEqual(self._payload(rec), b"BRAUMAT-42")

    def test_module_name_carried(self):
        cfg = FakeCpuConfig(module_name="CPU-416")
        rec = build_001C_record(cfg, 0x0002)
        self.assertEqual(self._payload(rec), b"CPU-416")

    def test_plant_designation_carried(self):
        cfg = FakeCpuConfig(plant_designation="Brewery Hall 3")
        rec = build_001C_record(cfg, 0x0003)
        self.assertEqual(self._payload(rec), b"Brewery Hall 3")

    def test_copyright_carried(self):
        cfg = FakeCpuConfig(copyright="Original Siemens Equipment")
        rec = build_001C_record(cfg, 0x0004)
        self.assertEqual(self._payload(rec), b"Original Siemens Equipment")

    def test_serial_number_carried(self):
        cfg = FakeCpuConfig(serial_number="SN-4242-XY")
        rec = build_001C_record(cfg, 0x0005)
        self.assertEqual(self._payload(rec), b"SN-4242-XY")

    def test_plant_width_is_32(self):
        # Plant designation is the longest (32-char) field.
        cfg = FakeCpuConfig(plant_designation="A" * 100)
        rec = build_001C_record(cfg, 0x0003)
        self.assertEqual(rec[2:34], b"A" * 32)

    def test_defaults_when_unset(self):
        cfg = FakeCpuConfig()
        rec = build_001C_record(cfg, 0x0001)
        # Default plc_name is "QuackS7".
        self.assertEqual(self._payload(rec), b"QuackS7")

    def test_unknown_index_returns_none(self):
        self.assertIsNone(build_001C_record(FakeCpuConfig(), 0x0099))


# ---------------------------------------------------------------------------
# SZL 0x0024 / 0x0124 — Operating mode (criterion 10)
# ---------------------------------------------------------------------------

class Szl0024LegacyModeTest(unittest.TestCase):

    def test_record_length(self):
        rec = build_0024_record(FakeCpuConfig(), 0x0000)
        self.assertEqual(len(rec), SZL_0024_RECORD_SIZE)

    def test_runs_when_no_state(self):
        rec = build_0024_record(FakeCpuConfig(), 0x0000)
        mode = struct.unpack(">HH", rec)[1]
        self.assertEqual(mode, MODE_RUN_LEGACY)

    def test_stops_when_controller_stopped(self):
        ctx = FakeCpuConfig(plc_run_state=PlcRunController(
            state=PlcRunController.STATE_STOP))
        rec = build_0024_record(ctx, 0x0000)
        mode = struct.unpack(">HH", rec)[1]
        self.assertEqual(mode, MODE_STOP)

    def test_memreset_reports_stop(self):
        ctx = FakeCpuConfig(plc_run_state=PlcRunController(
            state=PlcRunController.STATE_MEMRESET))
        rec = build_0024_record(ctx, 0x0000)
        mode = struct.unpack(">HH", rec)[1]
        self.assertEqual(mode, MODE_STOP)

    def test_raw_string_state_also_accepted(self):
        ctx = FakeCpuConfig(plc_run_state="stop")
        rec = build_0024_record(ctx, 0x0000)
        mode = struct.unpack(">HH", rec)[1]
        self.assertEqual(mode, MODE_STOP)

    def test_unknown_index_returns_none(self):
        self.assertIsNone(build_0024_record(FakeCpuConfig(), 0x0001))


class Szl0124ModeTest(unittest.TestCase):

    def test_record_length(self):
        rec = build_0124_record(FakeCpuConfig(), 0x0000)
        self.assertEqual(len(rec), SZL_0124_RECORD_SIZE)

    def test_current_mode_run(self):
        rec = build_0124_record(FakeCpuConfig(), 0x0000)
        self.assertEqual(rec[2], MODE_RUN)

    def test_current_mode_stop(self):
        ctx = FakeCpuConfig(plc_run_state=PlcRunController(
            state=PlcRunController.STATE_STOP))
        rec = build_0124_record(ctx, 0x0000)
        self.assertEqual(rec[2], MODE_STOP)

    def test_unknown_index_returns_none(self):
        self.assertIsNone(build_0124_record(FakeCpuConfig(), 0x0009))


# ---------------------------------------------------------------------------
# SZL 0x00A0 — Diagnostic buffer (criterion 9)
# ---------------------------------------------------------------------------

class Szl00A0DiagBufferTest(unittest.TestCase):

    def _make_entry(self, event_id):
        # 20 bytes: event_id word + zeros.
        rec = bytearray(SZL_00A0_RECORD_SIZE)
        rec[0] = (event_id >> 8) & 0xFF
        rec[1] = event_id & 0xFF
        return bytes(rec)

    def test_empty_buffer_yields_empty_list(self):
        ctx = FakeCpuConfig(diag_buffer=[])
        self.assertEqual(build_00A0_records(ctx, 0x0000), [])

    def test_returns_entries_newest_first(self):
        oldest = self._make_entry(0x0001)
        middle = self._make_entry(0x0002)
        newest = self._make_entry(0x0003)
        ctx = FakeCpuConfig(diag_buffer=[oldest, middle, newest])
        records = build_00A0_records(ctx, 0x0000)
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0], newest)
        self.assertEqual(records[1], middle)
        self.assertEqual(records[2], oldest)

    def test_caps_at_21_records(self):
        entries = [self._make_entry(i) for i in range(30)]
        ctx = FakeCpuConfig(diag_buffer=entries)
        records = build_00A0_records(ctx, 0x0000)
        self.assertEqual(len(records), MAX_RECORDS_PER_RESPONSE)
        # Newest 21 in reverse order: indexes 29, 28, ..., 9.
        self.assertEqual(records[0], entries[29])
        self.assertEqual(records[-1], entries[9])

    def test_unknown_index_returns_none(self):
        ctx = FakeCpuConfig(diag_buffer=[])
        self.assertIsNone(build_00A0_records(ctx, 0x0001))

    def test_falls_back_to_global_buffer(self):
        # No diag_buffer attribute on the context — handler should
        # consult the module-global awlsim diag buffer.
        from awlsim.core.systemblocks.system_diag_buffer import (
            appendDiagBufferEntry,
            resetDiagBuffer,
        )
        resetDiagBuffer()
        appendDiagBufferEntry(0xABCD, 1, 1, 0, 0)
        try:
            records = build_00A0_records(FakeCpuConfig(), 0x0000)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0][:2], b"\xAB\xCD")
        finally:
            resetDiagBuffer()


# ---------------------------------------------------------------------------
# SZL 0x0132 — Communication status data (SFC 51 parity)
# ---------------------------------------------------------------------------

class Szl0132CommStatusTest(unittest.TestCase):

    def test_record_length(self):
        rec = build_0132_record(FakeCpuConfig(), 0x0005)
        self.assertEqual(len(rec), SZL_0132_RECORD_SIZE)

    def test_index_word_is_0005(self):
        rec = build_0132_record(FakeCpuConfig(), 0x0005)
        self.assertEqual(rec[:2], b"\x00\x05")

    def test_tail_is_zero(self):
        rec = build_0132_record(FakeCpuConfig(), 0x0005)
        self.assertEqual(rec[8:], b"\x00" * (SZL_0132_RECORD_SIZE - 8))

    def test_unknown_index_returns_none(self):
        self.assertIsNone(build_0132_record(FakeCpuConfig(), 0x0008))


# ---------------------------------------------------------------------------
# default_catalog wiring
# ---------------------------------------------------------------------------

class DefaultCatalogTest(unittest.TestCase):
    """All four new SZL IDs must appear in the default catalog for both
    Read-SZL userdata and SFC 51 to see them (criterion 12)."""

    def test_all_s3_szl_ids_registered(self):
        cat = default_catalog()
        for szl_id in (SZL_ID_COMPONENT_IDENT, SZL_ID_MODE_LEGACY,
                       SZL_ID_MODE, SZL_ID_DIAG_BUFFER,
                       SZL_ID_COMM_STATUS):
            self.assertTrue(cat.has(szl_id),
                            "SZL 0x%04X missing from default catalog"
                            % szl_id)

    def test_catalog_reads_single_record(self):
        cat = default_catalog()
        rec = cat.read(FakeCpuConfig(), SZL_ID_COMPONENT_IDENT, 0x0001)
        self.assertIsInstance(rec, bytes)
        self.assertEqual(len(rec), SZL_001C_RECORD_SIZE)

    def test_catalog_reads_list_of_records(self):
        cat = default_catalog()
        ctx = FakeCpuConfig(diag_buffer=[b"\x00" * 20, b"\x11" * 20])
        result = cat.read(ctx, SZL_ID_DIAG_BUFFER, 0x0000)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 2)
        # Newest first.
        self.assertEqual(result[0], b"\x11" * 20)

    def test_catalog_rejects_wrong_multi_record_length(self):
        cat = SzlCatalog()
        cat.register(0xAAAA, 20, lambda c, i: [b"\x00" * 19])
        with self.assertRaises(ValueError):
            cat.read(FakeCpuConfig(), 0xAAAA, 0)


# ---------------------------------------------------------------------------
# Catalog vs SFC 51 parity (criterion 12)
# ---------------------------------------------------------------------------

class CatalogSfc51ParityTest(unittest.TestCase):
    """Verify that SFC 51 and the Read-SZL userdata path both read from
    the same catalog instance. Byte-equality at the catalog level is
    enough — both call sites funnel through ``catalog.read(config, ...)``.
    """

    def test_sfc_51_uses_default_catalog(self):
        from awlsim.core.systemblocks import system_sfc_51
        # Reset the lazy singleton so we observe the actual build.
        system_sfc_51._SZL_CATALOG[0] = None
        cat = system_sfc_51._get_szl_catalog()
        fresh = default_catalog()
        # Must be the same class and register the same IDs.
        self.assertEqual(set(cat._entries.keys()),
                         set(fresh._entries.keys()))

    def test_sfc_51_and_default_produce_same_bytes(self):
        from awlsim.core.systemblocks import system_sfc_51
        system_sfc_51._SZL_CATALOG[0] = None
        sfc_cat = system_sfc_51._get_szl_catalog()
        wire_cat = default_catalog()
        cfg = FakeCpuConfig(plc_name="Parity-Test")
        for szl_id, index in (
                (SZL_ID_COMPONENT_IDENT, 0x0001),
                (SZL_ID_MODE_LEGACY, 0x0000),
                (SZL_ID_MODE, 0x0000),
                (SZL_ID_COMM_STATUS, 0x0005)):
            self.assertEqual(
                sfc_cat.read(cfg, szl_id, index),
                wire_cat.read(cfg, szl_id, index),
                "Mismatch for SZL 0x%04X idx 0x%04X" % (szl_id, index))


if __name__ == "__main__":
    unittest.main()
