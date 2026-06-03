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
    _0132_0002_RECORD,
    _0132_0004_RECORD,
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

    def test_plc_name_is_plcsim_verbatim_empty(self):
        # PLCSIM idx=0x0001 (PLC name) = all zeros (empty). Config ignored.
        cfg = FakeCpuConfig(plc_name="BRAUMAT-42")
        rec = build_001C_record(cfg, 0x0001)
        self.assertEqual(self._payload(rec), b"")

    def test_module_name_is_plcsim_verbatim_empty(self):
        cfg = FakeCpuConfig(module_name="CPU-416")
        rec = build_001C_record(cfg, 0x0002)
        self.assertEqual(self._payload(rec), b"")

    def test_plant_designation_is_plcsim_verbatim_empty(self):
        cfg = FakeCpuConfig(plant_designation="Brewery Hall 3")
        rec = build_001C_record(cfg, 0x0003)
        self.assertEqual(self._payload(rec), b"")

    def test_copyright_is_original_siemens_equipment(self):
        # PLCSIM idx=0x0004 = "Original Siemens Equipment"
        cfg = FakeCpuConfig()
        rec = build_001C_record(cfg, 0x0004)
        self.assertEqual(self._payload(rec), b"Original Siemens Equipment")

    def test_serial_number_is_plcsim_verbatim_empty(self):
        cfg = FakeCpuConfig(serial_number="SN-4242-XY")
        rec = build_001C_record(cfg, 0x0005)
        self.assertEqual(self._payload(rec), b"")

    def test_all_records_returns_n_dr_8(self):
        # PLCSIM N_DR=8 for idx=0x0000
        cfg = FakeCpuConfig()
        result = build_001C_record(cfg, 0x0000)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 8)

    def test_defaults_when_unset_plc_name_is_empty(self):
        # PLCSIM returns empty (not "QuackS7") for idx=0x0001
        cfg = FakeCpuConfig()
        rec = build_001C_record(cfg, 0x0001)
        self.assertEqual(self._payload(rec), b"")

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

    def test_index_0004_matches_plcsim_bytes(self):
        self.assertEqual(
            build_0132_record(FakeCpuConfig(), 0x0004),
            _0132_0004_RECORD)

    def test_index_0002_matches_plcsim_bytes(self):
        self.assertEqual(
            build_0132_record(FakeCpuConfig(), 0x0002),
            _0132_0002_RECORD)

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


# ---------------------------------------------------------------------------
# SZL 0x0013 memory areas
# ---------------------------------------------------------------------------

class MemAreasHandlerTest(unittest.TestCase):
    """SZL 0x0013 — memory area records, PLCSIM ground truth.

    PLCSIM (plcsim-selective-download.pcap) returns LENTHDR=36, N_DR=6.
    Tests verify byte-exact match to PLCSIM records.
    """

    # PLCSIM ground-truth records (36 bytes each, no granu word).
    # Source: plcsim-selective-download.pcap proxy log b4fsw5v9x.output line 15.
    PLCSIM_RECORDS = [
        bytes.fromhex('000100017fffffff000100007fffffff000169607ffe969f000000000000000000000000'),
        bytes.fromhex('000200017fffffff000100007fffffff000000007fffffff000000000000000000000000'),
        bytes.fromhex('000300010000000000010000000000000000000000000000000000000000000000000000'),
        bytes.fromhex('000400010000000000000000000000000000000000000000000000000000000000000000'),
        bytes.fromhex('000500000000000000000000000000000000000000000000000000000000000000000000'),
        bytes.fromhex('000600010000000000010000000000000000000000000000000000000000000000000000'),
    ]

    def setUp(self):
        from quacks7.s7comm.szl.mem_areas import (
            SZL_0013_RECORD_SIZE,
            SZL_ID_MEM_AREAS,
            build_0013_record,
        )
        self.build = build_0013_record
        self.RECORD_SIZE = SZL_0013_RECORD_SIZE
        self.cfg = FakeCpuConfig()

    def test_record_size_is_36(self):
        # PLCSIM LENTHDR=36, not 38 (no granu word).
        self.assertEqual(self.RECORD_SIZE, 36)

    def test_idx0_returns_six_records(self):
        result = self.build(self.cfg, 0x0000)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 6)

    def test_each_record_is_36_bytes(self):
        result = self.build(self.cfg, 0x0000)
        for r in result:
            self.assertEqual(len(r), 36)

    def test_idx0_matches_plcsim_bytes(self):
        # All 6 records must match PLCSIM ground truth byte-for-byte.
        result = self.build(self.cfg, 0x0000)
        for i, (got, expected) in enumerate(
                zip(result, self.PLCSIM_RECORDS)):
            self.assertEqual(got, expected,
                             "record %d mismatch" % i)

    def test_rec1_index_and_code(self):
        rec = self.build(self.cfg, 0x0001)
        self.assertIsNotNone(rec)
        self.assertEqual(len(rec), 36)
        self.assertEqual(struct.unpack('>H', rec[0:2])[0], 0x0001)
        self.assertEqual(struct.unpack('>H', rec[2:4])[0], 0x0001)

    def test_rec1_size_is_0x7fffffff(self):
        rec = self.build(self.cfg, 0x0001)
        self.assertEqual(struct.unpack('>I', rec[4:8])[0], 0x7fffffff)

    def test_rec1_mode_has_s7400_class_bit(self):
        # mode=0x00010000: bit 16 set. S7-300 CPUs have different mode patterns.
        rec = self.build(self.cfg, 0x0001)
        mode = struct.unpack('>I', rec[8:12])[0]
        self.assertEqual(mode, 0x00010000)

    def test_rec1_ber1_is_0x7fffffff(self):
        rec = self.build(self.cfg, 0x0001)
        # In 36-byte layout (no granu): ber1 at offset 12
        ber1 = struct.unpack('>I', rec[12:16])[0]
        self.assertEqual(ber1, 0x7fffffff)

    def test_unknown_index_returns_none(self):
        self.assertIsNone(self.build(self.cfg, 0x0099))

    def test_catalog_has_0x0013(self):
        cat = default_catalog()
        self.assertTrue(cat.has(0x0013))

    def test_catalog_returns_six_records_for_idx0(self):
        cat = default_catalog()
        result = cat.read(self.cfg, 0x0013, 0x0000)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 6)


# ---------------------------------------------------------------------------
# SZL 0x0131 communication capabilities + SZL 0x0111 single module ident
# ---------------------------------------------------------------------------

class CommCapsAndModuleIdentSingleTest(unittest.TestCase):
    """SZL 0x0131/0x0004 and SZL 0x0111/0x0001."""

    # PLCSIM ground-truth for 0x0131/0x0004 (40 bytes).
    # Source: plcsim-selective-download.pcap proxy log line 18.
    PLCSIM_0131_0004 = bytes.fromhex(
        '0004fe832042020000003838380a0000'
        '00000000000000000000000000000000'
        '0000000000000000'
    )

    def test_catalog_has_0131(self):
        cat = default_catalog()
        self.assertTrue(cat.has(0x0131))

    def test_catalog_has_0111(self):
        cat = default_catalog()
        self.assertTrue(cat.has(0x0111))

    def test_0131_idx0004_returns_40_bytes(self):
        cat = default_catalog()
        rec = cat.read(FakeCpuConfig(), 0x0131, 0x0004)
        self.assertIsInstance(rec, bytes)
        self.assertEqual(len(rec), 40)

    def test_0131_idx0004_matches_plcsim(self):
        cat = default_catalog()
        rec = cat.read(FakeCpuConfig(), 0x0131, 0x0004)
        self.assertEqual(rec, self.PLCSIM_0131_0004)

    def test_0131_unknown_index_returns_none(self):
        cat = default_catalog()
        result = cat.read(FakeCpuConfig(), 0x0131, 0x0000)
        self.assertIsNone(result)

    def test_0111_idx0001_returns_28_bytes(self):
        cat = default_catalog()
        rec = cat.read(FakeCpuConfig(), 0x0111, 0x0001)
        self.assertIsInstance(rec, bytes)
        self.assertEqual(len(rec), 28)

    def test_0111_idx0001_index_field_is_0001(self):
        cat = default_catalog()
        rec = cat.read(FakeCpuConfig(), 0x0111, 0x0001)
        self.assertEqual(struct.unpack('>H', rec[0:2])[0], 0x0001)

    def test_0111_unknown_index_returns_none(self):
        cat = default_catalog()
        result = cat.read(FakeCpuConfig(), 0x0111, 0x0099)
        self.assertIsNone(result)


# ---------------------------------------------------------------------------
# SZL 0x0424 / 0x0524 mode transition
# ---------------------------------------------------------------------------

class CurrModeHandlerTest(unittest.TestCase):
    """SZL 0x0424 (current mode) and 0x0524 (specified mode)."""

    def setUp(self):
        from quacks7.s7comm.szl.curr_mode import (
            SZL_MODE_RECORD_SIZE,
            SZL_ID_CURR_MODE,
            SZL_ID_SPEC_MODE,
            _MODE_RECORD,
            build_0424_record,
            build_0524_record,
        )
        self.build_0424 = build_0424_record
        self.build_0524 = build_0524_record
        self.RECORD_SIZE = SZL_MODE_RECORD_SIZE
        self.GROUND_TRUTH = _MODE_RECORD
        self.cfg = FakeCpuConfig()

    def test_0424_idx0_returns_20_bytes(self):
        rec = self.build_0424(self.cfg, 0x0000)
        self.assertIsNotNone(rec)
        self.assertEqual(len(rec), self.RECORD_SIZE)

    def test_0424_matches_plcsim_ground_truth(self):
        rec = self.build_0424(self.cfg, 0x0000)
        self.assertEqual(rec, self.GROUND_TRUTH)

    def test_0424_unknown_index_returns_none(self):
        self.assertIsNone(self.build_0424(self.cfg, 0x0001))

    def test_0524_idx_5000_returns_20_bytes(self):
        rec = self.build_0524(self.cfg, 0x5000)
        self.assertIsNotNone(rec)
        self.assertEqual(len(rec), self.RECORD_SIZE)

    def test_0524_matches_plcsim_ground_truth(self):
        rec = self.build_0524(self.cfg, 0x5000)
        self.assertEqual(rec, self.GROUND_TRUTH)

    def test_0524_unknown_index_returns_none(self):
        self.assertIsNone(self.build_0524(self.cfg, 0x0000))

    def test_catalog_has_0x0424(self):
        cat = default_catalog()
        self.assertTrue(cat.has(0x0424))

    def test_catalog_has_0x0524(self):
        cat = default_catalog()
        self.assertTrue(cat.has(0x0524))

    def test_catalog_0424_returns_bytes(self):
        cat = default_catalog()
        result = cat.read(self.cfg, 0x0424, 0x0000)
        self.assertIsInstance(result, bytes)
        self.assertEqual(len(result), self.RECORD_SIZE)

    def test_catalog_0524_returns_bytes(self):
        cat = default_catalog()
        result = cat.read(self.cfg, 0x0524, 0x5000)
        self.assertIsInstance(result, bytes)
        self.assertEqual(len(result), self.RECORD_SIZE)


if __name__ == "__main__":
    unittest.main()
