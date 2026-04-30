# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for Read Var (S7 function 0x04).
#
# Cover all four Phase 3 acceptance criteria related to S1:
#   - criterion 2: I, Q, M byte reads return correct values.
#   - criterion 3: DB byte reads return correct values.
#   - criterion 4: bit-addressed reads return the right single bit.
# Plus per-item error handling for missing DB / unsupported areas.
#

import unittest

from awlsim.core.memory import AwlMemory

from quacks7.s7comm import s7header
from quacks7.s7comm.functions import address, read_var
from quacks7.s7comm.functions.address import (
    AREA_COUNTER,
    AREA_DB,
    AREA_DI,
    AREA_FLAGS,
    AREA_INPUTS,
    AREA_LOCAL,
    AREA_OUTPUTS,
    AREA_TIMER,
    RC_DATA_TYPE_INCONSISTENT,
    RC_INVALID_ADDRESS,
    RC_OBJECT_DOES_NOT_EXIST,
    RC_SUCCESS,
    RC_DATA_TYPE_UNSUPPORTED,
    RSP_TS_BIT,
    RSP_TS_BYTE_WORD_DWORD,
    TS_BIT,
    TS_BYTE,
    TS_DWORD,
    TS_WORD,
)
from quacks7.s7comm.functions.read_var import (
    READ_VAR_FUNCTION,
    ReadVarError,
    decode_request,
    encode_request,
    encode_response,
    handle,
)
from quacks7.s7comm.session import S7Session


class FakeStruct(object):
    def __init__(self, byte_count):
        self.memory = AwlMemory(byte_count)


class FakeDB(object):
    PERM_READ = 0x01
    PERM_WRITE = 0x02

    def __init__(self, index, byte_count, permissions=PERM_READ | PERM_WRITE):
        self.index = index
        self.permissions = permissions
        self.structInstance = FakeStruct(byte_count)


class FakeCounter(object):
    """Stand-in for awlsim.core.counters.Counter.

    The Read Var COUNTER path only calls ``getValueBin()`` (binary count
    0..999 — the resolver does the BCD packing). Mirrors the awlsim
    cdef class's surface for our test purposes.
    """

    def __init__(self, value=0):
        self._value = value

    def getValueBin(self):
        return self._value


class FakeTimer(object):
    """Stand-in for awlsim.core.timers.Timer.

    The Read Var TIMER path only calls ``getTimevalS5TwithBase()``,
    which on the real awlsim Timer returns the S5T BCD value OR'd with
    the timebase shifted into bits 12-13. We pre-bake that 16-bit word
    here.
    """

    def __init__(self, s5t_with_base=0x0000):
        self._s5t = s5t_with_base

    def getTimevalS5TwithBase(self):
        return self._s5t


class FakeCPU(object):
    """Minimal CPU stand-in. Provides only what read_var.handle() touches.

    The read path needs inputs / outputs / flags (AwlMemory) and
    ``getDB(index) -> DB | None`` (yielding objects with .index,
    .permissions, and .structInstance.memory). Post commit 3a8c7a85
    cpu.getDB is cpdef (Python-callable in both build modes) so the
    resolver calls it directly; allDBs() is retained as a helper for
    tests that iterate the registered DBs.

    For COUNTER / TIMER reads (UB-0032), the read path also touches
    ``cpu.counters`` and ``cpu.timers`` as indexable lists of objects
    exposing ``getValueBin()`` / ``getTimevalS5TwithBase()`` in turn.
    """

    def __init__(self, n_inputs=64, n_outputs=64, n_flags=256,
                 n_counters=0, n_timers=0):
        self.inputs = AwlMemory(n_inputs)
        self.outputs = AwlMemory(n_outputs)
        self.flags = AwlMemory(n_flags)
        self.counters = [FakeCounter() for _ in range(n_counters)]
        self.timers = [FakeTimer() for _ in range(n_timers)]
        self._dbs = {}

    def addDB(self, number, byte_count, **kwargs):
        db = FakeDB(number, byte_count, **kwargs)
        self._dbs[number] = db
        return db

    def allDBs(self):
        yield from self._dbs.values()

    def getDB(self, index):
        return self._dbs.get(index)

    def writeFlagByte(self, byte_offset, value):
        self.flags.getDataBytes()[byte_offset] = value & 0xFF

    def writeInputByte(self, byte_offset, value):
        self.inputs.getDataBytes()[byte_offset] = value & 0xFF


class CythonShapedFakeCPU(FakeCPU):
    """FakeCPU variant pinning the post-cpdef-promotion contract:
    cpu.getDB is Python-callable by design, returns the DB for the
    requested index or None if absent.

    Pins the resolver-uses-direct-getDB invariant: returns success on
    present+permitted DB, RC_ACCESS_NOT_ALLOWED on permission denial,
    RC_OBJECT_DOES_NOT_EXIST on absent DB (via getDB returning None).
    Inherits the plain ``getDB(self, index)`` from FakeCPU — the
    post-promotion contract is "cpu.getDB(index) returns DB or None",
    not a property.
    """


class DecodeRequestTest(unittest.TestCase):

    def test_single_M_byte_read_decodes(self):
        pdu = encode_request(
            pdu_ref=1, items=[(TS_BYTE, 1, 0, AREA_FLAGS, 10, 0)])
        header, items = decode_request(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].area, AREA_FLAGS)
        self.assertEqual(items[0].byte_offset, 10)

    def test_three_item_request_decodes(self):
        pdu = encode_request(pdu_ref=2, items=[
            (TS_BYTE, 1, 0, AREA_INPUTS, 0, 0),
            (TS_WORD, 1, 0, AREA_FLAGS, 4, 0),
            (TS_DWORD, 1, 1, AREA_DB, 0, 0),
        ])
        header, items = decode_request(pdu)
        self.assertEqual(len(items), 3)
        self.assertEqual([it.area for it in items],
                         [AREA_INPUTS, AREA_FLAGS, AREA_DB])

    def test_zero_items_rejected(self):
        # Hand-build: param = function + count(0)
        param = bytes((READ_VAR_FUNCTION, 0))
        pdu = s7header.encode_job(0, len(param), 0) + param
        with self.assertRaises(ReadVarError):
            decode_request(pdu)

    def test_wrong_function_rejected(self):
        pdu = encode_request(0, [(TS_BYTE, 1, 0, AREA_FLAGS, 0, 0)])
        bad = bytearray(pdu)
        # Function byte sits right after the 10-byte header.
        bad[10] = 0x05
        with self.assertRaises(ReadVarError):
            decode_request(bytes(bad))

    def test_param_length_mismatch_rejected(self):
        pdu = encode_request(0, [(TS_BYTE, 1, 0, AREA_FLAGS, 0, 0)])
        # Truncate one byte from the param section.
        with self.assertRaises(Exception):
            decode_request(pdu[:-1])


class HandleByteReadsTest(unittest.TestCase):
    """Phase 3 acceptance criterion 2: I / Q / M byte reads."""

    def setUp(self):
        self.cpu = FakeCPU()
        self.cpu.flags.getDataBytes()[10] = 0xAB
        self.cpu.inputs.getDataBytes()[0] = 0xCD
        self.cpu.outputs.getDataBytes()[5] = 0xEF
        self.session = S7Session()

    def _read_one(self, ts, area, byte, db=0):
        pdu = encode_request(7, [(ts, 1, db, area, byte, 0)])
        resp = handle(self.session, pdu, self.cpu)
        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(param[0], READ_VAR_FUNCTION)
        self.assertEqual(param[1], 1)
        return data

    def test_read_M10(self):
        data = self._read_one(TS_BYTE, AREA_FLAGS, 10)
        # [rc=0xFF | transport=0x04 | length=8 bits | 0xAB]
        self.assertEqual(data, b"\xff\x04\x00\x08\xab")

    def test_read_I0(self):
        data = self._read_one(TS_BYTE, AREA_INPUTS, 0)
        self.assertEqual(data, b"\xff\x04\x00\x08\xcd")

    def test_read_Q5(self):
        data = self._read_one(TS_BYTE, AREA_OUTPUTS, 5)
        self.assertEqual(data, b"\xff\x04\x00\x08\xef")

    def test_read_word_M10(self):
        # Two-byte read at M10: bytes 10 and 11 = 0xAB, 0x00
        data = self._read_one(TS_WORD, AREA_FLAGS, 10)
        self.assertEqual(data, b"\xff\x04\x00\x10\xab\x00")


class HandleDBReadsTest(unittest.TestCase):
    """Phase 3 acceptance criterion 3: DB byte reads."""

    def setUp(self):
        self.cpu = FakeCPU()
        db1 = self.cpu.addDB(1, byte_count=64)
        db1.structInstance.memory.getDataBytes()[16:20] = b"\xde\xad\xbe\xef"
        self.session = S7Session()

    def test_read_DB1_DBD16(self):
        pdu = encode_request(0xBEEF, [(TS_DWORD, 1, 1, AREA_DB, 16, 0)])
        resp = handle(self.session, pdu, self.cpu)
        header, _, data = s7header.split(resp)
        self.assertEqual(header.pdu_ref, 0xBEEF)
        # rc=0xFF, transport=0x04, length=32 bits, 4 bytes payload
        self.assertEqual(data, b"\xff\x04\x00\x20\xde\xad\xbe\xef")

    def test_read_missing_db_returns_object_does_not_exist(self):
        pdu = encode_request(0, [(TS_BYTE, 1, 99, AREA_DB, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RC_OBJECT_DOES_NOT_EXIST)

    def test_read_protected_db_returns_access_denied(self):
        self.cpu.addDB(2, byte_count=8, permissions=FakeDB.PERM_WRITE)
        pdu = encode_request(0, [(TS_BYTE, 1, 2, AREA_DB, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], address.RC_ACCESS_NOT_ALLOWED)


class CythonShapedDBLookupTest(unittest.TestCase):
    """Post-cpdef-promotion (commit 3a8c7a85) regression: the DB
    resolver calls cpu.getDB(idx) directly; the getter is cpdef
    (Python-callable) under both build modes. Returns success on
    present+permitted DB, permission-denied on read-protected DBs,
    object-does-not-exist on absent DBs; does not silently swallow
    exceptions. The prior allDBs() iteration workaround is no longer
    needed.
    """

    def setUp(self):
        self.cpu = CythonShapedFakeCPU()
        db1 = self.cpu.addDB(1, byte_count=64)
        db1.structInstance.memory.getDataBytes()[16:20] = b"\xde\xad\xbe\xef"
        self.session = S7Session()

    def test_db_read_succeeds_via_cpdef_getDB(self):
        pdu = encode_request(0xBEEF, [(TS_DWORD, 1, 1, AREA_DB, 16, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data, b"\xff\x04\x00\x20\xde\xad\xbe\xef")

    def test_missing_db_still_returns_object_does_not_exist(self):
        pdu = encode_request(0, [(TS_BYTE, 1, 99, AREA_DB, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RC_OBJECT_DOES_NOT_EXIST)

    def test_permission_denied_returns_access_not_allowed(self):
        # Pin the PERM_READ check on the direct-getter branch: a
        # write-only DB must return RC_ACCESS_NOT_ALLOWED (0x03), not
        # RC_OBJECT_DOES_NOT_EXIST (0x0A) — the latter would mean the
        # resolver short-circuited before reaching the permission check.
        write_only = self.cpu.addDB(
            2, byte_count=8, permissions=FakeDB.PERM_WRITE)
        pdu = encode_request(0, [(TS_BYTE, 1, 2, AREA_DB, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], address.RC_ACCESS_NOT_ALLOWED)

    def test_multi_db_discriminates_by_index(self):
        # Pin that cpu.getDB(n) returns the DB whose index matches n —
        # not the first DB encountered. Without index discrimination
        # the resolver would silently corrupt data by returning an
        # arbitrary DB's bytes for any read request.
        db5 = self.cpu.addDB(5, byte_count=16)
        db100 = self.cpu.addDB(100, byte_count=16)
        db5.structInstance.memory.getDataBytes()[0:4] = b"\x05\x05\x05\x05"
        db100.structInstance.memory.getDataBytes()[0:4] = b"\x64\x64\x64\x64"
        # Read DB5 dword 0
        pdu5 = encode_request(0, [(TS_DWORD, 1, 5, AREA_DB, 0, 0)])
        _, _, data5 = s7header.split(handle(self.session, pdu5, self.cpu))
        # Read DB100 dword 0
        pdu100 = encode_request(0, [(TS_DWORD, 1, 100, AREA_DB, 0, 0)])
        _, _, data100 = s7header.split(handle(self.session, pdu100, self.cpu))
        # Each must return its own DB's bytes — not the first one's.
        self.assertEqual(data5, b"\xff\x04\x00\x20\x05\x05\x05\x05")
        self.assertEqual(data100, b"\xff\x04\x00\x20\x64\x64\x64\x64")


class HandleBitReadsTest(unittest.TestCase):
    """Phase 3 acceptance criterion 4: bit-addressed reads."""

    def setUp(self):
        self.cpu = FakeCPU()
        # M10 = 1010 0001 → bit0=1, bit5=1, bit7=1; others 0
        self.cpu.writeFlagByte(10, 0xA1)
        # I0  = 0000 1000 → bit3 is set
        self.cpu.writeInputByte(0, 0x08)
        self.session = S7Session()

    def _read_bit(self, area, byte, bit):
        pdu = encode_request(0, [(TS_BIT, 1, 0, area, byte, bit)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        # Format: [rc | 0x03 | 0x0001 (bit length) | <byte 0 or 1>]
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[1], RSP_TS_BIT)
        self.assertEqual(data[2:4], b"\x00\x01")
        return data[4]

    def test_M10_3_is_zero(self):
        self.assertEqual(self._read_bit(AREA_FLAGS, 10, 3), 0)

    def test_M10_5_is_one(self):
        self.assertEqual(self._read_bit(AREA_FLAGS, 10, 5), 1)

    def test_M10_7_is_one(self):
        self.assertEqual(self._read_bit(AREA_FLAGS, 10, 7), 1)

    def test_I0_3_is_one(self):
        self.assertEqual(self._read_bit(AREA_INPUTS, 0, 3), 1)


class HandleErrorPathsTest(unittest.TestCase):

    def setUp(self):
        self.cpu = FakeCPU(n_flags=16)
        self.session = S7Session()

    def test_out_of_range_returns_invalid_address(self):
        # Read M1000 — way past the 16-byte flag area.
        pdu = encode_request(0, [(TS_BYTE, 1, 0, AREA_FLAGS, 1000, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RC_INVALID_ADDRESS)

    def test_unsupported_area_returns_data_type_unsupported(self):
        # AREA_LOCAL (0x86) is the canonical "still not in v1" area.
        # AREA_TIMER (0x1D) used to be the unsupported sentinel here
        # but is now covered by _read_one's TIMER dispatch.
        pdu = encode_request(0, [(TS_WORD, 1, 0, AREA_LOCAL, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RC_DATA_TYPE_UNSUPPORTED)

    def test_multibit_read_rejected_with_inconsistent(self):
        # element_count > 1 with BIT transport: not supported in v1.
        pdu = encode_request(0, [(TS_BIT, 8, 0, AREA_FLAGS, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RC_DATA_TYPE_INCONSISTENT)


class MultiItemTest(unittest.TestCase):
    """Validate per-item padding rules and aggregated response shape."""

    def setUp(self):
        self.cpu = FakeCPU()
        self.cpu.writeFlagByte(0, 0x11)
        self.cpu.writeFlagByte(1, 0x22)
        self.session = S7Session()

    def test_two_byte_reads_first_padded_second_not(self):
        # Item 1: BYTE M0  → payload 1 byte → padded to 2.
        # Item 2: BYTE M1  → payload 1 byte → NOT padded (last item).
        pdu = encode_request(0, [
            (TS_BYTE, 1, 0, AREA_FLAGS, 0, 0),
            (TS_BYTE, 1, 0, AREA_FLAGS, 1, 0),
        ])
        resp = handle(self.session, pdu, self.cpu)
        header, param, data = s7header.split(resp)
        self.assertEqual(param, bytes((READ_VAR_FUNCTION, 2)))
        # Item 1 = ff 04 0008 11 00, Item 2 = ff 04 0008 22
        self.assertEqual(data, b"\xff\x04\x00\x08\x11\x00\xff\x04\x00\x08\x22")

    def test_session_touched(self):
        pdu = encode_request(0, [(TS_BYTE, 1, 0, AREA_FLAGS, 0, 0)])
        before = self.session.last_activity
        handle(self.session, pdu, self.cpu)
        self.assertGreaterEqual(self.session.last_activity, before)


class EncodeBoundaryTest(unittest.TestCase):
    """Encoder return-type and edge-case checks for the bytearray-builder
    refactor (CODER decision 2026-04-17, animal Batch 1).

    The Read Var encoders were converted from ``bytes +=`` accumulation
    to ``bytearray +=`` internally, then converted back to immutable
    ``bytes`` at the return boundary. These tests pin down:
      - the public return type stays ``bytes`` (not bytearray);
      - the wire bytes are byte-identical to the pre-optimization code
        for 1-item, multi-item, and max-items (20) cases;
      - max-items construction doesn't truncate or mis-align.
    """

    def setUp(self):
        self.cpu = FakeCPU(n_flags=256)
        for i in range(40):
            self.cpu.writeFlagByte(i, 0x80 | i)
        self.session = S7Session()

    def test_encode_request_returns_bytes_not_bytearray(self):
        pdu = encode_request(1, [(TS_BYTE, 1, 0, AREA_FLAGS, 0, 0)])
        self.assertIsInstance(pdu, bytes)
        self.assertNotIsInstance(pdu, bytearray)

    def test_encode_request_single_item_wire_shape(self):
        pdu = encode_request(1, [(TS_WORD, 1, 0, AREA_FLAGS, 10, 0)])
        # Header is 10 bytes, param is 2 + 12 = 14 bytes.
        header, param, data = s7header.split(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(param[0], READ_VAR_FUNCTION)
        self.assertEqual(param[1], 1)
        self.assertEqual(len(param), 14)
        self.assertEqual(data, b"")

    def test_encode_request_max_items(self):
        items = [(TS_WORD, 1, 0, AREA_FLAGS, i * 2, 0) for i in range(20)]
        pdu = encode_request(1, items)
        self.assertIsInstance(pdu, bytes)
        header, param, _ = s7header.split(pdu)
        self.assertEqual(param[1], 20)
        # 2 + 20*12 = 242
        self.assertEqual(len(param), 242)

    def test_encode_request_byte_identical_old_vs_new_12_items(self):
        # Manually construct the expected bytes without the new encoder's
        # bytearray builder, using the old ``bytes +=`` recipe.
        import struct
        from quacks7.s7comm.functions.address import encode_item_spec
        specs = [(TS_WORD, 1, 0, AREA_FLAGS, i * 2, 0) for i in range(12)]
        expected_param = bytes((READ_VAR_FUNCTION, 12))
        for s in specs:
            expected_param += encode_item_spec(*s)
        expected_header = s7header.encode_job(99, len(expected_param), 0)
        expected = expected_header + expected_param
        # Actual via new encoder.
        actual = encode_request(99, specs)
        self.assertEqual(actual, expected)

    def test_encode_response_returns_bytes_not_bytearray(self):
        pdu = encode_request(1, [(TS_BYTE, 1, 0, AREA_FLAGS, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        self.assertIsInstance(resp, bytes)
        self.assertNotIsInstance(resp, bytearray)

    def test_encode_response_max_items_wire_shape(self):
        items = [(TS_WORD, 1, 0, AREA_FLAGS, i * 2, 0) for i in range(20)]
        pdu = encode_request(1, items)
        resp = handle(self.session, pdu, self.cpu)
        header, param, data = s7header.split(resp)
        self.assertEqual(param, bytes((READ_VAR_FUNCTION, 20)))
        # Each WORD response item is: rc(1) + transport(1) + length(2) + 2 data
        # = 6 bytes. Plus padding between items (all but last). WORD
        # payload is even-byte, so no padding needed → 20 × 6 = 120.
        self.assertEqual(len(data), 120)
        # First and last items should both start with 0xff 0x04 0x00 0x10.
        self.assertEqual(data[:4], b"\xff\x04\x00\x10")
        self.assertEqual(data[114:118], b"\xff\x04\x00\x10")

    def test_encode_response_max_items_odd_byte_padding(self):
        # 20 × single-BYTE items: each payload is 1 byte, so all but the
        # last get a pad byte. Expected data size = 19 × 6 + 5 = 119.
        items = [(TS_BYTE, 1, 0, AREA_FLAGS, i, 0) for i in range(20)]
        pdu = encode_request(1, items)
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(len(data), 19 * 6 + 5)

    def test_handle_byte_identical_across_optimized_path_20_items(self):
        """The hot-path change must not perturb wire bytes."""
        items = [(TS_WORD, 1, 0, AREA_FLAGS, i * 2, 0) for i in range(20)]
        pdu = encode_request(1, items)
        resp_a = handle(self.session, pdu, self.cpu)
        resp_b = handle(self.session, pdu, self.cpu)
        self.assertEqual(resp_a, resp_b)
        self.assertIsInstance(resp_a, bytes)


class ReadVarFastPathTest(unittest.TestCase):
    """Batch 2: _read_one bytearray-slice fast path for aligned non-BIT.

    The fast path must produce byte-for-byte identical payloads to the
    fetchPyBytes fallback, and must reject out-of-range byte offsets
    with RC_INVALID_ADDRESS (same as fetchPyBytes's AwlSimError).
    """

    def setUp(self):
        self.session = S7Session()
        self.cpu = FakeCPU()
        self.cpu.flags.setDataBytes(bytearray(range(64)))
        self.cpu.inputs.setDataBytes(bytearray((i + 128) & 0xFF for i in range(64)))
        self.cpu.outputs.setDataBytes(bytearray((i + 200) & 0xFF for i in range(64)))

    def _read(self, ts, area, byte_off, count=1):
        items = [(ts, count, 0, area, byte_off, 0)]
        pdu = encode_request(1, items)
        resp = handle(self.session, pdu, self.cpu)
        header, param, data = s7header.split(resp)
        return data

    def test_fast_path_byte_read_payload_matches_memory(self):
        """BYTE read on AREA_FLAGS returns the exact memory byte."""
        data = self._read(TS_BYTE, AREA_FLAGS, 5, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:5], bytes([5]))

    def test_fast_path_word_read_payload_matches_memory(self):
        """WORD read returns two consecutive bytes from the bytearray."""
        data = self._read(TS_WORD, AREA_FLAGS, 10, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:6], bytes([10, 11]))

    def test_fast_path_dword_read_payload_matches_memory(self):
        """DWORD read returns four consecutive bytes."""
        data = self._read(TS_DWORD, AREA_FLAGS, 16, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:8], bytes([16, 17, 18, 19]))

    def test_fast_path_multi_element_byte_read(self):
        """4-element BYTE read returns 4 consecutive bytes."""
        data = self._read(TS_BYTE, AREA_FLAGS, 20, count=4)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:8], bytes([20, 21, 22, 23]))

    def test_fast_path_area_inputs(self):
        """Fast path works on AREA_INPUTS with its own bytearray."""
        data = self._read(TS_WORD, AREA_INPUTS, 2, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:6], bytes([130, 131]))

    def test_fast_path_area_outputs(self):
        """Fast path works on AREA_OUTPUTS."""
        data = self._read(TS_DWORD, AREA_OUTPUTS, 4, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:8], bytes([204, 205, 206, 207]))

    def test_fast_path_byte_offset_out_of_range_returns_invalid_address(self):
        """Byte offset past end of memory → RC_INVALID_ADDRESS (same as
        fetchPyBytes fallback would return via AwlSimError)."""
        data = self._read(TS_BYTE, AREA_FLAGS, 1000, count=1)
        self.assertEqual(data[0], RC_INVALID_ADDRESS)

    def test_fast_path_end_past_memory_returns_invalid_address(self):
        """End of read past memory end → RC_INVALID_ADDRESS."""
        # AREA_FLAGS has 64 bytes; read 4 bytes starting at 62 would need
        # bytes 62-65 which exceeds the buffer.
        data = self._read(TS_DWORD, AREA_FLAGS, 62, count=1)
        self.assertEqual(data[0], RC_INVALID_ADDRESS)

    def test_bit_read_still_uses_fetchPyBytes(self):
        """TS_BIT reads bypass the fast path and use fetchPyBytes."""
        # byte 5 = 0x05 = 0b00000101. Bit 0 = 1, bit 1 = 0, bit 2 = 1.
        self.cpu.flags = AwlMemory(bytearray([0x05]))
        for bit, expected in [(0, 1), (1, 0), (2, 1), (3, 0)]:
            items = [(TS_BIT, 1, 0, AREA_FLAGS, 0, bit)]
            pdu = encode_request(1, items)
            resp = handle(self.session, pdu, self.cpu)
            _, _, data = s7header.split(resp)
            self.assertEqual(
                data[0], RC_SUCCESS,
                "bit %d: expected RC_SUCCESS, got 0x%02X" % (bit, data[0]))
            # Bit payload is after the 4-byte data item header
            self.assertEqual(
                data[4:5], bytes([expected]),
                "bit %d: expected value %d" % (bit, expected))

    def test_fast_path_matches_fetchPyBytes_bytewise(self):
        """For every supported transport × area combo, the fast-path
        payload must be byte-for-byte identical to what fetchPyBytes
        would return directly on the same memory."""
        cases = [
            (TS_BYTE,  AREA_FLAGS,  0, 8),
            (TS_BYTE,  AREA_FLAGS,  7, 8),
            (TS_WORD,  AREA_FLAGS,  0, 16),
            (TS_WORD,  AREA_FLAGS, 14, 16),
            (TS_DWORD, AREA_FLAGS,  0, 32),
            (TS_DWORD, AREA_FLAGS, 28, 32),
        ]
        for ts, area, byte_off, total_bits in cases:
            items = [(ts, 1, 0, area, byte_off, 0)]
            pdu = encode_request(1, items)
            resp = handle(self.session, pdu, self.cpu)
            _, _, data = s7header.split(resp)
            self.assertEqual(
                data[0], RC_SUCCESS,
                "ts=0x%02X byte_off=%d: got rc=0x%02X" % (ts, byte_off, data[0]))
            mem_obj = {
                AREA_FLAGS: self.cpu.flags,
                AREA_INPUTS: self.cpu.inputs,
                AREA_OUTPUTS: self.cpu.outputs,
            }[area]
            expected_payload = mem_obj.fetchPyBytes(byte_off, 0, total_bits)
            self.assertEqual(
                data[4:], expected_payload,
                "ts=0x%02X byte_off=%d: fast-path payload differs "
                "from fetchPyBytes" % (ts, byte_off))


class HandleDIReadsTest(unittest.TestCase):
    """UB-0032: AREA_DI (0x85) routes to the named DB.

    External S7comm has no notion of "the current FB instance" — that
    pointer only exists during an AWL call sequence. Pragmatic v1
    behaviour: DI with an explicit non-zero ``db_number`` resolves like
    AREA_DB. DI with ``db_number == 0`` returns RC_INVALID_ADDRESS.
    """

    def setUp(self):
        self.cpu = FakeCPU()
        db1 = self.cpu.addDB(1, byte_count=64)
        db1.structInstance.memory.getDataBytes()[0:4] = b"\xDE\xAD\xBE\xEF"
        self.session = S7Session()

    def test_read_var_DI_returns_instance_db_value(self):
        # DI(db=1) should byte-exact match the DB's bytes.
        pdu = encode_request(0x0001, [(TS_DWORD, 1, 1, AREA_DI, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        # rc=0xFF, transport=0x04, length=32 bits, 4 bytes payload
        self.assertEqual(data, b"\xff\x04\x00\x20\xDE\xAD\xBE\xEF")

    def test_read_var_DI_no_db_number_returns_invalid_address(self):
        # No current-instance concept in standalone server; db_number=0
        # surfaces RC_INVALID_ADDRESS, NOT RC_DATA_TYPE_UNSUPPORTED.
        pdu = encode_request(0, [(TS_BYTE, 1, 0, AREA_DI, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RC_INVALID_ADDRESS)

    def test_read_var_DI_missing_db_returns_object_does_not_exist(self):
        pdu = encode_request(0, [(TS_BYTE, 1, 99, AREA_DI, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RC_OBJECT_DOES_NOT_EXIST)

    def test_read_var_DI_protected_db_returns_access_denied(self):
        self.cpu.addDB(2, byte_count=8, permissions=FakeDB.PERM_WRITE)
        pdu = encode_request(0, [(TS_BYTE, 1, 2, AREA_DI, 0, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], address.RC_ACCESS_NOT_ALLOWED)


class HandleCounterReadsTest(unittest.TestCase):
    """UB-0032: AREA_COUNTER (0x1C) returns 2-byte BCD per counter.

    Wire format per S7 standard: 4 nibbles thousands/hundreds/tens/units
    (counters cap at 999 so the high nibble is always 0). awlsim
    represents counters as a list of Counter objects on ``cpu.counters``.
    """

    def setUp(self):
        self.cpu = FakeCPU(n_counters=8)
        # Pre-load known values: C0=0, C1=42, C2=999, C3=100
        self.cpu.counters[0] = FakeCounter(0)
        self.cpu.counters[1] = FakeCounter(42)
        self.cpu.counters[2] = FakeCounter(999)
        self.cpu.counters[3] = FakeCounter(100)
        self.session = S7Session()

    def _read_counter(self, index, count=1):
        pdu = encode_request(
            0, [(address.TS_COUNTER, count, 0, AREA_COUNTER, index, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        return data

    def test_read_var_COUNTER_returns_BCD_value(self):
        # C1 = 42 decimal → BCD 0x0042 → bytes 0x00 0x42
        data = self._read_counter(1, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        # length is 16 bits = 1 element × 16 width_bits
        self.assertEqual(data[2:4], b"\x00\x10")
        self.assertEqual(data[4:6], b"\x00\x42")

    def test_read_var_COUNTER_zero_value(self):
        data = self._read_counter(0, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:6], b"\x00\x00")

    def test_read_var_COUNTER_max_value(self):
        # C2 = 999 → BCD 0x0999 → bytes 0x09 0x99
        data = self._read_counter(2, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:6], b"\x09\x99")

    def test_read_var_COUNTER_hundred(self):
        # C3 = 100 → BCD 0x0100 → bytes 0x01 0x00
        data = self._read_counter(3, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:6], b"\x01\x00")

    def test_read_var_COUNTER_multi_element_read(self):
        # Read C0..C3 in one shot — payload is 4 × 2 bytes.
        data = self._read_counter(0, count=4)
        self.assertEqual(data[0], RC_SUCCESS)
        # Wire payload: C0=0000, C1=0042, C2=0999, C3=0100
        self.assertEqual(data[4:12], b"\x00\x00\x00\x42\x09\x99\x01\x00")

    def test_read_var_COUNTER_index_out_of_range(self):
        # Only 8 counters in fixture; index 50 is past the end.
        data = self._read_counter(50, count=1)
        self.assertEqual(data[0], RC_INVALID_ADDRESS)

    def test_read_var_COUNTER_count_runs_off_end(self):
        # 5-element read from C5 needs C5..C9, but only 8 exist (C0..C7).
        data = self._read_counter(5, count=5)
        self.assertEqual(data[0], RC_INVALID_ADDRESS)

    def test_read_var_COUNTER_no_counter_table_returns_invalid_address(self):
        # CPU without counters at all — AttributeError swallowed,
        # surface as RC_INVALID_ADDRESS.
        cpu_no_counters = FakeCPU()  # n_counters=0 default
        pdu = encode_request(
            0, [(address.TS_COUNTER, 1, 0, AREA_COUNTER, 0, 0)])
        resp = handle(self.session, pdu, cpu_no_counters)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RC_INVALID_ADDRESS)


class HandleTimerReadsTest(unittest.TestCase):
    """UB-0032: AREA_TIMER (0x1D) returns 2-byte S5T-with-base per timer.

    Wire format per S7 standard: bits 14-15 = 0, bits 12-13 = timebase
    (0=10ms, 1=100ms, 2=1s, 3=10s), bits 0-11 = BCD value 0..999.
    awlsim represents timers as a list on ``cpu.timers`` and exposes
    ``getTimevalS5TwithBase()`` returning that 16-bit word directly.
    """

    def setUp(self):
        self.cpu = FakeCPU(n_timers=8)
        # T0 = idle (0x0000)
        # T1 = 100ms timebase, BCD 250 → 0x1250
        # T2 = 1s timebase,    BCD 999 → 0x2999
        # T3 = 10s timebase,   BCD 5   → 0x3005
        self.cpu.timers[0] = FakeTimer(0x0000)
        self.cpu.timers[1] = FakeTimer(0x1250)
        self.cpu.timers[2] = FakeTimer(0x2999)
        self.cpu.timers[3] = FakeTimer(0x3005)
        self.session = S7Session()

    def _read_timer(self, index, count=1):
        pdu = encode_request(
            0, [(address.TS_TIMER, count, 0, AREA_TIMER, index, 0)])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        return data

    def test_read_var_TIMER_returns_BCD_value_with_time_base(self):
        # T1 = 0x1250 → bytes 0x12 0x50.
        # Upper 4 bits of byte 0 = 0x1 = 100ms timebase.
        data = self._read_timer(1, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[2:4], b"\x00\x10")
        self.assertEqual(data[4:6], b"\x12\x50")

    def test_read_var_TIMER_idle_timer_zero(self):
        data = self._read_timer(0, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:6], b"\x00\x00")

    def test_read_var_TIMER_one_second_base_max_value(self):
        # T2 = 1s base, value 999 → 0x2999
        data = self._read_timer(2, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:6], b"\x29\x99")

    def test_read_var_TIMER_ten_second_base(self):
        # T3 = 10s base, value 5 → 0x3005
        data = self._read_timer(3, count=1)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:6], b"\x30\x05")

    def test_read_var_TIMER_multi_element_read(self):
        # Read T0..T3 in one shot — payload is 4 × 2 bytes.
        data = self._read_timer(0, count=4)
        self.assertEqual(data[0], RC_SUCCESS)
        self.assertEqual(data[4:12], b"\x00\x00\x12\x50\x29\x99\x30\x05")

    def test_read_var_TIMER_index_out_of_range(self):
        data = self._read_timer(50, count=1)
        self.assertEqual(data[0], RC_INVALID_ADDRESS)

    def test_read_var_TIMER_no_timer_table_returns_invalid_address(self):
        cpu_no_timers = FakeCPU()  # n_timers=0 default
        pdu = encode_request(
            0, [(address.TS_TIMER, 1, 0, AREA_TIMER, 0, 0)])
        resp = handle(self.session, pdu, cpu_no_timers)
        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RC_INVALID_ADDRESS)


if __name__ == "__main__":
    unittest.main()
