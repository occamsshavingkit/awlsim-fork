# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for Write Var (S7 function 0x05).
#
# Covers Phase 3 acceptance criteria 5 (M + DB write round-trip) and
# 6 (Q-area write visible in output image). The write → read round-trip
# uses the S1 read_var.handle() against the same FakeCPU so we validate
# end-to-end that the byte we wrote is the byte the next read returns.
#

import unittest

from awlsim.core.memory import AwlMemory

from quacks7.s7comm import s7header
from quacks7.s7comm.functions import address, read_var, write_var
from quacks7.s7comm.functions.address import (
    AREA_DB,
    AREA_FLAGS,
    AREA_OUTPUTS,
    AREA_TIMER,
    RC_SUCCESS,
    RC_OBJECT_DOES_NOT_EXIST,
    RC_ACCESS_NOT_ALLOWED,
    RC_DATA_TYPE_UNSUPPORTED,
    TS_BIT,
    TS_BYTE,
    TS_DWORD,
    TS_WORD,
)
from quacks7.s7comm.functions.write_var import (
    WRITE_VAR_FUNCTION,
    WriteVarError,
    decode_request,
    encode_request,
    handle,
)
from quacks7.s7comm.session import S7Session
from quacks7.tests.s7comm.test_read_var import (
    CythonShapedFakeCPU,
    FakeCPU,
    FakeDB,
)


class DecodeRequestTest(unittest.TestCase):

    def test_single_M_byte_write_decodes(self):
        pdu = encode_request(1, [
            ((TS_BYTE, 1, 0, AREA_FLAGS, 10, 0), b"\x42"),
        ])
        header, items, data_items = decode_request(pdu)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].area, AREA_FLAGS)
        transport, length, payload = data_items[0]
        self.assertEqual(payload, b"\x42")
        self.assertEqual(length, 8)

    def test_wrong_function_rejected(self):
        pdu = encode_request(0, [
            ((TS_BYTE, 1, 0, AREA_FLAGS, 0, 0), b"\x00"),
        ])
        bad = bytearray(pdu)
        bad[10] = 0x04  # function byte
        with self.assertRaises(WriteVarError):
            decode_request(bytes(bad))

    def test_truncated_data_rejected(self):
        pdu = encode_request(0, [
            ((TS_BYTE, 1, 0, AREA_FLAGS, 0, 0), b"\xaa"),
        ])
        with self.assertRaises(Exception):
            decode_request(pdu[:-1])


class HandleByteWritesTest(unittest.TestCase):
    """Phase 3 acceptance criterion 5: M + DB byte writes round-trip."""

    def setUp(self):
        self.cpu = FakeCPU()
        self.cpu.addDB(1, byte_count=64)
        self.session = S7Session()

    def _write_one(self, ts, area, byte, payload, db=0):
        pdu = encode_request(0xABCD, [
            ((ts, 1, db, area, byte, 0), payload),
        ])
        resp = handle(self.session, pdu, self.cpu)
        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0xABCD)
        self.assertEqual(param, bytes((WRITE_VAR_FUNCTION, 1)))
        return data

    def _read_back(self, ts, area, byte, db=0):
        pdu = read_var.encode_request(0, [(ts, 1, db, area, byte, 0)])
        resp = read_var.handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        return data

    def test_M10_byte_round_trip(self):
        rcs = self._write_one(TS_BYTE, AREA_FLAGS, 10, b"\x42")
        self.assertEqual(rcs, bytes((RC_SUCCESS,)))
        data = self._read_back(TS_BYTE, AREA_FLAGS, 10)
        self.assertEqual(data, b"\xff\x04\x00\x08\x42")

    def test_DB1_DBD16_round_trip(self):
        rcs = self._write_one(TS_DWORD, AREA_DB, 16, b"\xde\xad\xbe\xef", db=1)
        self.assertEqual(rcs, bytes((RC_SUCCESS,)))
        data = self._read_back(TS_DWORD, AREA_DB, 16, db=1)
        self.assertEqual(data, b"\xff\x04\x00\x20\xde\xad\xbe\xef")

    def test_MW4_word_round_trip(self):
        rcs = self._write_one(TS_WORD, AREA_FLAGS, 4, b"\x12\x34")
        self.assertEqual(rcs, bytes((RC_SUCCESS,)))
        data = self._read_back(TS_WORD, AREA_FLAGS, 4)
        self.assertEqual(data, b"\xff\x04\x00\x10\x12\x34")


class HandleOutputWriteTest(unittest.TestCase):
    """Phase 3 acceptance criterion 6: Q-area write is visible in image."""

    def setUp(self):
        self.cpu = FakeCPU()
        self.session = S7Session()

    def test_QB0_write_visible_in_output_image(self):
        pdu = encode_request(0, [
            ((TS_BYTE, 1, 0, AREA_OUTPUTS, 0, 0), b"\x55"),
        ])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data, bytes((RC_SUCCESS,)))
        self.assertEqual(self.cpu.outputs.getDataBytes()[0], 0x55)


class HandleBitWriteTest(unittest.TestCase):

    def setUp(self):
        self.cpu = FakeCPU()
        self.session = S7Session()

    def _write_bit(self, area, byte, bit, value):
        pdu = encode_request(0, [
            ((TS_BIT, 1, 0, area, byte, bit), bytes((value,))),
        ])
        return handle(self.session, pdu, self.cpu)

    def test_set_M10_3(self):
        resp = self._write_bit(AREA_FLAGS, 10, 3, 1)
        _, _, data = s7header.split(resp)
        self.assertEqual(data, bytes((RC_SUCCESS,)))
        self.assertEqual(self.cpu.flags.getDataBytes()[10] & 0x08, 0x08)

    def test_clear_M10_3(self):
        self.cpu.flags.getDataBytes()[10] = 0xFF
        self._write_bit(AREA_FLAGS, 10, 3, 0)
        self.assertEqual(self.cpu.flags.getDataBytes()[10] & 0x08, 0x00)


class HandleErrorPathsTest(unittest.TestCase):

    def setUp(self):
        self.cpu = FakeCPU(n_flags=16)
        self.session = S7Session()

    def test_missing_db_returns_object_does_not_exist(self):
        pdu = encode_request(0, [
            ((TS_BYTE, 1, 99, AREA_DB, 0, 0), b"\x00"),
        ])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data, bytes((RC_OBJECT_DOES_NOT_EXIST,)))

    def test_read_only_db_returns_access_denied(self):
        self.cpu.addDB(5, byte_count=8, permissions=FakeDB.PERM_READ)
        pdu = encode_request(0, [
            ((TS_BYTE, 1, 5, AREA_DB, 0, 0), b"\x00"),
        ])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data, bytes((RC_ACCESS_NOT_ALLOWED,)))

    def test_out_of_range_returns_invalid_address(self):
        pdu = encode_request(0, [
            ((TS_BYTE, 1, 0, AREA_FLAGS, 1000, 0), b"\x00"),
        ])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data, bytes((address.RC_INVALID_ADDRESS,)))

    def test_unsupported_area_returns_data_type_unsupported(self):
        pdu = encode_request(0, [
            ((TS_WORD, 1, 0, AREA_TIMER, 0, 0), b"\x00\x00"),
        ])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data, bytes((RC_DATA_TYPE_UNSUPPORTED,)))


class MultiItemTest(unittest.TestCase):

    def test_two_byte_writes_both_land(self):
        cpu = FakeCPU()
        session = S7Session()
        pdu = encode_request(0, [
            ((TS_BYTE, 1, 0, AREA_FLAGS, 0, 0), b"\x11"),
            ((TS_BYTE, 1, 0, AREA_FLAGS, 1, 0), b"\x22"),
        ])
        resp = handle(session, pdu, cpu)
        _, param, data = s7header.split(resp)
        self.assertEqual(param, bytes((WRITE_VAR_FUNCTION, 2)))
        self.assertEqual(data, bytes((RC_SUCCESS, RC_SUCCESS)))
        self.assertEqual(cpu.flags.getDataBytes()[0], 0x11)
        self.assertEqual(cpu.flags.getDataBytes()[1], 0x22)


class EncodeBoundaryTest(unittest.TestCase):
    """Encoder return-type and edge-case checks for the bytearray-builder
    refactor (CODER decision 2026-04-17, animal Batch 1).

    Write Var's ``encode_request`` was converted from ``bytes +=``
    accumulation to ``bytearray +=`` internally, then converted back to
    immutable ``bytes`` at the return boundary. These tests pin down:
      - the public return type stays ``bytes`` (not bytearray);
      - 1-item and max-items (20) round-trip correctly;
      - odd-byte payloads are padded identically to the pre-optimization
        implementation.
    """

    def setUp(self):
        self.cpu = FakeCPU(n_flags=256)
        self.cpu.addDB(1, byte_count=128)
        self.session = S7Session()

    def test_encode_request_returns_bytes_not_bytearray(self):
        pdu = encode_request(1, [
            ((TS_BYTE, 1, 0, AREA_FLAGS, 0, 0), b"\x42"),
        ])
        self.assertIsInstance(pdu, bytes)
        self.assertNotIsInstance(pdu, bytearray)

    def test_encode_request_single_item_wire_shape(self):
        pdu = encode_request(1, [
            ((TS_WORD, 1, 0, AREA_FLAGS, 10, 0), b"\x12\x34"),
        ])
        header, param, data = s7header.split(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(param[0], WRITE_VAR_FUNCTION)
        self.assertEqual(param[1], 1)
        # 2 + 1*12 = 14-byte param
        self.assertEqual(len(param), 14)
        # Data for 1 WORD item is: rc(1) + transport(1) + length(2) + 2 data
        # = 6 bytes. Last item → no pad.
        self.assertEqual(len(data), 6)
        self.assertEqual(data, b"\x00\x04\x00\x10\x12\x34")

    def test_encode_request_max_items(self):
        items = [
            ((TS_WORD, 1, 0, AREA_FLAGS, i * 2, 0), bytes((i, i ^ 0xA5)))
            for i in range(20)
        ]
        pdu = encode_request(1, items)
        self.assertIsInstance(pdu, bytes)
        _, param, data = s7header.split(pdu)
        self.assertEqual(param[1], 20)
        self.assertEqual(len(param), 2 + 20 * 12)
        # 20 WORD payloads × (4 header + 2 data) = 120 bytes, no pad.
        self.assertEqual(len(data), 120)

    def test_encode_request_odd_payload_padded_except_last(self):
        # Two BYTE items: first should be padded, second not.
        items = [
            ((TS_BYTE, 1, 0, AREA_FLAGS, 0, 0), b"\xaa"),
            ((TS_BYTE, 1, 0, AREA_FLAGS, 1, 0), b"\xbb"),
        ]
        pdu = encode_request(1, items)
        _, _, data = s7header.split(pdu)
        # Item1: rc(1) + ts(1) + len(2=0x0008) + data(1) + pad(1) = 6
        # Item2: rc(1) + ts(1) + len(2=0x0008) + data(1)          = 5
        # Total: 11 bytes
        self.assertEqual(len(data), 11)
        self.assertEqual(
            data,
            b"\x00\x04\x00\x08\xaa\x00\x00\x04\x00\x08\xbb")

    def test_encode_request_byte_identical_old_vs_new_12_items(self):
        # Reconstruct the expected PDU via the old ``bytes +=`` pattern
        # to ensure the bytearray builder produces identical wire bytes.
        import struct
        from quacks7.s7comm.functions.address import (
            encode_item_spec, RSP_TS_BYTE_WORD_DWORD,
        )
        specs = [
            ((TS_WORD, 1, 0, AREA_FLAGS, i * 2, 0), bytes((i, i + 1)))
            for i in range(12)
        ]
        param = bytes((WRITE_VAR_FUNCTION, 12))
        for (spec, _) in specs:
            ts, n, db, area, byte_off, bit_off = spec
            param += encode_item_spec(ts, n, db, area, byte_off, bit_off)
        data = b""
        last = len(specs) - 1
        for i, (spec, payload) in enumerate(specs):
            length = len(payload) * 8
            item = (
                struct.pack(">BBH", 0x00, RSP_TS_BYTE_WORD_DWORD, length)
                + bytes(payload))
            if i != last and len(payload) % 2 == 1:
                item += b"\x00"
            data += item
        expected = s7header.encode_job(7, len(param), len(data)) + param + data
        actual = encode_request(7, specs)
        self.assertEqual(actual, expected)

    def test_round_trip_via_decode_then_handle(self):
        """Encode → handle → decode round trip still lands the correct
        bytes in CPU memory. This protects against the bytearray/bytes
        conversion at the boundary silently corrupting payloads."""
        items = [
            ((TS_WORD, 1, 0, AREA_FLAGS, i * 2, 0), bytes((i, 0xFF - i)))
            for i in range(10)
        ]
        pdu = encode_request(0, items)
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data, bytes((RC_SUCCESS,) * 10))
        for i in range(10):
            self.assertEqual(
                self.cpu.flags.getDataBytes()[i * 2], i)
            self.assertEqual(
                self.cpu.flags.getDataBytes()[i * 2 + 1], 0xFF - i)


class CythonShapedDBWriteTest(unittest.TestCase):
    """CODER-0030 regression (audit F1): the Write Var DB resolver must
    use cpu.allDBs() rather than cpu.getDB(), because S7CPU.getDB is
    cdef-only in Cython builds (cpu.pxd.in:123). Pre-fix, every Write
    Var to a DB area returned rc=0x0A under AWLSIM_CYTHON=2 — silent
    data loss for any S7comm client writing to a DB.
    """

    def setUp(self):
        self.cpu = CythonShapedFakeCPU()
        self.cpu.addDB(1, byte_count=64)
        self.session = S7Session()

    def test_db_write_succeeds_when_getDB_is_unavailable(self):
        pdu = encode_request(0xBEEF, [
            ((TS_DWORD, 1, 1, AREA_DB, 16, 0), b"\xde\xad\xbe\xef"),
        ])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        # Pre-fix this returned data[0] == 0x0A (RC_OBJECT_DOES_NOT_EXIST)
        # because the AttributeError raised by .getDB was swallowed.
        self.assertEqual(data, bytes((RC_SUCCESS,)))
        # Verify the bytes actually landed in the DB.
        db = next(iter(self.cpu.allDBs()))
        self.assertEqual(
            bytes(db.structInstance.memory.getDataBytes()[16:20]),
            b"\xde\xad\xbe\xef")

    def test_missing_db_still_returns_object_does_not_exist(self):
        pdu = encode_request(0, [
            ((TS_BYTE, 1, 99, AREA_DB, 0, 0), b"\x42"),
        ])
        resp = handle(self.session, pdu, self.cpu)
        _, _, data = s7header.split(resp)
        self.assertEqual(data, bytes((RC_OBJECT_DOES_NOT_EXIST,)))


if __name__ == "__main__":
    unittest.main()
