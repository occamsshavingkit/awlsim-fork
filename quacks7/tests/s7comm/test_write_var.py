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
from quacks7.tests.s7comm.test_read_var import FakeCPU, FakeDB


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


if __name__ == "__main__":
    unittest.main()
