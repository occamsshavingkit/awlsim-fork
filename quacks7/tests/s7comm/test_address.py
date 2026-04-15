# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for the 12-byte item-spec codec.
#

import unittest

from quacks7.s7comm.functions import address
from quacks7.s7comm.functions.address import (
    AREA_DB,
    AREA_FLAGS,
    AREA_INPUTS,
    AREA_OUTPUTS,
    AddressError,
    ITEM_SPEC_SIZE,
    ItemSpec,
    RC_SUCCESS,
    REMAINING_LENGTH,
    RSP_TS_BIT,
    RSP_TS_BYTE_WORD_DWORD,
    SYNTAX_ID_S7ANY,
    TS_BIT,
    TS_BYTE,
    TS_DWORD,
    TS_REAL,
    TS_WORD,
    VAR_SPEC,
    decode_item_spec,
    encode_data_item,
    encode_item_spec,
    response_transport,
)


class EncodeItemSpecTest(unittest.TestCase):

    def test_M10_byte_layout(self):
        # M10 = byte address 10 → 24-bit field = 10 << 3 = 80 = 0x000050
        spec = encode_item_spec(
            transport_size=TS_BYTE, element_count=1, db_number=0,
            area=AREA_FLAGS, byte_offset=10, bit_offset=0)
        self.assertEqual(len(spec), ITEM_SPEC_SIZE)
        self.assertEqual(spec[0], VAR_SPEC)
        self.assertEqual(spec[1], REMAINING_LENGTH)
        self.assertEqual(spec[2], SYNTAX_ID_S7ANY)
        self.assertEqual(spec[3], TS_BYTE)
        self.assertEqual(spec[4:6], b"\x00\x01")  # element count
        self.assertEqual(spec[6:8], b"\x00\x00")  # DB number
        self.assertEqual(spec[8], AREA_FLAGS)
        self.assertEqual(spec[9:12], b"\x00\x00\x50")

    def test_M10_3_bit_layout(self):
        # M10.3 = 10 * 8 + 3 = 83 = 0x000053
        spec = encode_item_spec(TS_BIT, 1, 0, AREA_FLAGS, 10, 3)
        self.assertEqual(spec[3], TS_BIT)
        self.assertEqual(spec[9:12], b"\x00\x00\x53")

    def test_DB1_DBX5_3_layout(self):
        # DB1.DBX5.3 = 5 * 8 + 3 = 43 = 0x00002B
        spec = encode_item_spec(TS_BIT, 1, 1, AREA_DB, 5, 3)
        self.assertEqual(spec[6:8], b"\x00\x01")  # DB 1
        self.assertEqual(spec[8], AREA_DB)
        self.assertEqual(spec[9:12], b"\x00\x00\x2B")

    def test_bit_offset_out_of_range_rejected(self):
        with self.assertRaises(AddressError):
            encode_item_spec(TS_BIT, 1, 0, AREA_FLAGS, 0, 8)

    def test_byte_offset_out_of_range_rejected(self):
        with self.assertRaises(AddressError):
            encode_item_spec(TS_BYTE, 1, 0, AREA_FLAGS, 1 << 21, 0)


class DecodeItemSpecTest(unittest.TestCase):

    def test_roundtrip_byte(self):
        spec = encode_item_spec(TS_WORD, 4, 0, AREA_INPUTS, 100, 0)
        out = decode_item_spec(spec)
        self.assertEqual(out.transport_size, TS_WORD)
        self.assertEqual(out.element_count, 4)
        self.assertEqual(out.db_number, 0)
        self.assertEqual(out.area, AREA_INPUTS)
        self.assertEqual(out.byte_offset, 100)
        self.assertEqual(out.bit_offset, 0)
        self.assertEqual(out.width_bits, 16)
        self.assertEqual(out.total_bits, 64)

    def test_roundtrip_bit(self):
        spec = encode_item_spec(TS_BIT, 1, 0, AREA_FLAGS, 10, 7)
        out = decode_item_spec(spec)
        self.assertEqual(out.transport_size, TS_BIT)
        self.assertEqual(out.byte_offset, 10)
        self.assertEqual(out.bit_offset, 7)
        self.assertEqual(out.width_bits, 1)

    def test_roundtrip_db(self):
        spec = encode_item_spec(TS_DWORD, 1, 42, AREA_DB, 16, 0)
        out = decode_item_spec(spec)
        self.assertEqual(out.area, AREA_DB)
        self.assertEqual(out.db_number, 42)
        self.assertEqual(out.width_bits, 32)

    def test_wrong_size_rejected(self):
        with self.assertRaises(AddressError):
            decode_item_spec(b"\x12\x0a\x10\x02")

    def test_wrong_var_spec_rejected(self):
        bad = bytearray(encode_item_spec(TS_BYTE, 1, 0, AREA_FLAGS, 0, 0))
        bad[0] = 0x13
        with self.assertRaises(AddressError):
            decode_item_spec(bytes(bad))

    def test_wrong_remaining_length_rejected(self):
        bad = bytearray(encode_item_spec(TS_BYTE, 1, 0, AREA_FLAGS, 0, 0))
        bad[1] = 0x09
        with self.assertRaises(AddressError):
            decode_item_spec(bytes(bad))

    def test_unsupported_syntax_id_rejected(self):
        bad = bytearray(encode_item_spec(TS_BYTE, 1, 0, AREA_FLAGS, 0, 0))
        bad[2] = 0x12  # symbolic addressing — not yet
        with self.assertRaises(AddressError):
            decode_item_spec(bytes(bad))

    def test_unsupported_transport_rejected(self):
        bad = bytearray(encode_item_spec(TS_BYTE, 1, 0, AREA_FLAGS, 0, 0))
        bad[3] = 0x13  # STRING
        with self.assertRaises(AddressError):
            decode_item_spec(bytes(bad))

    def test_byte_transport_with_bit_offset_rejected(self):
        # byte 0, bit 5 → address = 5; transport says BYTE → invalid.
        bad = encode_item_spec(TS_BIT, 1, 0, AREA_FLAGS, 0, 5)
        bad = bytearray(bad)
        bad[3] = TS_BYTE
        with self.assertRaises(AddressError):
            decode_item_spec(bytes(bad))


class ResponseTransportTest(unittest.TestCase):

    def _spec(self, ts):
        return ItemSpec(
            transport_size=ts, element_count=1, db_number=0,
            area=AREA_FLAGS, byte_offset=0, bit_offset=0,
            width_bits=address.TRANSPORT_WIDTH_BITS[ts])

    def test_bit_maps_to_0x03(self):
        self.assertEqual(response_transport(self._spec(TS_BIT)), RSP_TS_BIT)

    def test_byte_maps_to_0x04(self):
        self.assertEqual(response_transport(self._spec(TS_BYTE)),
                         RSP_TS_BYTE_WORD_DWORD)

    def test_word_dword_real_all_map_to_0x04(self):
        for ts in (TS_WORD, TS_DWORD, TS_REAL):
            self.assertEqual(response_transport(self._spec(ts)),
                             RSP_TS_BYTE_WORD_DWORD)


class EncodeDataItemTest(unittest.TestCase):

    def test_success_byte_length_in_bits(self):
        # BYTE single element: 1 data byte, length field = 8 bits.
        item = encode_data_item(
            return_code=RC_SUCCESS, transport=RSP_TS_BYTE_WORD_DWORD,
            data_bytes=b"\x42", element_count=1, is_last=True)
        self.assertEqual(item, b"\xff\x04\x00\x08\x42")

    def test_success_word_length_in_bits(self):
        # WORD single element: 2 data bytes, length field = 16 bits.
        item = encode_data_item(
            return_code=RC_SUCCESS, transport=RSP_TS_BYTE_WORD_DWORD,
            data_bytes=b"\x12\x34", element_count=1, is_last=True)
        self.assertEqual(item, b"\xff\x04\x00\x10\x12\x34")

    def test_success_bit_length_is_element_count(self):
        item = encode_data_item(
            return_code=RC_SUCCESS, transport=RSP_TS_BIT,
            data_bytes=b"\x01", element_count=1, is_last=True)
        # bit length = 1, payload = single byte 0x01
        self.assertEqual(item, b"\xff\x03\x00\x01\x01")

    def test_padding_when_not_last(self):
        # Odd-byte payload, NOT last → trailing zero pad.
        item = encode_data_item(
            return_code=RC_SUCCESS, transport=RSP_TS_BYTE_WORD_DWORD,
            data_bytes=b"\xaa", element_count=1, is_last=False)
        self.assertEqual(item, b"\xff\x04\x00\x08\xaa\x00")

    def test_no_padding_when_last(self):
        item = encode_data_item(
            return_code=RC_SUCCESS, transport=RSP_TS_BYTE_WORD_DWORD,
            data_bytes=b"\xaa", element_count=1, is_last=True)
        self.assertEqual(item, b"\xff\x04\x00\x08\xaa")

    def test_error_item_carries_no_payload(self):
        item = encode_data_item(
            return_code=address.RC_OBJECT_DOES_NOT_EXIST,
            transport=RSP_TS_BYTE_WORD_DWORD,
            data_bytes=b"", element_count=1, is_last=True)
        self.assertEqual(item, b"\x0a\x04\x00\x00")


if __name__ == "__main__":
    unittest.main()
