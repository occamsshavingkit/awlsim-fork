# -*- coding: utf-8 -*-
"""Unit tests for standard 10-byte ANY pointer decoder helpers."""

from __future__ import annotations

import unittest

from quacks7.mc7.symbols import AnyPointer, decode_any_pointer


class TestAnyPointerDecoder(unittest.TestCase):
    def test_standard_any_db_byte_range_decodes_runtime_fixture(self):
        pointer = decode_any_pointer(
            bytes([0x10, 0x02, 0x00, 0x02, 0x00, 0x14, 0x84, 0, 0, 8])
        )

        self.assertEqual(
            pointer.to_dict(),
            {
                "reference_kind": "any_pointer",
                "decode_status": "decoded",
                "quantity": 2,
                "data_type_or_object_type": "BYTE",
                "area": "DB",
                "db_number": 20,
                "byte_offset": 1,
                "bit_offset": 0,
            },
        )

    def test_decodes_runtime_area_names_without_e_a_alias_output(self):
        cases = (
            (0x81, "I"),
            (0x82, "Q"),
            (0x83, "M"),
            (0x85, "DI"),
            (0x86, "L"),
            (0x87, "V"),
            (0x1D, "T"),
            (0x1C, "C"),
        )

        for area_code, expected in cases:
            with self.subTest(area_code=area_code):
                db_number = 1 if expected == "DI" else 0
                pointer = decode_any_pointer(
                    bytes(
                        [
                            0x10,
                            0x02,
                            0x00,
                            0x01,
                            0x00,
                            db_number,
                            area_code,
                            0,
                            0,
                            0,
                        ]
                    )
                )

                self.assertEqual(pointer.area, expected)
                self.assertEqual(pointer.to_dict()["area"], expected)

    def test_rejects_malformed_length(self):
        with self.assertRaisesRegex(ValueError, "10 bytes"):
            decode_any_pointer(b"\x10\x02")

    def test_rejects_unsupported_syntax_id(self):
        with self.assertRaisesRegex(ValueError, "syntax"):
            decode_any_pointer(
                bytes([0x20, 0x02, 0x00, 0x01, 0, 0, 0x83, 0, 0, 0])
            )

    def test_rejects_malformed_area_code(self):
        with self.assertRaisesRegex(ValueError, "area"):
            decode_any_pointer(
                bytes([0x10, 0x02, 0x00, 0x01, 0, 0, 0x88, 0, 0, 0])
            )

    def test_rejects_missing_db_number_for_db_and_di(self):
        for area_code in (0x84, 0x85):
            with self.subTest(area_code=area_code):
                with self.assertRaisesRegex(ValueError, "db_number"):
                    decode_any_pointer(
                        bytes(
                            [0x10, 0x02, 0x00, 0x01, 0, 0, area_code, 0, 0, 0]
                        )
                    )

    def test_rejects_db_number_for_non_db_area(self):
        with self.assertRaisesRegex(ValueError, "db_number"):
            decode_any_pointer(
                bytes([0x10, 0x02, 0x00, 0x01, 0, 1, 0x83, 0, 0, 0])
            )

    def test_rejects_unsupported_data_or_object_type(self):
        with self.assertRaisesRegex(ValueError, "data_type_or_object_type"):
            decode_any_pointer(
                bytes([0x10, 0xFF, 0x00, 0x01, 0, 0, 0x83, 0, 0, 0])
            )

    def test_result_rejects_invalid_bit_offset(self):
        with self.assertRaisesRegex(ValueError, "bit_offset"):
            AnyPointer(
                quantity=1,
                data_type_or_object_type="BYTE",
                area="M",
                byte_offset=0,
                bit_offset=8,
            )


if __name__ == "__main__":
    unittest.main()
