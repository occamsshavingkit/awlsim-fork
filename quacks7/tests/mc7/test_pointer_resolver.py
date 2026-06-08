# -*- coding: utf-8 -*-
"""Unit tests for public-safe MC7 pointer resolver helpers."""

from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError

from quacks7.mc7.symbols import (
    AreaPointer,
    normalize_pointer_operand,
    resolve_ar_relative_operand,
)


class TestPointerResolver(unittest.TestCase):
    def test_area_crossing_db_pointer_resolves_ar_relative_offset(self):
        ar1 = normalize_pointer_operand(
            {
                "operation": "load_address_register",
                "register": "AR1",
                "area": "DB",
                "db_number": 20,
                "byte_offset": 1,
                "bit_offset": 0,
                "addressing": "pointer_literal",
            }
        )

        resolved = resolve_ar_relative_operand(
            {
                "addressing": "ar_relative",
                "register": "AR1",
                "area": "DB",
                "byte_offset": 1,
                "bit_offset": 0,
            },
            {"AR1": ar1},
        )

        self.assertEqual(
            resolved,
            AreaPointer(area="DB", db_number=20, byte_offset=2, bit_offset=0),
        )
        self.assertEqual(
            resolved.to_dict(),
            {
                "reference_kind": "area_pointer",
                "area": "DB",
                "db_number": 20,
                "byte_offset": 2,
                "bit_offset": 0,
            },
        )
        with self.assertRaises(FrozenInstanceError):
            resolved.byte_offset = 3

    def test_area_internal_m_pointer_uses_default_area(self):
        pointer = normalize_pointer_operand(
            {
                "addressing": "pointer_offset",
                "byte_offset": 4,
                "bit_offset": 2,
            },
            default_area="M",
        )

        self.assertEqual(
            pointer,
            AreaPointer(area="M", db_number=None, byte_offset=4, bit_offset=2),
        )

    def test_i_q_areas_are_not_normalized_to_e_a(self):
        for area in ("I", "Q"):
            with self.subTest(area=area):
                pointer = normalize_pointer_operand(
                    {
                        "addressing": "pointer_literal",
                        "area": area,
                        "byte_offset": 1,
                        "bit_offset": 2,
                    }
                )

                self.assertEqual(pointer.area, area)
                self.assertEqual(pointer.to_dict()["area"], area)

    def test_e_a_aliases_normalize_to_i_q_public_output(self):
        cases = (("E", "I"), ("A", "Q"))
        for area, expected in cases:
            with self.subTest(area=area):
                pointer = normalize_pointer_operand(
                    {
                        "addressing": "pointer_literal",
                        "area": area,
                        "byte_offset": 1,
                        "bit_offset": 2,
                    }
                )

                self.assertEqual(pointer.area, expected)
                self.assertEqual(pointer.to_dict()["area"], expected)

    def test_dbx_dix_aliases_normalize_to_db_di(self):
        cases = (("DBX", "DB"), ("DIX", "DI"))
        for area, expected in cases:
            with self.subTest(area=area):
                pointer = normalize_pointer_operand(
                    {
                        "addressing": "pointer_literal",
                        "area": area,
                        "db_number": 7,
                        "byte_offset": 1,
                        "bit_offset": 0,
                    }
                )

                self.assertEqual(pointer.area, expected)
                self.assertEqual(pointer.db_number, 7)

    def test_di_pointer_accepts_db_number(self):
        pointer = normalize_pointer_operand(
            {
                "addressing": "pointer_literal",
                "area": "DI",
                "db_number": 9,
                "byte_offset": 2,
                "bit_offset": 1,
            }
        )

        self.assertEqual(
            pointer,
            AreaPointer(area="DI", db_number=9, byte_offset=2, bit_offset=1),
        )

    def test_area_internal_l_ar_relative_preserves_operand_area(self):
        ar1 = normalize_pointer_operand(
            {
                "addressing": "pointer_offset",
                "byte_offset": 3,
                "bit_offset": 4,
            },
            default_area="L",
        )

        resolved = resolve_ar_relative_operand(
            {
                "addressing": "ar_relative",
                "register": "AR1",
                "area": "L",
                "byte_offset": 0,
                "bit_offset": 5,
            },
            {"AR1": ar1},
        )

        self.assertEqual(
            resolved,
            AreaPointer(area="L", db_number=None, byte_offset=4, bit_offset=1),
        )

    def test_ar_relative_accepts_lowercase_address_register_key(self):
        ar1 = normalize_pointer_operand(
            {
                "addressing": "pointer_literal",
                "area": "I",
                "byte_offset": 3,
                "bit_offset": 7,
            }
        )

        resolved = resolve_ar_relative_operand(
            {
                "addressing": "ar_relative",
                "register": "AR1",
                "byte_offset": 0,
                "bit_offset": 1,
            },
            {"ar1": ar1},
        )

        self.assertEqual(
            resolved,
            AreaPointer(area="I", db_number=None, byte_offset=4, bit_offset=0),
        )

    def test_malformed_bit_offset_raises_value_error(self):
        with self.assertRaisesRegex(ValueError, "bit_offset"):
            normalize_pointer_operand(
                {
                    "area": "M",
                    "byte_offset": 0,
                    "bit_offset": 8,
                    "addressing": "pointer_literal",
                }
            )

    def test_non_db_db_number_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "db_number"):
            normalize_pointer_operand(
                {
                    "addressing": "pointer_literal",
                    "area": "I",
                    "db_number": 1,
                    "byte_offset": 0,
                    "bit_offset": 0,
                }
            )

    def test_non_db_default_db_number_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "default_db_number"):
            resolve_ar_relative_operand(
                {
                    "addressing": "ar_relative",
                    "register": "AR1",
                    "area": "M",
                    "byte_offset": 0,
                    "bit_offset": 0,
                },
                {
                    "AR1": AreaPointer(
                        area="M",
                        byte_offset=0,
                        bit_offset=0,
                    )
                },
                default_db_number=1,
            )

    def test_area_crossing_db_pointer_requires_db_number(self):
        with self.assertRaisesRegex(ValueError, "db_number"):
            normalize_pointer_operand(
                {
                    "area": "DB",
                    "byte_offset": 1,
                    "bit_offset": 0,
                    "addressing": "pointer_literal",
                }
            )


if __name__ == "__main__":
    unittest.main()
