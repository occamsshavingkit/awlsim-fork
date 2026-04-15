# -*- coding: utf-8 -*-
#
# Phase 4 Track E — acceptance criterion 22.
#
# Validates the Modbus YAML section schema. Invalid mappings (overlaps,
# out-of-bounds addresses, missing required fields) are rejected at load
# time with clear error messages.
#

import unittest

from quacks7.modbus.config import (
    ModbusArea,
    ModbusConfig,
    ModbusConfigError,
    ModbusFunction,
    ModbusRegisterMap,
    ModbusRtuMasterConfig,
    ModbusServerConfig,
    ModbusTcpMasterConfig,
    validate_modbus_config,
)


# ----------------------------------------------------------------------------
# Happy paths
# ----------------------------------------------------------------------------


class HappyConfigTests(unittest.TestCase):

    def test_empty_config(self):
        """An empty modbus section validates."""
        cfg = validate_modbus_config({})
        self.assertEqual(cfg.masters, [])
        self.assertFalse(cfg.server.enabled)

    def test_single_tcp_master(self):
        cfg = validate_modbus_config({
            "masters": [
                {"kind": "tcp", "name": "meter1",
                 "host": "127.0.0.1", "port": 1502,
                 "mappings": [
                     {"function": "read_holding",
                      "modbus_address": 0, "count": 4,
                      "area": "M", "byte_offset": 100}
                 ]},
            ],
        })
        self.assertEqual(len(cfg.masters), 1)
        self.assertIsInstance(cfg.masters[0], ModbusTcpMasterConfig)
        self.assertEqual(cfg.masters[0].host, "127.0.0.1")
        self.assertEqual(cfg.masters[0].port, 1502)
        self.assertEqual(cfg.masters[0].mappings[0].count, 4)

    def test_single_rtu_master(self):
        cfg = validate_modbus_config({
            "masters": [
                {"kind": "rtu", "name": "drive1",
                 "port": "/dev/ttyUSB0", "baudrate": 9600,
                 "mappings": [
                     {"function": "read_holding",
                      "modbus_address": 40001, "count": 2,
                      "area": "DB", "db_number": 1, "byte_offset": 0}
                 ]},
            ],
        })
        self.assertEqual(len(cfg.masters), 1)
        self.assertIsInstance(cfg.masters[0], ModbusRtuMasterConfig)
        self.assertEqual(cfg.masters[0].baudrate, 9600)

    def test_server_with_holding_range(self):
        cfg = validate_modbus_config({
            "server": {
                "enabled": True, "bind_port": 5020,
                "register_map": {
                    "holding": [
                        {"modbus_address": 0, "count": 10,
                         "area": "M", "byte_offset": 0},
                        {"modbus_address": 100, "count": 4,
                         "area": "DB", "db_number": 1, "byte_offset": 0},
                    ],
                },
            },
        })
        self.assertTrue(cfg.server.enabled)
        self.assertEqual(len(cfg.server.register_map.holding), 2)
        m = cfg.server.register_map.holding[1]
        self.assertEqual(m.area, ModbusArea.DB)
        self.assertEqual(m.db_number, 1)


# ----------------------------------------------------------------------------
# Error paths — overlap
# ----------------------------------------------------------------------------


class OverlapRejectionTests(unittest.TestCase):

    def test_master_mappings_overlapping_m_bytes(self):
        """Two master mappings writing to the same M bytes must fail."""
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "masters": [
                    {"kind": "tcp", "name": "m1", "host": "h",
                     "mappings": [
                         {"function": "read_holding",
                          "modbus_address": 0, "count": 4,
                          "area": "M", "byte_offset": 100},
                         {"function": "read_holding",
                          "modbus_address": 10, "count": 4,
                          "area": "M", "byte_offset": 104},  # overlaps last 4B
                     ]},
                ],
            })
        self.assertIn("overlapping", str(ctx.exception).lower())
        self.assertIn("M", str(ctx.exception))

    def test_overlap_different_areas_is_fine(self):
        validate_modbus_config({
            "masters": [
                {"kind": "tcp", "name": "m1", "host": "h",
                 "mappings": [
                     {"function": "read_holding",
                      "modbus_address": 0, "count": 4,
                      "area": "M", "byte_offset": 100},
                     {"function": "read_holding",
                      "modbus_address": 0, "count": 4,
                      "area": "DB", "db_number": 1, "byte_offset": 100},
                 ]},
            ],
        })

    def test_overlap_different_db_numbers_is_fine(self):
        validate_modbus_config({
            "masters": [
                {"kind": "tcp", "name": "m1", "host": "h",
                 "mappings": [
                     {"function": "read_holding",
                      "modbus_address": 0, "count": 4,
                      "area": "DB", "db_number": 1, "byte_offset": 100},
                     {"function": "read_holding",
                      "modbus_address": 0, "count": 4,
                      "area": "DB", "db_number": 2, "byte_offset": 100},
                 ]},
            ],
        })

    def test_server_modbus_address_overlap(self):
        """Two server holding mappings at the same Modbus address fail."""
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "server": {
                    "register_map": {
                        "holding": [
                            {"modbus_address": 0, "count": 10,
                             "area": "M", "byte_offset": 0},
                            {"modbus_address": 5, "count": 10,
                             "area": "M", "byte_offset": 20},
                        ],
                    },
                },
            })
        self.assertIn("conflict", str(ctx.exception).lower())

    def test_server_holding_memory_overlap(self):
        """Two server holding mappings that target the same M bytes fail."""
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "server": {
                    "register_map": {
                        "holding": [
                            {"modbus_address": 0, "count": 4,
                             "area": "M", "byte_offset": 0},
                            {"modbus_address": 100, "count": 4,
                             "area": "M", "byte_offset": 4},
                        ],
                    },
                },
            })
        self.assertIn("overlapping", str(ctx.exception).lower())


# ----------------------------------------------------------------------------
# Error paths — address bounds
# ----------------------------------------------------------------------------


class BoundsRejectionTests(unittest.TestCase):

    def test_modbus_address_out_of_range(self):
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "server": {
                    "register_map": {
                        "holding": [
                            {"modbus_address": 0x10000,
                             "count": 4, "area": "M", "byte_offset": 0},
                        ],
                    },
                },
            })
        self.assertIn("modbus_address", str(ctx.exception))

    def test_negative_byte_offset(self):
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "server": {
                    "register_map": {
                        "holding": [
                            {"modbus_address": 0,
                             "count": 4, "area": "M", "byte_offset": -1},
                        ],
                    },
                },
            })
        self.assertIn("byte_offset", str(ctx.exception))

    def test_count_zero_rejected(self):
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "server": {
                    "register_map": {
                        "holding": [
                            {"modbus_address": 0, "count": 0,
                             "area": "M", "byte_offset": 0},
                        ],
                    },
                },
            })
        self.assertIn("count", str(ctx.exception))

    def test_count_too_large_rejected(self):
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "server": {
                    "register_map": {
                        "holding": [
                            {"modbus_address": 0, "count": 126,  # > 125
                             "area": "M", "byte_offset": 0},
                        ],
                    },
                },
            })
        self.assertIn("count", str(ctx.exception))

    def test_db_without_db_number_rejected(self):
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "server": {
                    "register_map": {
                        "holding": [
                            {"modbus_address": 0, "count": 4,
                             "area": "DB", "byte_offset": 0},
                        ],
                    },
                },
            })
        self.assertIn("db_number", str(ctx.exception))

    def test_db_number_on_non_db_area_rejected(self):
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "server": {
                    "register_map": {
                        "holding": [
                            {"modbus_address": 0, "count": 4,
                             "area": "M", "db_number": 1, "byte_offset": 0},
                        ],
                    },
                },
            })
        self.assertIn("db_number", str(ctx.exception))


# ----------------------------------------------------------------------------
# Error paths — misc
# ----------------------------------------------------------------------------


class MiscRejectionTests(unittest.TestCase):

    def test_unknown_area_rejected(self):
        with self.assertRaises(ModbusConfigError):
            validate_modbus_config({
                "server": {
                    "register_map": {
                        "holding": [
                            {"modbus_address": 0, "count": 4,
                             "area": "BOGUS", "byte_offset": 0},
                        ],
                    },
                },
            })

    def test_unknown_function_code_rejected(self):
        with self.assertRaises(ModbusConfigError):
            validate_modbus_config({
                "masters": [
                    {"kind": "tcp", "name": "m1", "host": "h",
                     "mappings": [
                         {"function": "bogus",
                          "modbus_address": 0, "count": 4,
                          "area": "M", "byte_offset": 0},
                     ]},
                ],
            })

    def test_unknown_master_kind_rejected(self):
        with self.assertRaises(ModbusConfigError):
            validate_modbus_config({
                "masters": [
                    {"kind": "bluetooth", "name": "m1", "host": "h"},
                ],
            })

    def test_duplicate_master_name_rejected(self):
        with self.assertRaises(ModbusConfigError) as ctx:
            validate_modbus_config({
                "masters": [
                    {"kind": "tcp", "name": "dup", "host": "h1"},
                    {"kind": "tcp", "name": "dup", "host": "h2"},
                ],
            })
        self.assertIn("duplicate", str(ctx.exception).lower())

    def test_extra_key_forbidden(self):
        with self.assertRaises(ModbusConfigError):
            validate_modbus_config({
                "masters": [
                    {"kind": "tcp", "name": "m1", "host": "h",
                     "bogus_key": 42},
                ],
            })

    def test_missing_required_host_rejected(self):
        with self.assertRaises(ModbusConfigError):
            validate_modbus_config({
                "masters": [
                    {"kind": "tcp", "name": "m1"},
                ],
            })

    def test_invalid_parity_rejected(self):
        with self.assertRaises(ModbusConfigError):
            validate_modbus_config({
                "masters": [
                    {"kind": "rtu", "name": "r1",
                     "port": "/dev/ttyS0", "parity": "X"},
                ],
            })

    def test_unit_id_out_of_range(self):
        with self.assertRaises(ModbusConfigError):
            validate_modbus_config({
                "masters": [
                    {"kind": "tcp", "name": "m1", "host": "h",
                     "unit_id": 248},
                ],
            })


if __name__ == "__main__":
    unittest.main()
