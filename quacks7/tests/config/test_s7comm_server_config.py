# -*- coding: utf-8 -*-

import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError

from quacks7.config.schema import S7commServerConfig, load_config


def _minimal_config_with_s7comm_server(body):
    return """\
quacks7_version: 1
cpu:
  model: "CPU 416-3 PN/DP"
s7comm_server:
%s
""" % body


class S7commServerConfigTest(unittest.TestCase):

    def test_live_block_download_defaults_off(self):
        self.assertIs(S7commServerConfig().allow_live_block_download, False)

    def test_live_block_download_accepts_explicit_bool_override(self):
        self.assertIs(
            S7commServerConfig(allow_live_block_download=True)
            .allow_live_block_download,
            True)
        self.assertIs(
            S7commServerConfig(allow_live_block_download=False)
            .allow_live_block_download,
            False)

    def test_load_config_accepts_explicit_live_block_download_boolean(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "quacks7.yaml"
            path.write_text(
                _minimal_config_with_s7comm_server(
                    "  allow_live_block_download: true\n"),
                encoding="utf-8")
            cfg = load_config(path)
            self.assertIs(cfg.s7comm_server.allow_live_block_download, True)

    def test_live_block_download_rejects_coerced_values(self):
        for value in (1, "1", "true", "yes", "on"):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    S7commServerConfig(allow_live_block_download=value)

    def test_load_config_rejects_malformed_live_block_download_values(self):
        cases = [
            "  allow_live_block_download: 1\n",
            "  allow_live_block_download: 'true'\n",
            "  allow_live_block_download: yes\n",
            "  allow_live_block_download: on\n",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "quacks7.yaml"
            for body in cases:
                with self.subTest(body=body.strip()):
                    path.write_text(
                        _minimal_config_with_s7comm_server(body),
                        encoding="utf-8")
                    with self.assertRaises(ValidationError):
                        load_config(path)


if __name__ == "__main__":
    unittest.main()
