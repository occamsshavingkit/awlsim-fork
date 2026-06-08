# -*- coding: utf-8 -*-

from unittest.mock import patch

from quacks7.mc7 import awl_writer, pipeline
from quacks7.mc7.model import BlockBody, BlockHeader, BlockType, ParsedBlock


def _make_fb101(body):
    header = BlockHeader(
        block_type=BlockType.FB,
        block_number=101,
        mc7_length=len(body),
        local_data_len=0,
    )
    return ParsedBlock(header=header, body=BlockBody(body))


def test_live_disassembly_validation_uses_decoded_mc7_without_mc5_stripping():
    live_mc7 = bytes.fromhex("00 00 00 35 03 a0 79 59 08 2f")
    captured = []

    def fake_disassemble(data):
        captured.append(data)
        return []

    with patch.object(pipeline, "disassemble_mc7", fake_disassemble):
        pipeline._reject_unknown_disassembly(_make_fb101(live_mc7))

    assert captured == [live_mc7]


def test_block_to_awl_body_is_mc7_uses_decoded_mc7_without_mc5_stripping():
    live_mc7 = bytes.fromhex("00 00 00 35 03 a0 79 59 08 2f")
    captured = []

    def fake_disassemble(data):
        captured.append(data)
        return []

    with patch.object(awl_writer, "disassemble_mc7", fake_disassemble):
        awl_writer.block_to_awl(
            _make_fb101(live_mc7),
            prefer_source=False,
            body_is_mc7=True,
        )

    assert captured == [live_mc7]


def test_block_to_awl_body_is_mc7_skips_mc5_metadata_extraction():
    live_mc7 = bytes.fromhex("06 00 00 35 03 a0 79 59 08 2f")
    captured = []

    def fake_disassemble(data):
        captured.append(data)
        return []

    def fail_metadata_extraction(_data):
        raise AssertionError("live MC7 bytes must not be parsed as MC5 metadata")

    with (
        patch.object(awl_writer, "disassemble_mc7", fake_disassemble),
        patch.object(awl_writer, "extract_block_title", fail_metadata_extraction),
        patch.object(awl_writer, "extract_network_titles", fail_metadata_extraction),
    ):
        awl_writer.block_to_awl(
            _make_fb101(live_mc7),
            prefer_source=False,
            body_is_mc7=True,
        )

    assert captured == [live_mc7]


def test_parse_and_load_validate_accepts_missing_instance_db_operand():
    awl_text = (
        "FUNCTION FC 99 : VOID\r\n"
        "BEGIN\r\n"
        "    CALL FB 41, DB 99\r\n"
        "END_FUNCTION\r\n")

    pipeline._parse_and_load_validate(
        awl_text, defer_unresolved_call_targets=True)
