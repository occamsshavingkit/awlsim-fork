# -*- coding: utf-8 -*-
#
# QuackS7 — shared MC7 live-ingest validation pipeline.
#

from __future__ import annotations

import copy

from awlsim.awlcompiler.tokenizer import AwlParser
from awlsim.common.sources import AwlSource
from awlsim.core.main import AwlSim

from quacks7.mc7.awl_writer import block_to_awl
from quacks7.mc7.blockparse import (
    LiveCodeLoadMemoryDecodeError,
    decode_live_code_load_memory,
)
from quacks7.mc7.disasm import disassemble_mc7, extract_mc7_from_mc5
from quacks7.mc7.model import (
    BlockBody,
    BlockHeader,
    BlockType,
    InterfaceSection,
    ParsedBlock,
)


class LiveCodeIngestError(ValueError):
    """Live code-block payload failed validation."""


class LiveCodeDisasmIngestError(LiveCodeIngestError):
    """Live code-block payload failed because the disassembler encountered
    an opcode it does not recognise (coverage gap).  Callers that wish to
    attempt a stub-AWL fallback should catch this subclass specifically so
    that semantic errors (missing call targets, interface mismatches, etc.)
    still propagate as the base LiveCodeIngestError and are rejected."""


class LiveCodeArtifact(object):
    """Validated live code-block artifact awaiting activation."""

    __slots__ = (
        "block_type",
        "block_number",
        "load_memory_length",
        "mc7_length",
        "interface_bytes",
        "mc7_bytes",
        "parsed_block",
        "awl_text",
        "parse_tree",
    )

    def __init__(self, block_type, block_number, load_memory_length,
                 mc7_length, interface_bytes, mc7_bytes, parsed_block,
                 awl_text, parse_tree):
        self.block_type = block_type
        self.block_number = block_number
        self.load_memory_length = load_memory_length
        self.mc7_length = mc7_length
        self.interface_bytes = interface_bytes
        self.mc7_bytes = mc7_bytes
        self.parsed_block = parsed_block
        self.awl_text = awl_text
        self.parse_tree = parse_tree


def validate_live_code_load_memory(
        raw_bytes, expected_block_type, expected_block_number,
        expected_load_memory_length, expected_mc7_length,
        validation_cpu=None):
    """Parse, disassemble, emit AWL, parse, and load-build a code block."""
    try:
        decoded = decode_live_code_load_memory(
            raw_bytes,
            expected_block_type=expected_block_type,
            expected_block_number=expected_block_number,
            expected_load_memory_length=expected_load_memory_length,
            expected_mc7_length=expected_mc7_length)
        parsed_block = _decoded_to_parsed_block(decoded)
        _reject_ignored_udt_body(parsed_block)
        _reject_unknown_disassembly(parsed_block)
        awl_text = block_to_awl(parsed_block, prefer_source=False)
        if not awl_text:
            raise LiveCodeIngestError("AWL writer emitted no block")
        parse_tree = _parse_and_load_validate(
            awl_text,
            validation_cpu=validation_cpu,
            replacing_block_type=parsed_block.header.block_type,
            replacing_block_number=parsed_block.header.block_number)
    except LiveCodeLoadMemoryDecodeError as exc:
        raise LiveCodeIngestError(str(exc))
    except LiveCodeDisasmIngestError:
        raise  # preserve subclass so callers can distinguish opcode gaps
    except LiveCodeIngestError:
        raise
    except Exception as exc:
        raise LiveCodeIngestError(str(exc))

    return LiveCodeArtifact(
        block_type=decoded.block_type,
        block_number=decoded.block_number,
        load_memory_length=decoded.load_memory_length,
        mc7_length=decoded.mc7_length,
        interface_bytes=decoded.interface_bytes,
        mc7_bytes=decoded.mc7_bytes,
        parsed_block=parsed_block,
        awl_text=awl_text,
        parse_tree=parse_tree)


def _decoded_to_parsed_block(decoded):
    local_data_len = 20 if decoded.block_type == BlockType.OB else 0
    header = BlockHeader(
        block_type=BlockType(decoded.block_type),
        block_number=decoded.block_number,
        mc7_length=decoded.mc7_length,
        ssb_length=decoded.interface_length,
        total_length=decoded.load_memory_length,
        local_data_len=local_data_len,
    )
    body = BlockBody(decoded.mc7_bytes)
    interface = None
    if decoded.interface_bytes:
        interface = InterfaceSection(
            decoded.interface_bytes, local_data_len=local_data_len)
    return ParsedBlock(header=header, body=body, interface=interface)


def _reject_unknown_disassembly(parsed_block):
    if parsed_block.header.block_type == BlockType.UDT:
        return
    body = parsed_block.body.raw if parsed_block.body is not None else b""
    mc7_bytes = extract_mc7_from_mc5(body)
    first_gap_insn = None
    for insn in disassemble_mc7(mc7_bytes):
        if insn.comment.startswith("UNKNOWN OPCODE"):
            if first_gap_insn is None:
                first_gap_insn = insn
            # Log every gap occurrence for triage (fail-open: never blocks).
            try:
                from quacks7.mc7.gap_log import record_gap
                # Extract the "0xXX 0xXX" portion after "UNKNOWN OPCODE: "
                opcode_hex = insn.comment[len("UNKNOWN OPCODE: "):]
                record_gap(
                    block_type=int(parsed_block.header.block_type),
                    block_number=parsed_block.header.block_number,
                    opcode_hex=opcode_hex,
                    byte_offset=insn.offset,
                    mc7_bytes=mc7_bytes,
                )
            except Exception:
                pass
    if first_gap_insn is not None:
        raise LiveCodeDisasmIngestError(first_gap_insn.comment)


def _reject_ignored_udt_body(parsed_block):
    if parsed_block.header.block_type != BlockType.UDT:
        return
    body = parsed_block.body.raw if parsed_block.body is not None else b""
    if body:
        raise LiveCodeIngestError("UDT body bytes are not supported")


def _parse_and_load_validate(awl_text, validation_cpu=None,
                             replacing_block_type=None,
                             replacing_block_number=None):
    parser = AwlParser()
    parser.parseData(awl_text.encode(AwlSource.ENCODING))
    parse_tree = parser.getParseTree()
    sim = AwlSim()
    sim.reset()
    if validation_cpu is not None:
        _seed_shadow_cpu(
            sim.getCPU(), validation_cpu,
            replacing_block_type, replacing_block_number)
    sim.load(parse_tree, rebuild=True)
    return parse_tree


def _seed_shadow_cpu(shadow_cpu, source_cpu, replacing_block_type,
                     replacing_block_number):
    pairs = (
        (BlockType.OB, "allOBs", "addOB"),
        (BlockType.FC, "allFCs", "addFC"),
        (BlockType.FB, "allFBs", "addFB"),
        (BlockType.DB, "allDBs", "addDB"),
        (BlockType.UDT, "allUDTs", "addUDT"),
        (BlockType.SFC, "allSFCs", "addSFC"),
        (BlockType.SFB, "allSFBs", "addSFB"),
    )
    for block_type, iter_name, add_name in pairs:
        iterator = getattr(source_cpu, iter_name, None)
        add_block = getattr(shadow_cpu, add_name, None)
        if iterator is None or add_block is None:
            continue
        for block in iterator():
            if (replacing_block_type is not None
                    and int(block_type) == int(replacing_block_type)
                    and getattr(block, "index", None)
                    == replacing_block_number):
                continue
            add_block(_clone_shadow_block(block_type, block))


def _clone_shadow_block(block_type, block):
    if block_type in (BlockType.OB, BlockType.FC, BlockType.FB,
                      BlockType.SFC, BlockType.SFB):
        return _clone_shadow_code_block(block)
    if block_type == BlockType.DB:
        return _clone_shadow_db(block)
    if block_type == BlockType.UDT:
        return _clone_shadow_udt(block)
    return copy.deepcopy(block)


def _clone_shadow_code_block(block):
    clone = copy.copy(block)
    clone.sourceRef = None
    clone.insns = []
    clone.nrInsns = 0
    clone.labels = None
    clone.nrLabels = 0
    clone.interface = copy.deepcopy(block.interface)
    if hasattr(block, "lstack"):
        clone.lstack = copy.deepcopy(block.lstack)
    return clone


def _clone_shadow_db(block):
    clone = copy.copy(block)
    clone.sourceRef = None
    clone.codeBlock = (
        _clone_shadow_code_block(block.codeBlock)
        if block.codeBlock is not None else None)
    if not clone.codeBlock and hasattr(block, "_DB__struct"):
        clone._DB__struct = copy.deepcopy(block._DB__struct)
    clone.structInstance = copy.deepcopy(block.structInstance)
    return clone


def _clone_shadow_udt(block):
    clone = copy.deepcopy(block)
    clone.sourceRef = None
    return clone
