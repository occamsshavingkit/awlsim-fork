# -*- coding: utf-8 -*-
"""
MC7 decompile pipeline -- CLI entry point.

Usage:
    python -m quacks7.mc7.decompile docs/siemens/PLC01 \\
        --output docs/coder/mc7_output/PLC01/

Pipeline:
    1. parse_s7_project(project_dir) -> S7Project
    2. For each block: disassemble MC7 -> emit AWL
    3. Write symbol table
    4. Report statistics
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from dataclasses import dataclass, field
from types import MappingProxyType

from quacks7.mc7.container import parse_s7_project
from quacks7.mc7.model import (
    DECODE_STATUS_DECODED,
    DECODE_STATUS_UNSUPPORTED_ENCODING,
    MC7_LOAD_STATE_DECODED,
    BlockType,
    ParsedBlock,
    SymbolTable,
)
from quacks7.mc7.awl_writer import (
    write_block_to_file,
    write_symbol_table,
    block_to_awl,
)
from quacks7.mc7.disasm import (
    decode_mc7,
    disassemble_mc7,
    extract_mc7_from_mc5,
)


@dataclass(frozen=True, slots=True)
class DecodeReport:
    """Redacted decode summary for raw MC7 bytes."""
    __hash__ = None

    block_id: object
    instructions: tuple = ()
    diagnostics: tuple = ()
    unsupported_encodings: tuple = ()
    coverage_summary: object = field(default_factory=dict)

    def __post_init__(self):
        object.__setattr__(self, "instructions", tuple(self.instructions))
        object.__setattr__(self, "diagnostics", list(self.diagnostics))
        object.__setattr__(
            self,
            "unsupported_encodings",
            list(self.unsupported_encodings),
        )
        object.__setattr__(
            self,
            "coverage_summary",
            MappingProxyType(dict(self.coverage_summary)),
        )


def aggregate_decode_report(
        mc7_bytes, block_id=None, block_type=None, block_number=None):
    """Decode raw MC7 bytes and aggregate redacted diagnostics."""
    report_block_id = _decode_report_block_id(
        block_id, block_type, block_number)
    instructions = tuple(decode_mc7(mc7_bytes, block_id=report_block_id))
    diagnostics = []
    unsupported_encodings = []
    status_counts = {}

    for instruction in instructions:
        status = instruction.decode_status
        status_counts[status] = status_counts.get(status, 0) + 1
        if status == DECODE_STATUS_DECODED:
            continue

        diagnostic = _decode_instruction_diagnostic(instruction)
        if status == DECODE_STATUS_UNSUPPORTED_ENCODING:
            unsupported_encodings.append(diagnostic)
        else:
            diagnostics.append(diagnostic)

    return DecodeReport(
        block_id=report_block_id,
        instructions=instructions,
        diagnostics=tuple(diagnostics),
        unsupported_encodings=tuple(unsupported_encodings),
        coverage_summary={
            "block_type": _decode_report_block_type_label(block_type),
            "block_number": block_number,
            "instruction_count": len(instructions),
            "load_state": MC7_LOAD_STATE_DECODED,
            "decode_status_counts": MappingProxyType(dict(status_counts)),
        },
    )


def _decode_report_block_id(block_id, block_type, block_number):
    if block_id is not None:
        return block_id
    if block_type is None and block_number is None:
        return None
    return (_decode_report_block_type_label(block_type), block_number)


def _decode_report_block_type_label(block_type):
    if block_type is None:
        return None
    if isinstance(block_type, BlockType):
        return block_type.name
    if isinstance(block_type, int):
        return BlockType.label(block_type)
    return str(block_type)


def _decode_instruction_diagnostic(instruction):
    status = _diagnostic_token(instruction.decode_status)
    family = _diagnostic_token(instruction.instruction_family)
    operand = _diagnostic_token(instruction.operand_class)
    diagnostic = _diagnostic_token(
        instruction.normalized_operands.get("diagnostic")
    )
    parts = [status, family, operand]
    if diagnostic:
        parts.append(diagnostic)
    return ":".join(parts)


def _diagnostic_token(value):
    if value is None:
        return ""
    token = str(value).strip().lower()
    return "_".join(token.split())


def main():
    parser = argparse.ArgumentParser(
        description="MC7 decompiler: parse S7 project -> AWL output"
    )
    parser.add_argument("project_dir", help="Path to Step 7 project directory")
    parser.add_argument("--output", "-o", required=True,
                        help="Output directory for AWL files")
    parser.add_argument("--validate", action="store_true",
                        help="Validate output against awlsim parser")
    parser.add_argument("--compare-source", action="store_true",
                        help="Compare against source_text where available")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Verbose output")
    args = parser.parse_args()

    project_dir = os.path.abspath(args.project_dir)
    output_dir = os.path.abspath(args.output)

    print(f"[decompile] Parsing project: {project_dir}")
    t0 = time.time()
    project = parse_s7_project(project_dir)
    t1 = time.time()
    print(f"[decompile] Parsed {len(project.containers)} containers, "
          f"{sum(len(c.blocks) for c in project.containers)} blocks "
          f"in {t1 - t0:.1f}s")

    # Use first symbol table if available
    symbol_table = project.symbol_tables[0] if project.symbol_tables else None
    if symbol_table:
        print(f"[decompile] Symbol table: {len(symbol_table.entries)} entries")

    # Statistics
    stats = {
        "total": 0,
        "written": 0,
        "skipped": 0,
        "errors": 0,
        "by_type": {},
        "source_match": {"total": 0, "matched_lines": 0, "total_lines": 0},
        "decode": {
            "diagnostics": 0,
            "unsupported_encodings": 0,
            "blocks_with_diagnostics": 0,
        },
    }

    os.makedirs(output_dir, exist_ok=True)

    for container in project.containers:
        for block in container.blocks:
            bt = block.header.block_type
            stats["total"] += 1
            bt_name = BlockType.label(bt)
            stats["by_type"][bt_name] = stats["by_type"].get(bt_name, 0) + 1

            # Skip SFC/SFB (system blocks) and VAT
            if bt in (BlockType.SFC, BlockType.SFB, BlockType.VAT):
                stats["skipped"] += 1
                continue

            try:
                filepath = write_block_to_file(
                    block, output_dir, symbol_table
                )
                if filepath:
                    stats["written"] += 1
                    _record_block_decode_stats(block, stats, args.verbose)
                    if args.verbose:
                        print(f"  -> {filepath}")
                else:
                    stats["skipped"] += 1
            except Exception as e:
                stats["errors"] += 1
                if args.verbose:
                    bn = block.header.block_number
                    print(f"  ERROR: {bt_name}{bn}: {e}")

    # Write symbol table
    if symbol_table:
        sym_path = write_symbol_table(symbol_table, output_dir)
        print(f"[decompile] Symbol table written: {sym_path}")

    # Source text comparison
    if args.compare_source:
        _compare_source_texts(project, output_dir, stats)

    # Report
    t2 = time.time()
    print(f"\n[decompile] Results:")
    print(f"  Total blocks:   {stats['total']}")
    print(f"  Written:        {stats['written']}")
    print(f"  Skipped:        {stats['skipped']}")
    print(f"  Errors:         {stats['errors']}")
    print(f"  By type:        {stats['by_type']}")
    print(f"  Decode diag:    {stats['decode']['diagnostics']}")
    print(f"  Unsupported:    {stats['decode']['unsupported_encodings']}")
    print(f"  Blocks w/ diag: {stats['decode']['blocks_with_diagnostics']}")
    if stats["source_match"]["total_lines"] > 0:
        rate = (stats["source_match"]["matched_lines"] /
                stats["source_match"]["total_lines"] * 100)
        print(f"  Source match:   {rate:.1f}% "
              f"({stats['source_match']['matched_lines']}/"
              f"{stats['source_match']['total_lines']} lines)")
    print(f"  Elapsed:        {t2 - t0:.1f}s")

    # Validation
    if args.validate:
        _validate_awl_files(output_dir, stats)


def _record_block_decode_stats(block, stats, verbose=False):
    if not block.body or not block.body.raw:
        return

    bt = block.header.block_type
    if bt not in (BlockType.OB, BlockType.FC, BlockType.FB):
        return

    try:
        report = aggregate_decode_report(
            extract_mc7_from_mc5(block.body.raw),
            block_type=bt,
            block_number=block.header.block_number,
        )
    except Exception as exc:
        if verbose:
            bn = block.header.block_number
            print(f"  decode stats unavailable: {BlockType.label(bt)}{bn}: {exc}")
        return

    diagnostic_count = len(report.diagnostics)
    unsupported_count = len(report.unsupported_encodings)
    stats["decode"]["diagnostics"] += diagnostic_count
    stats["decode"]["unsupported_encodings"] += unsupported_count
    if diagnostic_count or unsupported_count:
        stats["decode"]["blocks_with_diagnostics"] += 1


def _compare_source_texts(project, output_dir, stats):
    """Compare disassembled output against original source text."""
    for container in project.containers:
        for block in container.blocks:
            if not block.source_text:
                continue

            bt = block.header.block_type
            if bt in (BlockType.SFC, BlockType.SFB, BlockType.VAT):
                continue

            try:
                # Decode source text
                if isinstance(block.source_text, bytes):
                    source = block.source_text.decode("latin-1", errors="replace")
                else:
                    source = block.source_text

                # Get disassembled output (force MC7 disassembly, not source)
                awl_output = block_to_awl(block, prefer_source=False)

                # Compare instruction lines
                source_lines = _extract_insn_lines(source)
                output_lines = _extract_insn_lines(awl_output)

                matched = 0
                total = max(len(source_lines), len(output_lines))

                for s_line, o_line in zip(source_lines, output_lines):
                    s_norm = _normalize_insn(s_line)
                    o_norm = _normalize_insn(o_line)
                    if s_norm == o_norm:
                        matched += 1

                stats["source_match"]["total"] += 1
                stats["source_match"]["matched_lines"] += matched
                stats["source_match"]["total_lines"] += total

            except Exception:
                pass


def _extract_insn_lines(text: str):
    """Extract instruction lines from AWL text (skip declarations, labels)."""
    lines = []
    in_code = False
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped == "BEGIN":
            in_code = True
            continue
        if stripped.startswith("END_"):
            break
        if in_code and stripped and not stripped.startswith("//"):
            lines.append(stripped)
    return lines


def _normalize_insn(line: str) -> str:
    """Normalize an instruction line for comparison (collapse whitespace)."""
    # Strip comments
    if "//" in line:
        line = line[:line.index("//")]
    return " ".join(line.split()).upper().strip()


def _validate_awl_files(output_dir, stats):
    """Attempt to load AWL files through awlsim's parser."""
    try:
        # Lazy import to avoid hard dependency
        from awlsim.awlcompiler.tokenizer import AwlTokenizer
    except ImportError:
        print("[validate] awlsim tokenizer not available, skipping validation")
        return

    valid = 0
    invalid = 0
    total = 0

    for root, dirs, files in os.walk(output_dir):
        for fname in files:
            if not fname.endswith(".awl"):
                continue
            filepath = os.path.join(root, fname)
            total += 1
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    content = f.read()
                # Basic tokenization test
                tokenizer = AwlTokenizer()
                tokenizer.tokenize(content, filepath)
                valid += 1
            except Exception as e:
                invalid += 1

    print(f"\n[validate] Tokenizer results:")
    print(f"  Total:   {total}")
    print(f"  Valid:   {valid}")
    print(f"  Invalid: {invalid}")
    if total > 0:
        print(f"  Rate:    {valid / total * 100:.1f}%")


if __name__ == "__main__":
    main()
