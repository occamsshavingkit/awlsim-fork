# -*- coding: utf-8 -*-
"""
AWL output writer -- produces .awl files from disassembled blocks.

Output format matches what awlsim's tokenizer expects:

    ORGANIZATION_BLOCK OB 1
    VAR_TEMP
        info : ARRAY[0..19] OF BYTE;
    END_VAR
    BEGIN
        U     M 0.0
        =     M 0.1
    END_ORGANIZATION_BLOCK

Uses CRLF line endings as required by awlsim's Cython parser.
"""

from __future__ import annotations

import os
import struct
from typing import Dict, List, Optional, Tuple

from quacks7.mc7.model import (
    BlockType, ParsedBlock, SymbolTable, SymbolEntry,
)
from quacks7.mc7.disasm import (
    DisassembledInsn, disassemble_mc7, assign_labels, extract_mc7_from_mc5,
    extract_block_title, extract_network_titles,
)
from quacks7.mc7.ssb_decode import decode_ssb, format_ssb_as_awl


# AWL block type keywords matching awlsim tokenizer expectations
_BLOCK_KEYWORDS = {
    BlockType.OB:  ("ORGANIZATION_BLOCK", "END_ORGANIZATION_BLOCK"),
    BlockType.FB:  ("FUNCTION_BLOCK", "END_FUNCTION_BLOCK"),
    BlockType.FC:  ("FUNCTION", "END_FUNCTION"),
    BlockType.DB:  ("DATA_BLOCK", "END_DATA_BLOCK"),
    BlockType.SFB: ("FUNCTION_BLOCK", "END_FUNCTION_BLOCK"),
    BlockType.SFC: ("FUNCTION", "END_FUNCTION"),
    BlockType.UDT: ("TYPE", "END_TYPE"),
}

_BLOCK_PREFIX = {
    BlockType.OB:  "OB",
    BlockType.FB:  "FB",
    BlockType.FC:  "FC",
    BlockType.DB:  "DB",
    BlockType.SFB: "SFB",
    BlockType.SFC: "SFC",
    BlockType.UDT: "UDT",
}

_BLOCK_DIR = {
    BlockType.OB:  "OB",
    BlockType.FB:  "FB",
    BlockType.FC:  "FC",
    BlockType.DB:  "DB",
    BlockType.SFB: "SFB",
    BlockType.SFC: "SFC",
    BlockType.UDT: "UDT",
    BlockType.VAT: "VAT",
}

_AWLSIM_GERMAN_MNEMONIC_ALIASES = {
    "CAD": "TAD",
    "CAR": "TAR",
    "CAW": "TAW",
    "CDB": "TDB",
    "OPN": "AUF",
}


def block_to_awl(block: ParsedBlock,
                 symbol_table: Optional[SymbolTable] = None,
                 prefer_source: bool = True,
                 body_is_mc7: bool = False) -> str:
    """
    Convert a ParsedBlock to AWL source text.

    If ``prefer_source`` is True and the block has embedded source text
    (the original AWL/STL that was compiled), use that directly.
    Otherwise disassemble the MC7 bytecode body.

    Args:
        block: the parsed block with MC7 body and SSB interface
        symbol_table: optional symbol table for symbolic addressing
        prefer_source: use original source text when available
        body_is_mc7: treat block.body.raw as already-decoded MC7 bytes

    Returns:
        AWL source text string (CRLF line endings).
    """
    bt = block.header.block_type
    bn = block.header.block_number

    keywords = _BLOCK_KEYWORDS.get(bt)
    prefix = _BLOCK_PREFIX.get(bt)

    if not keywords or not prefix:
        # Skip block types we can't emit (VAT, etc.)
        return ""

    # SFC/SFB are firmware system blocks — not user-authored AWL.
    # awlsim implements them natively, so skip.
    if bt in (BlockType.SFC, BlockType.SFB):
        return ""

    # If original source text is available and requested, use it directly.
    # The source text is the complete AWL block definition as originally
    # authored in Step 7.
    if prefer_source and block.source_text:
        try:
            src = block.source_text
            if isinstance(src, (bytes, bytearray)):
                src = src.decode("latin-1", errors="replace")
            # Normalize line endings to CRLF
            src = src.replace("\r\n", "\n").replace("\r", "\n")
            src = src.replace("\n", "\r\n")
            return src.rstrip()
        except Exception:
            pass  # fall through to MC7 disassembly

    start_kw, end_kw = keywords
    lines = []

    # Block header
    if bt in (BlockType.FC, BlockType.SFC):
        # awlsim expects: FUNCTION FC n : VOID
        lines.append(f"{start_kw} {prefix} {bn} : VOID")
    else:
        lines.append(f"{start_kw} {prefix} {bn}")

    # Block title (from MC5 header)
    block_title = None
    network_titles = []
    if not body_is_mc7 and block.body and block.body.raw:
        block_title = extract_block_title(block.body.raw)
        network_titles = extract_network_titles(block.body.raw)
    if block_title:
        lines.append(f"TITLE = {block_title}")

    # Interface declarations (VAR_INPUT, etc.)
    if block.interface and block.interface.raw:
        ssb_sections = decode_ssb(block.interface.raw, bt)
        local_data_len = block.header.local_data_len or 0
        var_text = format_ssb_as_awl(ssb_sections, bt, local_data_len)
        if var_text:
            lines.append(var_text)
    elif bt == BlockType.OB:
        # OBs need at least VAR_TEMP
        local_data_len = block.header.local_data_len or 20
        lines.append("\tVAR_TEMP")
        lines.append(f"\t\tOB_TEMP : ARRAY[0..{local_data_len - 1}] OF BYTE;")
        lines.append("\tEND_VAR")

    # DB data declarations
    if bt == BlockType.DB:
        lines.append("BEGIN")
        # For DBs, emit the data as raw byte initialization
        if block.body and block.body.raw:
            _emit_db_data(lines, block.body.raw)
        lines.append(f"{end_kw}")
        return "\r\n".join(lines)

    # UDT declarations
    if bt == BlockType.UDT:
        # Minimal UDT stub
        lines.append(f"{end_kw}")
        return "\r\n".join(lines)

    # Code body
    lines.append("BEGIN")

    if block.body and block.body.raw:
        # Build symbol lookup for address substitution
        sym_lookup = _build_sym_lookup(symbol_table) if symbol_table else {}

        # Offline bodies may include an MC5 title/header wrapper. Live
        # decoded bodies are already pure MC7 and must not be stripped.
        mc7_bytes = (
            block.body.raw if body_is_mc7
            else extract_mc7_from_mc5(block.body.raw)
        )

        # Disassemble MC7
        insns = disassemble_mc7(mc7_bytes)

        # Assign labels to jump targets
        label_map = assign_labels(insns)

        # Emit instructions with network title annotations
        nw_idx = 0  # network counter (NOP 0 marks network boundaries)
        for insn in insns:
            # Insert label if this offset is a jump target
            if insn.offset in label_map:
                lines.append(f"{label_map[insn.offset]}:\tNOP\t0")

            # Network title comment before NOP 0 (network boundary)
            if (insn.mnemonic == "NOP" and insn.operand == "0"
                    and network_titles and nw_idx < len(network_titles)):
                title = network_titles[nw_idx]
                if title:
                    lines.append(f"\t// Network {nw_idx + 1}: {title}")
                nw_idx += 1

            # Apply symbol substitution
            awl_line = insn.to_awl()
            mnemonic = _AWLSIM_GERMAN_MNEMONIC_ALIASES.get(insn.mnemonic)
            if mnemonic is not None:
                awl_line = awl_line.replace(
                    f"\t{insn.mnemonic}", f"\t{mnemonic}", 1)
            if sym_lookup:
                awl_line = _apply_symbols(awl_line, sym_lookup)

            if insn.comment:
                awl_line += f"\t// {insn.comment}"

            lines.append(awl_line)

    lines.append(f"{end_kw}")
    return "\r\n".join(lines)


def _emit_db_data(lines: List[str], data: bytes):
    """Emit DB data as line-by-line byte initialization comments."""
    # For now, emit raw data as comments. Full DB struct decoding is S3.
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_str = " ".join(f"{b:02X}" for b in chunk)
        lines.append(f"\t// DB bytes [{i}..{i + len(chunk) - 1}]: {hex_str}")


def _build_sym_lookup(symbol_table: SymbolTable) -> Dict[str, str]:
    """
    Build a lookup dict: absolute address -> symbolic name.

    The keys are formatted as AWL operand strings like "M 10.3",
    "E 0.0", "MW 100", etc.
    """
    lookup = {}
    for entry in symbol_table.entries:
        if not entry.operand:
            continue
        # Parse the _OPIEC field to get a clean operand
        addr = _normalize_operand(entry.operand)
        if addr:
            lookup[addr] = entry.name
    return lookup


def _normalize_operand(operand: str) -> Optional[str]:
    """
    Normalize a SYMLIST.DBF _OPIEC field to match AWL operand format.

    Examples:
        "M    1022.5" -> "M 1022.5"
        "E       0.0" -> "E 0.0"
        "MW     100"  -> "MW 100"
    """
    parts = operand.split()
    if len(parts) >= 2:
        return f"{parts[0]} {parts[1]}"
    return None


def _apply_symbols(awl_line: str, sym_lookup: Dict[str, str]) -> str:
    """
    Replace absolute addresses in an AWL line with symbolic names.

    E.g., "U     M 10.3" -> 'U     "Motor_On"'
    """
    # Simple replacement -- scan for known addresses
    for addr, name in sym_lookup.items():
        if addr in awl_line:
            awl_line = awl_line.replace(addr, f'"{name}"')
            break
    return awl_line


# ---------------------------------------------------------------------------
# File output
# ---------------------------------------------------------------------------

def write_block_to_file(block: ParsedBlock, output_dir: str,
                        symbol_table: Optional[SymbolTable] = None) -> Optional[str]:
    """
    Write a single block to an .awl file.

    Creates subdirectory structure: output_dir/OB/OB1.awl, etc.

    Returns the output file path, or None if the block was skipped.
    """
    bt = block.header.block_type
    bn = block.header.block_number

    subdir = _BLOCK_DIR.get(bt)
    if not subdir:
        return None

    prefix = _BLOCK_PREFIX.get(bt)
    if not prefix:
        return None

    awl_text = block_to_awl(block, symbol_table)
    if not awl_text:
        return None

    block_dir = os.path.join(output_dir, subdir)
    os.makedirs(block_dir, exist_ok=True)

    filename = f"{prefix}{bn}.awl"
    filepath = os.path.join(block_dir, filename)

    with open(filepath, "w", encoding="utf-8", newline="") as f:
        f.write(awl_text)

    return filepath


def write_symbol_table(symbol_table: SymbolTable, output_dir: str) -> str:
    """
    Write the symbol table in Siemens ASC format (fixed-width, 130 chars/line).

    Format per line:  "126," + NAME(24) + ADDR(12) + TYPE(10) + COMMENT(80)
    This is the native format that awlsim's SymTabParser_ASC expects.
    """
    os.makedirs(output_dir, exist_ok=True)
    filepath = os.path.join(output_dir, "symbols.asc")

    with open(filepath, "w", encoding="latin-1") as f:
        for entry in symbol_table.entries:
            name = (entry.name or "")[:24].ljust(24)
            operand = ((entry.operand or "").strip())[:12].ljust(12)
            dtype = (entry.data_type or "")[:10].ljust(10)
            comment = (entry.comment or "")[:80].ljust(80)
            f.write(f"126,{name}{operand}{dtype}{comment}\n")

    return filepath
