# -*- coding: utf-8 -*-
"""
Symbol table loader -- reads SYMLIST.DBF from Step 7 YDBs directories.

The symbol table maps symbolic names to absolute PLC addresses:

    SYMLIST.DBF fields (dBASE III):
        _SKZ       C(24)  -- symbolic name
        _OPIEC     C(12)  -- operand in IEC notation (e.g. "M    1022.5")
        _OPHIST    C(12)  -- operand history
        _OPCODE    N(10)  -- operand type code
        _OPTYPE    N(10)  -- operand type
        _OPBYTEO   N(10)  -- byte offset
        _OPBITO    N(10)  -- bit offset
        _DATATYP   C(10)  -- data type (BOOL, INT, REAL, FB6, ...)
        _MD        C(24)  -- multi-instance data (?)
        _PV        C(24)  -- process variable
        _KV        C(32)  -- cross-reference
        _COMMENT   C(80)  -- comment text
        _SIGNAL    C(1)   -- signal flag
        _USERDEF   C(1)   -- user-defined flag

Also reads SYMLISTS.DBF (top-level registry) to discover which
subdirectories contain symbol tables and their program associations.
"""

from __future__ import annotations

import os
from typing import List, Optional

from quacks7.mc7.blockparse import DBaseReader, _find_file_icase, _int_field
from quacks7.mc7.model import SymbolEntry, SymbolTable


def load_symbol_table(symlist_dir: str) -> Optional[SymbolTable]:
    """
    Load a symbol table from a YDBs/<id>/ directory.

    Args:
        symlist_dir: path to a directory containing SYMLIST.DBF

    Returns:
        SymbolTable instance, or None if the directory has no valid data.
    """
    dbf_path = _find_file_icase(symlist_dir, "SYMLIST.DBF")
    if not dbf_path:
        return None

    reader = DBaseReader(dbf_path)
    if reader.num_records == 0:
        return SymbolTable(
            symlist_id=os.path.basename(symlist_dir),
            entries=[],
            source_path=dbf_path,
        )

    records = reader.read_records()
    entries: List[SymbolEntry] = []

    for row in records:
        name = _str_field(row, "_SKZ")
        if not name:
            continue  # skip empty rows

        entry = SymbolEntry(
            name=name,
            operand=_str_field(row, "_OPIEC"),
            data_type=_str_field(row, "_DATATYP"),
            comment=_str_field(row, "_COMMENT"),
            op_code=_int_field(row, "_OPCODE"),
            op_type=_int_field(row, "_OPTYPE"),
            op_byte=_int_field(row, "_OPBYTEO"),
            op_bit=_int_field(row, "_OPBITO"),
        )
        entries.append(entry)

    return SymbolTable(
        symlist_id=os.path.basename(symlist_dir),
        entries=entries,
        source_path=dbf_path,
    )


def load_symbol_registry(ydbs_dir: str) -> List[dict]:
    """
    Read SYMLISTS.DBF to discover which symbol table directories exist.

    Args:
        ydbs_dir: path to the YDBs/ directory

    Returns:
        List of dicts with keys: _ID, _DBPATH, _UNAME, _VERSION, etc.
    """
    dbf_path = _find_file_icase(ydbs_dir, "SYMLISTS.DBF")
    if not dbf_path:
        return []

    reader = DBaseReader(dbf_path)
    return reader.read_records()


def _str_field(row: dict, name: str) -> str:
    """Extract a stripped string from a dBASE field."""
    val = row.get(name, "")
    if isinstance(val, bytes):
        val = val.decode("latin-1", errors="replace")
    return val.strip()
