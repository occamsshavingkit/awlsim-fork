# -*- coding: utf-8 -*-
"""
Data model for parsed S7 project blocks.

All classes use ``__slots__`` for memory efficiency (large projects can
have thousands of blocks).  No Cython coupling -- pure Python.

BAUSTEIN.DBF TYP codes (validated against BSTCNTOF.DBF ANZ* counts):
    0  = UDT    8  = OB     10 = DB     12 = FC
    13 = SFC    14 = FB     15 = SFB    27 = VAT

SUBBLK.DBF SUBBLKTYP codes are NOT unique per block type -- the same
SUBBLKTYP value can appear for different BAUSTEIN types (e.g. a DB
created from an FB instance shares some FB subblock types).  Therefore
we do NOT maintain a static SUBBLKTYP->section mapping; instead, the
parser picks the subblock record with the largest MC5LEN as the body
and the largest SSBLEN as the interface.
"""

from __future__ import annotations

import enum
from typing import Dict, List, Optional


class BlockType(enum.IntEnum):
    """
    BAUSTEIN.DBF TYP field values.

    Mapping validated by cross-referencing BSTCNTOF.DBF counts:
      ANZOB  <-> TYP  8,   ANZFC  <-> TYP 12,
      ANZFB  <-> TYP 14,   ANZDB  <-> TYP 10,
      ANZSFC <-> TYP 13,   ANZSFB <-> TYP 15,
      ANZUDT <-> TYP  0,   ANZVAT <-> TYP 27.
    """
    UDT = 0
    OB  = 8
    DB  = 10
    FC  = 12
    SFC = 13
    FB  = 14
    SFB = 15
    VAT = 27

    @classmethod
    def label(cls, value: int) -> str:
        try:
            return cls(value).name
        except ValueError:
            return f"UNK_{value}"


class BlockHeader:
    """Metadata extracted from SUBBLK.DBF record for a compiled block."""
    __slots__ = (
        "block_type",      # BlockType enum value (from BAUSTEIN TYP)
        "block_number",    # int
        "language",        # int (BLKLANG: 1=AWL/STL, 5=DB/compiler-generated, 15=SCL, ...)
        "mc7_length",      # int -- byte length of the MC7 / MC5 body
        "ssb_length",      # int -- byte length of the interface section
        "add_length",      # int -- byte length of additional info
        "total_length",    # int -- BLKTOTLEN
        "local_data_len",  # int -- LOCDATALEN (TEMP area size in bytes)
        "timestamp1_raw",  # bytes -- 6-byte Siemens BCD timestamp (code date)
        "timestamp2_raw",  # bytes -- 6-byte Siemens BCD timestamp (interface date)
        "password_hash",   # int
        "username",        # str
        "block_fname",     # str -- block family name
        "block_name",      # str -- block symbolic name
        "version",         # int
        "checksum",        # int
        "attribute",       # int
        "object_id",       # int -- OBJECTID from SUBBLK.DBF
    )

    def __init__(self, **kwargs):
        for slot in self.__slots__:
            setattr(self, slot, kwargs.get(slot))

    def __repr__(self) -> str:
        bt = BlockType.label(self.block_type) if self.block_type is not None else "?"
        return (f"BlockHeader({bt}{self.block_number}, "
                f"mc7={self.mc7_length}B, ssb={self.ssb_length}B)")


class InterfaceSection:
    """
    Raw interface (SSB) bytes for a block.

    The SSB encodes parameter types, local variable layout, and TEMP area
    size.  Full decoding is deferred to Session 3; here we store the raw
    bytes and the declared local-data length.
    """
    __slots__ = ("raw", "local_data_len")

    def __init__(self, raw: bytes, local_data_len: int = 0):
        self.raw = raw
        self.local_data_len = local_data_len

    def __repr__(self) -> str:
        return f"InterfaceSection({len(self.raw)}B)"


class BlockBody:
    """Raw MC7 / MC5 compiled byte-code (no disassembly)."""
    __slots__ = ("raw",)

    def __init__(self, raw: bytes):
        self.raw = raw

    def __repr__(self) -> str:
        return f"BlockBody({len(self.raw)}B)"

    def __len__(self) -> int:
        return len(self.raw)


class ParsedBlock:
    """
    A fully parsed S7 block with all sections resolved.

    Attributes:
        header:      BlockHeader with metadata.
        body:        BlockBody with raw MC7 bytes (may be empty for UDTs).
        interface:   InterfaceSection with raw SSB bytes (may be None).
        source_text: bytes of AWL/STL source if saved in project (may be None).
        comment_raw: bytes of comment / network-title data (may be None).
        addinfo_raw: bytes of additional debug info (may be None).
    """
    __slots__ = (
        "header",
        "body",
        "interface",
        "source_text",
        "comment_raw",
        "addinfo_raw",
    )

    def __init__(
        self,
        header: BlockHeader,
        body: BlockBody,
        interface: Optional[InterfaceSection] = None,
        source_text: Optional[bytes] = None,
        comment_raw: Optional[bytes] = None,
        addinfo_raw: Optional[bytes] = None,
    ):
        self.header = header
        self.body = body
        self.interface = interface
        self.source_text = source_text
        self.comment_raw = comment_raw
        self.addinfo_raw = addinfo_raw

    @property
    def block_type(self) -> int:
        return self.header.block_type

    @property
    def block_number(self) -> int:
        return self.header.block_number

    def __repr__(self) -> str:
        bt = BlockType.label(self.header.block_type)
        return (f"ParsedBlock({bt}{self.header.block_number}, "
                f"mc7={len(self.body)}B)")


class BlockContainer:
    """
    All blocks from one program container (one ombstx/offline/<hex-id>/ dir).

    Attributes:
        container_id:  hex directory name (e.g. "0000000d")
        name:          human name from BSTCNTOF (e.g. "Bausteine")
        blocks:        list of ParsedBlock instances
        block_counts:  dict mapping BlockType label -> count
    """
    __slots__ = ("container_id", "name", "blocks", "source_dir")

    def __init__(
        self,
        container_id: str,
        name: str = "",
        blocks: Optional[List[ParsedBlock]] = None,
        source_dir: str = "",
    ):
        self.container_id = container_id
        self.name = name
        self.blocks = blocks or []
        self.source_dir = source_dir

    @property
    def block_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for blk in self.blocks:
            label = BlockType.label(blk.header.block_type)
            counts[label] = counts.get(label, 0) + 1
        return counts

    def __repr__(self) -> str:
        return (f"BlockContainer({self.container_id!r}, "
                f"{len(self.blocks)} blocks)")


class SymbolEntry:
    """One row from SYMLIST.DBF."""
    __slots__ = (
        "name",       # _SKZ -- symbolic name (up to 24 chars)
        "operand",    # _OPIEC -- absolute address (e.g. "M    1022.5")
        "data_type",  # _DATATYP (e.g. "BOOL", "INT", "FB6")
        "comment",    # _COMMENT (up to 80 chars)
        "op_code",    # _OPCODE (numeric operand type code)
        "op_type",    # _OPTYPE (numeric operand type)
        "op_byte",    # _OPBYTEO (byte offset)
        "op_bit",     # _OPBITO (bit offset)
    )

    def __init__(self, **kwargs):
        for slot in self.__slots__:
            setattr(self, slot, kwargs.get(slot))

    def __repr__(self) -> str:
        return f"SymbolEntry({self.name!r}, {self.operand!r})"


class SymbolTable:
    """
    All symbols for one program (from one YDBs/<id>/SYMLIST.DBF).

    Attributes:
        symlist_id: directory ID (e.g. "24562")
        entries:    list of SymbolEntry
    """
    __slots__ = ("symlist_id", "entries", "source_path")

    def __init__(
        self,
        symlist_id: str = "",
        entries: Optional[List[SymbolEntry]] = None,
        source_path: str = "",
    ):
        self.symlist_id = symlist_id
        self.entries = entries or []
        self.source_path = source_path

    def lookup_by_name(self, name: str) -> Optional[SymbolEntry]:
        for e in self.entries:
            if e.name == name:
                return e
        return None

    def __repr__(self) -> str:
        return f"SymbolTable({self.symlist_id!r}, {len(self.entries)} entries)"


class S7Project:
    """
    Top-level parsed S7 project.

    Attributes:
        project_dir:   root path of the .s7p project
        containers:    list of BlockContainer (one per program)
        symbol_tables: list of SymbolTable
        hw_config_dirs: list of paths to HW Config / SDB directories (located, not parsed)
        netpro_files:   list of paths to NetPro connection table files (located, not parsed)
    """
    __slots__ = (
        "project_dir",
        "containers",
        "symbol_tables",
        "hw_config_dirs",
        "netpro_files",
    )

    def __init__(self, project_dir: str):
        self.project_dir = project_dir
        self.containers: List[BlockContainer] = []
        self.symbol_tables: List[SymbolTable] = []
        self.hw_config_dirs: List[str] = []
        self.netpro_files: List[str] = []

    @property
    def all_blocks(self) -> List[ParsedBlock]:
        result = []
        for c in self.containers:
            result.extend(c.blocks)
        return result

    @property
    def block_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for c in self.containers:
            for label, n in c.block_counts.items():
                counts[label] = counts.get(label, 0) + n
        return counts

    def __repr__(self) -> str:
        total = sum(len(c.blocks) for c in self.containers)
        return (f"S7Project({self.project_dir!r}, "
                f"{len(self.containers)} containers, {total} blocks)")
