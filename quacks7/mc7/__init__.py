# -*- coding: utf-8 -*-
"""
QuackS7 MC7 container parser -- reads Siemens Step 7 project directories.

This package parses the dBASE III+memo (.DBF/.DBT) files that Step 7 v5.x
uses to store compiled PLC blocks offline.  It extracts raw MC7 byte-code,
interface descriptors, and block metadata without performing any opcode
disassembly (that is the job of quacks7.mc7.disasm, built in Session 2).

Corpus format discovered from ProLeiT Plant iT S7-400 projects:

  <project>/
    ombstx/offline/
      BSTCNTOF.DBF          -- container registry (one row per program)
      <hex-id>/
        BAUSTEIN.DBF/.DBT   -- block catalog: TYP, NUMMER, ATTRIBS
        SUBBLK.DBF/.DBT     -- per-block sections (MC7, interface, source, ...)
    YDBs/
      SYMLISTS.DBF          -- symbol-table registry
      <id>/SYMLIST.DBF      -- per-program symbol table

References:
  - Stp7Toolbox (GitHub) -- primary format reference
  - JEB / PNF Software blog -- block container binary layout
  - libnodave / snap7 source -- block header constants
"""

from quacks7.mc7.model import (
    BlockType,
    BlockHeader,
    InterfaceSection,
    BlockBody,
    ParsedBlock,
    BlockContainer,
    SymbolEntry,
    SymbolTable,
    S7Project,
)

__all__ = [
    "BlockType",
    "BlockHeader",
    "InterfaceSection",
    "BlockBody",
    "ParsedBlock",
    "BlockContainer",
    "SymbolEntry",
    "SymbolTable",
    "S7Project",
]
