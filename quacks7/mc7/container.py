# -*- coding: utf-8 -*-
"""
S7 project directory walker -- locates block containers, symbol tables,
HW Config, and NetPro files within a Step 7 v5.x project tree.

Typical Step 7 project layout (as seen in ProLeiT S7-400 projects):

    <project>/
        ombstx/
            offline/
                BSTCNTOF.DBF        -- container registry
                BSTCNTOF.MDX
                <hex-id>/           -- one per S7 program
                    BAUSTEIN.DBF/DBT/MDX  -- block catalog
                    SUBBLK.DBF/DBT        -- per-block sections
                    links.lnk
            online/
                BSTCNTON.DBF/MDX    -- online container registry
        YDBs/
            SYMLISTS.DBF/MDX        -- symbol-table registry
            <numeric-id>/           -- per-program symbol table
                SYMLIST.DBF/MDX
        hOmSave7/                   -- HW Config / NetPro data
            <module-dirs>/          -- one per hardware module
                HOBJECT1.DBF, HATTRIB1.DBF, ...

References:
    - Stp7Toolbox (GitHub) -- project structure documentation
    - Reverse-engineered from ProLeiT Plant iT S7-400 corpus
"""

from __future__ import annotations

import os
from typing import List, Optional

from quacks7.mc7.blockparse import (
    DBaseReader,
    parse_container_blocks,
    _find_file_icase,
    _int_field,
)
from quacks7.mc7.model import BlockContainer, S7Project


# ---------------------------------------------------------------------------
# BSTCNTOF.DBF -- container registry
# ---------------------------------------------------------------------------

class ContainerRegistryEntry:
    """One row from BSTCNTOF.DBF (the offline container registry)."""
    __slots__ = (
        "container_id", "name", "link_id",
        "anzfb", "anzfc", "anzdb", "anzob",
        "anzsfb", "anzsfc", "anzudt", "anzvat",
    )

    def __init__(self, **kwargs):
        for slot in self.__slots__:
            setattr(self, slot, kwargs.get(slot))

    def __repr__(self) -> str:
        return f"ContainerRegistryEntry({self.container_id!r}, {self.name!r})"


def read_container_registry(offline_dir: str) -> List[ContainerRegistryEntry]:
    """
    Read BSTCNTOF.DBF to discover which subdirectories hold block containers.

    Args:
        offline_dir: path to ombstx/offline/

    Returns:
        List of ContainerRegistryEntry.
    """
    dbf_path = _find_file_icase(offline_dir, "BSTCNTOF.DBF")
    if not dbf_path:
        return []

    reader = DBaseReader(dbf_path)
    records = reader.read_records()

    result = []
    for row in records:
        entry = ContainerRegistryEntry(
            container_id=row.get("ID", "").strip(),
            name=row.get("NAME", "").strip(),
            link_id=_int_field(row, "LINK_ID"),
            anzfb=_int_field(row, "ANZFB"),
            anzfc=_int_field(row, "ANZFC"),
            anzdb=_int_field(row, "ANZDB"),
            anzob=_int_field(row, "ANZOB"),
            anzsfb=_int_field(row, "ANZSFB"),
            anzsfc=_int_field(row, "ANZSFC"),
            anzudt=_int_field(row, "ANZUDT"),
            anzvat=_int_field(row, "ANZVAT"),
        )
        result.append(entry)
    return result


# ---------------------------------------------------------------------------
# Project directory scanner
# ---------------------------------------------------------------------------

def find_offline_containers(project_dir: str) -> List[str]:
    """
    Find all offline container directories within a project.

    Returns a list of absolute paths to directories that contain
    BAUSTEIN.DBF (i.e., valid block containers).
    """
    offline_dir = _find_subdir_icase(project_dir, "ombstx", "offline")
    if not offline_dir:
        return []

    containers = []
    for entry in sorted(os.listdir(offline_dir)):
        subdir = os.path.join(offline_dir, entry)
        if not os.path.isdir(subdir):
            continue
        # Check if this directory has a BAUSTEIN.DBF
        baustein = _find_file_icase(subdir, "BAUSTEIN.DBF")
        if baustein:
            containers.append(subdir)
    return containers


def find_symbol_table_dirs(project_dir: str) -> List[str]:
    """
    Find all symbol table directories (YDBs/<id>/ with SYMLIST.DBF).

    Returns list of absolute paths to directories containing SYMLIST.DBF.
    """
    ydbs_dir = _find_subdir_icase(project_dir, "YDBs")
    if not ydbs_dir:
        return []

    result = []
    for entry in sorted(os.listdir(ydbs_dir)):
        subdir = os.path.join(ydbs_dir, entry)
        if not os.path.isdir(subdir):
            continue
        symlist = _find_file_icase(subdir, "SYMLIST.DBF")
        if symlist:
            result.append(subdir)
    return result


def find_hw_config_dirs(project_dir: str) -> List[str]:
    """
    Locate HW Config / SDB data directories.

    These are under hOmSave7/ and contain HOBJECT1.DBF, HATTRIB1.DBF, etc.
    We only locate them here -- actual parsing is deferred to Session 3.
    """
    homsave_dir = _find_subdir_icase(project_dir, "hOmSave7")
    if not homsave_dir:
        return []

    result = []
    for entry in sorted(os.listdir(homsave_dir)):
        subdir = os.path.join(homsave_dir, entry)
        if not os.path.isdir(subdir):
            continue
        # Check for HOBJECT1.DBF -- signature of a HW Config module
        hobject = _find_file_icase(subdir, "HOBJECT1.DBF")
        if hobject:
            result.append(subdir)
    return result


def find_netpro_files(project_dir: str) -> List[str]:
    """
    Locate NetPro connection table files.

    NetPro data is typically in hOmSave7/ subdirectories with
    HRELATI1.DBF files, or sometimes as separate .net files.
    Only locates -- no parsing in S1.
    """
    homsave_dir = _find_subdir_icase(project_dir, "hOmSave7")
    if not homsave_dir:
        return []

    result = []
    for entry in sorted(os.listdir(homsave_dir)):
        subdir = os.path.join(homsave_dir, entry)
        if not os.path.isdir(subdir):
            continue
        hrelati = _find_file_icase(subdir, "HRELATI1.DBF")
        if hrelati:
            result.append(hrelati)
    return result


# ---------------------------------------------------------------------------
# Top-level project parser
# ---------------------------------------------------------------------------

def parse_s7_project(project_dir: str) -> S7Project:
    """
    Parse an entire S7 project directory.

    Discovers all containers, parses all blocks, locates symbol tables,
    HW Config, and NetPro files.

    Args:
        project_dir: root path of the Step 7 project (the directory
                     containing ombstx/, YDBs/, hOmSave7/, etc.)

    Returns:
        S7Project with all containers and blocks populated.
    """
    project = S7Project(project_dir)

    # 1. Find and parse block containers
    container_dirs = find_offline_containers(project_dir)
    for cdir in container_dirs:
        container_id = os.path.basename(cdir)
        blocks = parse_container_blocks(cdir)
        if blocks:
            container = BlockContainer(
                container_id=container_id,
                name="",  # Could read from BSTCNTOF if needed
                blocks=blocks,
                source_dir=cdir,
            )
            project.containers.append(container)

    # 2. Load symbol tables
    from quacks7.mc7.symbols import load_symbol_table
    sym_dirs = find_symbol_table_dirs(project_dir)
    for sdir in sym_dirs:
        st = load_symbol_table(sdir)
        if st and st.entries:
            project.symbol_tables.append(st)

    # 3. Locate HW Config and NetPro (no parsing)
    project.hw_config_dirs = find_hw_config_dirs(project_dir)
    project.netpro_files = find_netpro_files(project_dir)

    return project


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _find_subdir_icase(base: str, *parts: str) -> Optional[str]:
    """
    Walk a directory path case-insensitively.

    E.g. _find_subdir_icase("/project", "ombstx", "offline") will match
    /project/ombstx/offline/ even if the actual case is OMBSTX/OFFLINE.
    """
    current = base
    for part in parts:
        if not os.path.isdir(current):
            return None
        part_lower = part.lower()
        found = None
        for entry in os.listdir(current):
            if entry.lower() == part_lower:
                found = os.path.join(current, entry)
                break
        if found is None:
            return None
        current = found
    return current if os.path.isdir(current) else None
