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

from dataclasses import dataclass
import os
from typing import Mapping, List, Optional

from quacks7.mc7.blockparse import DBaseReader, _find_file_icase, _int_field
from quacks7.mc7.model import SymbolEntry, SymbolTable


AREA_POINTER_REFERENCE_KIND = "area_pointer"
ANY_POINTER_REFERENCE_KIND = "any_pointer"
DECODE_STATUS_DECODED = "decoded"
AREA_POINTER_AREAS = frozenset(("I", "Q", "M", "L", "V", "T", "C", "DB", "DI"))
AREA_POINTER_DB_AREAS = frozenset(("DB", "DI"))
ADDRESS_REGISTERS = frozenset(("AR1", "AR2"))
ANY_POINTER_LENGTH = 10
ANY_POINTER_SYNTAX_ID = 0x10

_AREA_ALIASES = {
    "E": "I",
    "A": "Q",
    "DBX": "DB",
    "DIX": "DI",
}

_ANY_AREA_CODES = {
    0x81: "I",
    0x82: "Q",
    0x83: "M",
    0x84: "DB",
    0x85: "DI",
    0x86: "L",
    0x87: "V",
    0x1D: "T",
    0x1C: "C",
}

_ANY_DATA_OR_OBJECT_TYPES = {
    0x01: "BOOL",
    0x02: "BYTE",
    0x03: "CHAR",
    0x04: "WORD",
    0x05: "INT",
    0x06: "DWORD",
    0x07: "DINT",
    0x08: "REAL",
    0x09: "DATE",
    0x0A: "TIME_OF_DAY",
    0x0B: "TIME",
    0x0C: "S5TIME",
    0x0E: "DATE_AND_TIME",
    0x13: "STRING",
    0x17: "BLOCK_FB",
    0x18: "BLOCK_FC",
    0x19: "BLOCK_DB",
    0x1A: "BLOCK_SDB",
    0x1C: "COUNTER",
    0x1D: "TIMER",
}
_ANY_DATA_OR_OBJECT_TYPE_NAMES = frozenset(_ANY_DATA_OR_OBJECT_TYPES.values())


@dataclass(frozen=True)
class AreaPointer:
    """Normalized public-safe PLC area pointer."""

    area: str
    byte_offset: int
    bit_offset: int
    db_number: Optional[int] = None
    reference_kind: str = AREA_POINTER_REFERENCE_KIND

    def __post_init__(self) -> None:
        area = _normalize_area(self.area)
        byte_offset = _validate_int(self.byte_offset, "byte_offset")
        bit_offset = _validate_bit_offset(self.bit_offset)
        db_number = self.db_number

        if area in AREA_POINTER_DB_AREAS:
            db_number = _validate_int(db_number, "db_number")
        elif db_number is not None:
            raise ValueError("db_number is only supported for DB/DI pointers")

        if self.reference_kind != AREA_POINTER_REFERENCE_KIND:
            raise ValueError(
                "reference_kind must be {!r}".format(AREA_POINTER_REFERENCE_KIND)
            )

        object.__setattr__(self, "area", area)
        object.__setattr__(self, "byte_offset", byte_offset)
        object.__setattr__(self, "bit_offset", bit_offset)
        object.__setattr__(self, "db_number", db_number)

    def to_dict(self) -> dict:
        """Return a copy-safe dict representation for pipeline state."""
        result = {
            "reference_kind": self.reference_kind,
            "area": self.area,
            "byte_offset": self.byte_offset,
            "bit_offset": self.bit_offset,
        }
        if self.db_number is not None:
            result["db_number"] = self.db_number
        return result


@dataclass(frozen=True)
class AnyPointer:
    """Decoded standard 10-byte S7 ANY pointer."""

    quantity: int
    data_type_or_object_type: str
    area: str
    byte_offset: int
    bit_offset: int
    db_number: Optional[int] = None
    reference_kind: str = ANY_POINTER_REFERENCE_KIND
    decode_status: str = DECODE_STATUS_DECODED

    def __post_init__(self) -> None:
        area = _normalize_area(self.area)
        quantity = _validate_int(self.quantity, "quantity")
        byte_offset = _validate_int(self.byte_offset, "byte_offset")
        bit_offset = _validate_bit_offset(self.bit_offset)
        data_type_or_object_type = _validate_any_data_or_object_type(
            self.data_type_or_object_type
        )
        db_number = self.db_number

        if area in AREA_POINTER_DB_AREAS:
            db_number = _validate_int(db_number, "db_number")
            if db_number == 0:
                raise ValueError("missing db_number for DB/DI ANY pointer")
        elif db_number is not None:
            raise ValueError("db_number is only supported for DB/DI ANY pointers")

        if self.reference_kind != ANY_POINTER_REFERENCE_KIND:
            raise ValueError(
                "reference_kind must be {!r}".format(ANY_POINTER_REFERENCE_KIND)
            )
        if self.decode_status != DECODE_STATUS_DECODED:
            raise ValueError(
                "decode_status must be {!r}".format(DECODE_STATUS_DECODED)
            )

        object.__setattr__(self, "quantity", quantity)
        object.__setattr__(
            self,
            "data_type_or_object_type",
            data_type_or_object_type,
        )
        object.__setattr__(self, "area", area)
        object.__setattr__(self, "byte_offset", byte_offset)
        object.__setattr__(self, "bit_offset", bit_offset)
        object.__setattr__(self, "db_number", db_number)

    def to_dict(self) -> dict:
        """Return a copy-safe dict representation for pipeline evidence."""
        result = {
            "reference_kind": self.reference_kind,
            "decode_status": self.decode_status,
            "quantity": self.quantity,
            "data_type_or_object_type": self.data_type_or_object_type,
            "area": self.area,
            "byte_offset": self.byte_offset,
            "bit_offset": self.bit_offset,
        }
        if self.db_number is not None:
            result["db_number"] = self.db_number
        return result


def normalize_pointer_operand(
    operand: Mapping[str, object],
    *,
    default_area: Optional[str] = None,
    default_db_number: Optional[int] = None,
) -> AreaPointer:
    """
    Normalize a decoded pointer literal or area-internal pointer operand.

    The returned value is immutable and contains only normalized area, DB
    number, byte offset, and bit offset metadata.
    """
    return _area_pointer_from_mapping(
        operand,
        default_area=default_area,
        default_db_number=default_db_number,
        require_pointer_addressing=True,
    )


def resolve_ar_relative_operand(
    operand: Mapping[str, object],
    address_registers: Mapping[str, object],
    *,
    default_area: Optional[str] = None,
    default_db_number: Optional[int] = None,
) -> AreaPointer:
    """Resolve an AR-relative memory operand against AR1/AR2 pointer state."""
    if not isinstance(operand, Mapping):
        raise ValueError("operand must be a mapping")
    if operand.get("addressing") != "ar_relative":
        raise ValueError("operand addressing must be 'ar_relative'")
    if not isinstance(address_registers, Mapping):
        raise ValueError("address_registers must be a mapping")

    register = _normalize_register(_required_field(operand, "register"))
    base = _coerce_area_pointer(_address_register_value(address_registers, register))
    operand_area = _optional_area(operand.get("area", default_area))
    byte_offset = _required_int(operand, "byte_offset")
    bit_offset = _required_bit_offset(operand, "bit_offset")

    if base.area in AREA_POINTER_DB_AREAS:
        if operand_area is not None and operand_area != base.area:
            raise ValueError(
                "operand area {!r} does not match {} pointer area {!r}".format(
                    operand_area,
                    register,
                    base.area,
                )
            )
        area = base.area
        db_number = base.db_number
    else:
        area = operand_area or base.area
        if area in AREA_POINTER_DB_AREAS:
            db_number = default_db_number
        elif default_db_number is not None:
            raise ValueError("default_db_number is only supported for DB/DI pointers")
        else:
            db_number = None

    byte_offset, bit_offset = _add_pointer_offsets(
        base.byte_offset,
        base.bit_offset,
        byte_offset,
        bit_offset,
    )
    return AreaPointer(
        area=area,
        db_number=db_number,
        byte_offset=byte_offset,
        bit_offset=bit_offset,
    )


def decode_any_pointer(any_bytes: object) -> AnyPointer:
    """Decode a standard 10-byte S7 ANY pointer."""
    data = _coerce_any_pointer_bytes(any_bytes)
    if data[0] != ANY_POINTER_SYNTAX_ID:
        raise ValueError("unsupported ANY syntax id: 0x{:02X}".format(data[0]))

    try:
        data_type_or_object_type = _ANY_DATA_OR_OBJECT_TYPES[data[1]]
    except KeyError:
        raise ValueError(
            "unsupported data_type_or_object_type code: 0x{:02X}".format(data[1])
        )

    try:
        area = _ANY_AREA_CODES[data[6]]
    except KeyError:
        raise ValueError("unsupported ANY area code: 0x{:02X}".format(data[6]))

    quantity = int.from_bytes(data[2:4], "big")
    db_number = int.from_bytes(data[4:6], "big")
    address = int.from_bytes(data[7:10], "big")
    byte_offset = address >> 3
    bit_offset = address & 0x07

    return AnyPointer(
        quantity=quantity,
        data_type_or_object_type=data_type_or_object_type,
        area=area,
        db_number=db_number if db_number else None,
        byte_offset=byte_offset,
        bit_offset=bit_offset,
    )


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


def _area_pointer_from_mapping(
    operand: Mapping[str, object],
    *,
    default_area: Optional[str],
    default_db_number: Optional[int],
    require_pointer_addressing: bool,
) -> AreaPointer:
    if not isinstance(operand, Mapping):
        raise ValueError("operand must be a mapping")

    if require_pointer_addressing:
        addressing = operand.get("addressing")
        if addressing not in ("pointer_literal", "pointer_offset"):
            raise ValueError(
                "operand addressing must be 'pointer_literal' or 'pointer_offset'"
            )

    if "register" in operand and operand["register"] is not None:
        _normalize_register(operand["register"])

    area = _optional_area(operand.get("area", default_area))
    if area is None:
        raise ValueError("missing area")

    db_number = operand.get("db_number", default_db_number)
    if area not in AREA_POINTER_DB_AREAS and db_number is not None:
        raise ValueError("db_number is only supported for DB/DI pointers")

    return AreaPointer(
        area=area,
        db_number=db_number,
        byte_offset=_required_int(operand, "byte_offset"),
        bit_offset=_required_bit_offset(operand, "bit_offset"),
    )


def _coerce_area_pointer(value: object) -> AreaPointer:
    if isinstance(value, AreaPointer):
        return value
    if isinstance(value, Mapping):
        if (
            value.get("reference_kind", AREA_POINTER_REFERENCE_KIND)
            != AREA_POINTER_REFERENCE_KIND
        ):
            raise ValueError("address register value must be an area pointer")
        return _area_pointer_from_mapping(
            value,
            default_area=None,
            default_db_number=None,
            require_pointer_addressing=False,
        )
    raise ValueError("address register value must be an AreaPointer or mapping")


def _coerce_any_pointer_bytes(value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("ANY pointer must be a 10 bytes-like object")
    data = bytes(value)
    if len(data) != ANY_POINTER_LENGTH:
        raise ValueError("ANY pointer must be exactly 10 bytes")
    return data


def _address_register_value(
    address_registers: Mapping[str, object],
    register: str,
) -> object:
    matches = []
    for key, value in address_registers.items():
        try:
            key_register = _normalize_register(key)
        except ValueError:
            continue
        if key_register == register:
            matches.append(value)

    if not matches:
        raise ValueError("missing pointer for register {}".format(register))
    if len(matches) > 1:
        raise ValueError("ambiguous pointer for register {}".format(register))
    return matches[0]


def _normalize_register(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("register must be AR1 or AR2")
    register = value.upper()
    if register not in ADDRESS_REGISTERS:
        raise ValueError("register must be AR1 or AR2")
    return register


def _normalize_area(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("area must be a supported memory area")
    area = _AREA_ALIASES.get(value.upper(), value.upper())
    if area not in AREA_POINTER_AREAS:
        raise ValueError("unsupported area {!r}".format(value))
    return area


def _optional_area(value: object) -> Optional[str]:
    if value is None:
        return None
    return _normalize_area(value)


def _required_field(operand: Mapping[str, object], name: str) -> object:
    if name not in operand:
        raise ValueError("missing {}".format(name))
    return operand[name]


def _required_int(operand: Mapping[str, object], name: str) -> int:
    return _validate_int(_required_field(operand, name), name)


def _validate_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("{} must be a non-negative int".format(name))
    if value < 0:
        raise ValueError("{} must be a non-negative int".format(name))
    return value


def _required_bit_offset(operand: Mapping[str, object], name: str) -> int:
    return _validate_bit_offset(_required_field(operand, name))


def _validate_bit_offset(value: object) -> int:
    bit_offset = _validate_int(value, "bit_offset")
    if bit_offset > 7:
        raise ValueError("bit_offset must be between 0 and 7")
    return bit_offset


def _validate_any_data_or_object_type(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("data_type_or_object_type must be a supported ANY type")
    name = value.upper()
    if name not in _ANY_DATA_OR_OBJECT_TYPE_NAMES:
        raise ValueError("unsupported data_type_or_object_type {!r}".format(value))
    return name


def _add_pointer_offsets(
    base_byte_offset: int,
    base_bit_offset: int,
    byte_offset: int,
    bit_offset: int,
) -> tuple:
    bit_total = base_bit_offset + bit_offset
    return (
        base_byte_offset + byte_offset + (bit_total // 8),
        bit_total % 8,
    )
