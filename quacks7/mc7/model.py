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
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Tuple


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


BLOCK_FRAME_SOURCE_OFFLINE_STEP7 = "offline_step7"
BLOCK_FRAME_SOURCE_S7COMM_UPLOAD = "s7comm_upload"
BLOCK_FRAME_SOURCE_S7COMM_DOWNLOAD = "s7comm_download"
BLOCK_FRAME_SOURCE_LOCAL_FIXTURE = "local_fixture"
BLOCK_FRAME_SOURCE_CONTROLLED_HARNESS = "controlled_harness"

BLOCK_FRAME_SOURCE_KINDS = frozenset((
    BLOCK_FRAME_SOURCE_OFFLINE_STEP7,
    BLOCK_FRAME_SOURCE_S7COMM_UPLOAD,
    BLOCK_FRAME_SOURCE_S7COMM_DOWNLOAD,
    BLOCK_FRAME_SOURCE_LOCAL_FIXTURE,
    BLOCK_FRAME_SOURCE_CONTROLLED_HARNESS,
))

BLOCK_FRAME_VALIDATION_RECEIVED = "received"
BLOCK_FRAME_VALIDATION_VALIDATED = "validated"
BLOCK_FRAME_VALIDATION_REJECTED = "rejected"
BLOCK_FRAME_VALIDATION_INCOMPLETE = "incomplete"

BLOCK_FRAME_VALIDATION_STATES = frozenset((
    BLOCK_FRAME_VALIDATION_RECEIVED,
    BLOCK_FRAME_VALIDATION_VALIDATED,
    BLOCK_FRAME_VALIDATION_REJECTED,
    BLOCK_FRAME_VALIDATION_INCOMPLETE,
))


class BlockFrameSourceKind(str, enum.Enum):
    """Known origins for MC7 block frame payloads."""
    OFFLINE_STEP7 = BLOCK_FRAME_SOURCE_OFFLINE_STEP7
    S7COMM_UPLOAD = BLOCK_FRAME_SOURCE_S7COMM_UPLOAD
    S7COMM_DOWNLOAD = BLOCK_FRAME_SOURCE_S7COMM_DOWNLOAD
    LOCAL_FIXTURE = BLOCK_FRAME_SOURCE_LOCAL_FIXTURE
    CONTROLLED_HARNESS = BLOCK_FRAME_SOURCE_CONTROLLED_HARNESS


class BlockFrameValidationState(str, enum.Enum):
    """Validation lifecycle states for a received block frame."""
    RECEIVED = BLOCK_FRAME_VALIDATION_RECEIVED
    VALIDATED = BLOCK_FRAME_VALIDATION_VALIDATED
    REJECTED = BLOCK_FRAME_VALIDATION_REJECTED
    INCOMPLETE = BLOCK_FRAME_VALIDATION_INCOMPLETE


@dataclass(frozen=True, slots=True)
class BlockFrameSource:
    """Source reference for a raw MC7 block frame payload."""
    source_kind: str
    source_ref: str
    payload_ref: object = field(repr=False)
    transfer_ref: Optional[str] = None
    offline_record_ref: Optional[str] = None

    def __post_init__(self) -> None:
        if self.source_kind not in BLOCK_FRAME_SOURCE_KINDS:
            raise ValueError(f"invalid block frame source kind: {self.source_kind!r}")


@dataclass(frozen=True, slots=True)
class BlockFrameValidation:
    """Structural validation result for one MC7 block frame."""
    status: str
    block_type: Optional[int]
    block_number: Optional[int]
    language_marker: Optional[int]
    properties: Mapping[str, object]
    version: Optional[int]
    declared_block_length: Optional[int]
    declared_body_length: Optional[int]
    observed_body_length: Optional[int]
    local_data_size: Optional[int]
    body_ref: object = field(repr=False)
    footer_metadata: Mapping[str, object]
    diagnostic: Optional[str]

    def __post_init__(self) -> None:
        if self.status not in BLOCK_FRAME_VALIDATION_STATES:
            raise ValueError(f"invalid block frame validation status: {self.status!r}")
        object.__setattr__(
            self,
            "properties",
            MappingProxyType(dict(self.properties)),
        )
        object.__setattr__(
            self,
            "footer_metadata",
            MappingProxyType(dict(self.footer_metadata)),
        )


INSTRUCTION_FAMILY_NO_OP = "no-op"
INSTRUCTION_FAMILY_BIT_LOGIC = "bit logic"
INSTRUCTION_FAMILY_SET_RESET_ASSIGN = "set/reset/assign"
INSTRUCTION_FAMILY_LOAD_TRANSFER = "load/transfer"
INSTRUCTION_FAMILY_ARITHMETIC = "arithmetic"
INSTRUCTION_FAMILY_WORD_LOGIC = "word logic"
INSTRUCTION_FAMILY_COMPARISON = "comparison"
INSTRUCTION_FAMILY_BRANCHING = "branching"
INSTRUCTION_FAMILY_CALL = "call"
INSTRUCTION_FAMILY_DB_OPEN = "DB open"
INSTRUCTION_FAMILY_POINTER = "pointer"
INSTRUCTION_FAMILY_ACCUMULATOR = "accumulator"
INSTRUCTION_FAMILY_BOOLEAN_NESTING = "boolean nesting"

INSTRUCTION_FAMILIES = frozenset((
    INSTRUCTION_FAMILY_NO_OP,
    INSTRUCTION_FAMILY_BIT_LOGIC,
    INSTRUCTION_FAMILY_SET_RESET_ASSIGN,
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
    INSTRUCTION_FAMILY_ARITHMETIC,
    INSTRUCTION_FAMILY_WORD_LOGIC,
    INSTRUCTION_FAMILY_COMPARISON,
    INSTRUCTION_FAMILY_BRANCHING,
    INSTRUCTION_FAMILY_CALL,
    INSTRUCTION_FAMILY_DB_OPEN,
    INSTRUCTION_FAMILY_POINTER,
    INSTRUCTION_FAMILY_ACCUMULATOR,
    INSTRUCTION_FAMILY_BOOLEAN_NESTING,
))

OPERAND_CLASS_NONE = "none"
OPERAND_CLASS_MEMORY = "memory"
OPERAND_CLASS_IMMEDIATE = "immediate"
OPERAND_CLASS_BLOCK = "block"
OPERAND_CLASS_TIMER = "timer"
OPERAND_CLASS_COUNTER = "counter"
OPERAND_CLASS_POINTER = "pointer"
OPERAND_CLASS_ANY = "ANY"
OPERAND_CLASS_BRANCH_TARGET = "branch target"
OPERAND_CLASS_SYSTEM_OBJECT_REFERENCE = "system-object reference"

OPERAND_CLASSES = frozenset((
    OPERAND_CLASS_NONE,
    OPERAND_CLASS_MEMORY,
    OPERAND_CLASS_IMMEDIATE,
    OPERAND_CLASS_BLOCK,
    OPERAND_CLASS_TIMER,
    OPERAND_CLASS_COUNTER,
    OPERAND_CLASS_POINTER,
    OPERAND_CLASS_ANY,
    OPERAND_CLASS_BRANCH_TARGET,
    OPERAND_CLASS_SYSTEM_OBJECT_REFERENCE,
))

STATE_EFFECT_PC = "PC"
STATE_EFFECT_STATUS_WORD = "status-word"
STATE_EFFECT_ACCUMULATOR = "accumulator"
STATE_EFFECT_ADDRESS_REGISTER = "address-register"
STATE_EFFECT_DB_REGISTER = "DB-register"
STATE_EFFECT_MEMORY = "memory"
STATE_EFFECT_TIMER_COUNTER = "timer/counter"
STATE_EFFECT_CALL_STACK = "call-stack"
STATE_EFFECT_DIAGNOSTIC = "diagnostic"

STATE_EFFECT_CATEGORIES = frozenset((
    STATE_EFFECT_PC,
    STATE_EFFECT_STATUS_WORD,
    STATE_EFFECT_ACCUMULATOR,
    STATE_EFFECT_ADDRESS_REGISTER,
    STATE_EFFECT_DB_REGISTER,
    STATE_EFFECT_MEMORY,
    STATE_EFFECT_TIMER_COUNTER,
    STATE_EFFECT_CALL_STACK,
    STATE_EFFECT_DIAGNOSTIC,
))

DECODE_STATUS_DECODED = "decoded"
DECODE_STATUS_UNSUPPORTED_ENCODING = "unsupported_encoding"
DECODE_STATUS_MALFORMED_OPERAND = "malformed_operand"
DECODE_STATUS_OUT_OF_SCOPE = "out_of_scope"

DECODE_STATUSES = frozenset((
    DECODE_STATUS_DECODED,
    DECODE_STATUS_UNSUPPORTED_ENCODING,
    DECODE_STATUS_MALFORMED_OPERAND,
    DECODE_STATUS_OUT_OF_SCOPE,
))

STATUS_BIT_FC = "FC"
STATUS_BIT_RLO = "RLO"
STATUS_BIT_STA = "STA"
STATUS_BIT_OR = "OR"
STATUS_BIT_OS = "OS"
STATUS_BIT_OV = "OV"
STATUS_BIT_CC0 = "CC0"
STATUS_BIT_CC1 = "CC1"
STATUS_BIT_BR = "BR"

LOWER_STATUS_BITS = (
    STATUS_BIT_FC,
    STATUS_BIT_RLO,
    STATUS_BIT_STA,
    STATUS_BIT_OR,
    STATUS_BIT_OS,
    STATUS_BIT_OV,
    STATUS_BIT_CC0,
    STATUS_BIT_CC1,
    STATUS_BIT_BR,
)
LOWER_STATUS_BIT_SET = frozenset(LOWER_STATUS_BITS)

EXECUTION_STATE_INITIALIZED = "initialized"
EXECUTION_STATE_RUNNING = "running"
EXECUTION_STATE_COMPLETED = "completed"
EXECUTION_STATE_DIAGNOSTIC_FAILURE = "diagnostic_failure"
EXECUTION_STATE_MISMATCH_RECORDED = "mismatch_recorded"

EXECUTION_STATES = frozenset((
    EXECUTION_STATE_INITIALIZED,
    EXECUTION_STATE_RUNNING,
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_DIAGNOSTIC_FAILURE,
    EXECUTION_STATE_MISMATCH_RECORDED,
))


class InstructionFamily(str, enum.Enum):
    """Instruction families covered by the MC7 decode result model."""
    NO_OP = INSTRUCTION_FAMILY_NO_OP
    BIT_LOGIC = INSTRUCTION_FAMILY_BIT_LOGIC
    SET_RESET_ASSIGN = INSTRUCTION_FAMILY_SET_RESET_ASSIGN
    LOAD_TRANSFER = INSTRUCTION_FAMILY_LOAD_TRANSFER
    ARITHMETIC = INSTRUCTION_FAMILY_ARITHMETIC
    WORD_LOGIC = INSTRUCTION_FAMILY_WORD_LOGIC
    COMPARISON = INSTRUCTION_FAMILY_COMPARISON
    BRANCHING = INSTRUCTION_FAMILY_BRANCHING
    CALL = INSTRUCTION_FAMILY_CALL
    DB_OPEN = INSTRUCTION_FAMILY_DB_OPEN
    POINTER = INSTRUCTION_FAMILY_POINTER
    ACCUMULATOR = INSTRUCTION_FAMILY_ACCUMULATOR
    BOOLEAN_NESTING = INSTRUCTION_FAMILY_BOOLEAN_NESTING


class OperandClass(str, enum.Enum):
    """Operand classes produced by MC7 instruction decoding."""
    NONE = OPERAND_CLASS_NONE
    MEMORY = OPERAND_CLASS_MEMORY
    IMMEDIATE = OPERAND_CLASS_IMMEDIATE
    BLOCK = OPERAND_CLASS_BLOCK
    TIMER = OPERAND_CLASS_TIMER
    COUNTER = OPERAND_CLASS_COUNTER
    POINTER = OPERAND_CLASS_POINTER
    ANY = OPERAND_CLASS_ANY
    BRANCH_TARGET = OPERAND_CLASS_BRANCH_TARGET
    SYSTEM_OBJECT_REFERENCE = OPERAND_CLASS_SYSTEM_OBJECT_REFERENCE


class StateEffectCategory(str, enum.Enum):
    """VM state categories that an instruction may affect."""
    PC = STATE_EFFECT_PC
    STATUS_WORD = STATE_EFFECT_STATUS_WORD
    ACCUMULATOR = STATE_EFFECT_ACCUMULATOR
    ADDRESS_REGISTER = STATE_EFFECT_ADDRESS_REGISTER
    DB_REGISTER = STATE_EFFECT_DB_REGISTER
    MEMORY = STATE_EFFECT_MEMORY
    TIMER_COUNTER = STATE_EFFECT_TIMER_COUNTER
    CALL_STACK = STATE_EFFECT_CALL_STACK
    DIAGNOSTIC = STATE_EFFECT_DIAGNOSTIC


class DecodeStatus(str, enum.Enum):
    """Decode lifecycle states for one MC7 instruction slot."""
    DECODED = DECODE_STATUS_DECODED
    UNSUPPORTED_ENCODING = DECODE_STATUS_UNSUPPORTED_ENCODING
    MALFORMED_OPERAND = DECODE_STATUS_MALFORMED_OPERAND
    OUT_OF_SCOPE = DECODE_STATUS_OUT_OF_SCOPE


class LowerStatusBit(str, enum.Enum):
    """Classic lower S7 status-word bits exposed by VM snapshots."""
    FC = STATUS_BIT_FC
    RLO = STATUS_BIT_RLO
    STA = STATUS_BIT_STA
    OR = STATUS_BIT_OR
    OS = STATUS_BIT_OS
    OV = STATUS_BIT_OV
    CC0 = STATUS_BIT_CC0
    CC1 = STATUS_BIT_CC1
    BR = STATUS_BIT_BR


class ExecutionState(str, enum.Enum):
    """Execution lifecycle vocabulary for MC7 VM snapshots."""
    INITIALIZED = EXECUTION_STATE_INITIALIZED
    RUNNING = EXECUTION_STATE_RUNNING
    COMPLETED = EXECUTION_STATE_COMPLETED
    DIAGNOSTIC_FAILURE = EXECUTION_STATE_DIAGNOSTIC_FAILURE
    MISMATCH_RECORDED = EXECUTION_STATE_MISMATCH_RECORDED


@dataclass(frozen=True, slots=True)
class InstructionDecodeResult:
    """Normalized, redacted decode metadata for one MC7 instruction."""
    __hash__ = None

    block_id: object
    byte_offset: int
    instruction_length: int
    instruction_family: str
    operand_class: str
    normalized_operands: Mapping[str, object] = field(repr=False)
    state_effects: Tuple[str, ...]
    decode_status: str

    def __post_init__(self) -> None:
        if self.byte_offset < 0:
            raise ValueError(f"invalid instruction byte offset: {self.byte_offset!r}")
        if self.instruction_length <= 0:
            raise ValueError(
                f"invalid instruction length: {self.instruction_length!r}"
            )
        if self.instruction_family not in INSTRUCTION_FAMILIES:
            raise ValueError(
                f"invalid instruction family: {self.instruction_family!r}"
            )
        if self.operand_class not in OPERAND_CLASSES:
            raise ValueError(f"invalid operand class: {self.operand_class!r}")
        state_effects = tuple(self.state_effects)
        invalid_effects = [
            effect for effect in state_effects
            if effect not in STATE_EFFECT_CATEGORIES
        ]
        if invalid_effects:
            raise ValueError(f"invalid state effect category: {invalid_effects[0]!r}")
        if self.decode_status not in DECODE_STATUSES:
            raise ValueError(f"invalid decode status: {self.decode_status!r}")
        object.__setattr__(
            self,
            "normalized_operands",
            MappingProxyType(dict(self.normalized_operands)),
        )
        object.__setattr__(self, "state_effects", state_effects)


def normalize_status_bits(status_bits: Optional[Mapping[str, object]] = None):
    """Return read-only lower status bits plus any non-lower status metadata."""
    if status_bits is None:
        status_bits = {}
    if not isinstance(status_bits, Mapping):
        raise ValueError(f"invalid status_bits mapping: {status_bits!r}")

    normalized = {}
    for bit in LOWER_STATUS_BITS:
        value = status_bits.get(bit, False)
        if isinstance(value, bool):
            normalized[bit] = value
        elif isinstance(value, int) and value in (0, 1):
            normalized[bit] = bool(value)
        else:
            raise ValueError(f"invalid lower status bit {bit}: {value!r}")
    for key, value in status_bits.items():
        if key not in LOWER_STATUS_BIT_SET:
            normalized[key] = value
    return MappingProxyType(normalized)


def _validate_vm_register_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"invalid {name}: {value!r}")
    return value


def _validate_optional_vm_register_int(name: str, value: object) -> Optional[int]:
    if value is None:
        return None
    return _validate_vm_register_int(name, value)


def _validate_vm_address_register(name: str, value: object) -> object:
    if value is None:
        return None
    if isinstance(value, Mapping):
        return MappingProxyType(dict(value))
    if isinstance(value, bool):
        raise ValueError(f"invalid {name}: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"invalid {name}: {value!r}")
        return value
    if isinstance(value, (str, bytes, bytearray, float, complex)):
        raise ValueError(f"invalid {name}: {value!r}")
    return value


def _mapping_value(container: object, name: str, default: object = None) -> object:
    if isinstance(container, Mapping):
        return container.get(name, default)
    return getattr(container, name, default)


@dataclass(frozen=True, slots=True)
class VMStateSnapshot:
    """Read-only snapshot of MC7 VM registers and lower status bits."""
    __hash__ = None

    pc: int
    accu1: int
    accu2: int
    accu3: int
    accu4: int
    ar1: object
    ar2: object
    db1: Optional[int]
    db2: Optional[int]
    status_bits: Mapping[str, object] = field(default_factory=dict)
    paren_stack_depth: Optional[int] = None
    execution_state: Optional[str] = None

    def __post_init__(self) -> None:
        for name in (
            "pc",
            "accu1",
            "accu2",
            "accu3",
            "accu4",
        ):
            object.__setattr__(
                self,
                name,
                _validate_vm_register_int(name, getattr(self, name)),
            )
        for name in ("ar1", "ar2"):
            object.__setattr__(
                self,
                name,
                _validate_vm_address_register(name, getattr(self, name)),
            )
        for name in ("db1", "db2", "paren_stack_depth"):
            object.__setattr__(
                self,
                name,
                _validate_optional_vm_register_int(name, getattr(self, name)),
            )
        if (
                self.execution_state is not None
                and self.execution_state not in EXECUTION_STATES):
            raise ValueError(
                f"invalid execution state: {self.execution_state!r}"
            )
        object.__setattr__(
            self,
            "status_bits",
            normalize_status_bits(self.status_bits),
        )

    @classmethod
    def from_mapping(cls, vm_state: Mapping[str, object]) -> "VMStateSnapshot":
        """Build a register snapshot from the VM dictionary-style state."""
        if not isinstance(vm_state, Mapping):
            raise ValueError(f"VM state must be a mapping: {vm_state!r}")
        return cls(
            pc=vm_state.get("pc", 0),
            accu1=vm_state.get("accu1", 0),
            accu2=vm_state.get("accu2", 0),
            accu3=vm_state.get("accu3", 0),
            accu4=vm_state.get("accu4", 0),
            ar1=vm_state.get("ar1", 0),
            ar2=vm_state.get("ar2", 0),
            db1=vm_state.get("db1"),
            db2=vm_state.get("db2"),
            status_bits=vm_state.get("status_bits", {}),
            paren_stack_depth=vm_state.get("paren_stack_depth"),
            execution_state=vm_state.get("execution_state"),
        )


def snapshot_vm_registers(vm_state: object) -> VMStateSnapshot:
    """Build a register snapshot from mapping-style or attribute-style state."""
    if isinstance(vm_state, Mapping):
        return VMStateSnapshot.from_mapping(vm_state)
    return VMStateSnapshot(
        pc=_mapping_value(vm_state, "pc", 0),
        accu1=_mapping_value(vm_state, "accu1", 0),
        accu2=_mapping_value(vm_state, "accu2", 0),
        accu3=_mapping_value(vm_state, "accu3", 0),
        accu4=_mapping_value(vm_state, "accu4", 0),
        ar1=_mapping_value(vm_state, "ar1", 0),
        ar2=_mapping_value(vm_state, "ar2", 0),
        db1=_mapping_value(vm_state, "db1"),
        db2=_mapping_value(vm_state, "db2"),
        status_bits=_mapping_value(vm_state, "status_bits", {}),
        paren_stack_depth=_mapping_value(vm_state, "paren_stack_depth"),
        execution_state=_mapping_value(vm_state, "execution_state"),
    )


MC7_LOAD_STATE_CANDIDATE = "candidate"
MC7_LOAD_STATE_VALIDATED = "validated"
MC7_LOAD_STATE_DECODED = "decoded"
MC7_LOAD_STATE_LOADED = "loaded"
MC7_LOAD_STATE_REJECTED = "rejected"
MC7_LOAD_STATE_EXCLUDED = "excluded"
MC7_LOAD_STATE_EXECUTED = "executed"
MC7_LOAD_STATE_FAILED = "failed"

MC7_LOAD_STATES = frozenset((
    MC7_LOAD_STATE_CANDIDATE,
    MC7_LOAD_STATE_VALIDATED,
    MC7_LOAD_STATE_DECODED,
    MC7_LOAD_STATE_LOADED,
    MC7_LOAD_STATE_REJECTED,
    MC7_LOAD_STATE_EXCLUDED,
    MC7_LOAD_STATE_EXECUTED,
    MC7_LOAD_STATE_FAILED,
))

MC7_CODE_BLOCK_LOAD_STATES = MC7_LOAD_STATES

MC7_DATA_DB_LOAD_STATES = frozenset((
    MC7_LOAD_STATE_CANDIDATE,
    MC7_LOAD_STATE_VALIDATED,
    MC7_LOAD_STATE_LOADED,
    MC7_LOAD_STATE_REJECTED,
    MC7_LOAD_STATE_EXCLUDED,
))

MC7_UDT_LAYOUT_LOAD_STATES = MC7_DATA_DB_LOAD_STATES

MC7_CODE_BLOCK_LOAD_TRANSITIONS = MappingProxyType({
    MC7_LOAD_STATE_CANDIDATE: frozenset((
        MC7_LOAD_STATE_VALIDATED,
        MC7_LOAD_STATE_REJECTED,
        MC7_LOAD_STATE_EXCLUDED,
    )),
    MC7_LOAD_STATE_VALIDATED: frozenset((
        MC7_LOAD_STATE_DECODED,
        MC7_LOAD_STATE_REJECTED,
    )),
    MC7_LOAD_STATE_DECODED: frozenset((
        MC7_LOAD_STATE_LOADED,
        MC7_LOAD_STATE_REJECTED,
    )),
    MC7_LOAD_STATE_LOADED: frozenset((
        MC7_LOAD_STATE_EXECUTED,
        MC7_LOAD_STATE_FAILED,
    )),
    MC7_LOAD_STATE_EXECUTED: frozenset((MC7_LOAD_STATE_FAILED,)),
    MC7_LOAD_STATE_REJECTED: frozenset(),
    MC7_LOAD_STATE_EXCLUDED: frozenset(),
    MC7_LOAD_STATE_FAILED: frozenset(),
})

MC7_DATA_DB_LOAD_TRANSITIONS = MappingProxyType({
    MC7_LOAD_STATE_CANDIDATE: frozenset((
        MC7_LOAD_STATE_VALIDATED,
        MC7_LOAD_STATE_REJECTED,
        MC7_LOAD_STATE_EXCLUDED,
    )),
    MC7_LOAD_STATE_VALIDATED: frozenset((
        MC7_LOAD_STATE_LOADED,
        MC7_LOAD_STATE_REJECTED,
    )),
    MC7_LOAD_STATE_LOADED: frozenset(),
    MC7_LOAD_STATE_REJECTED: frozenset(),
    MC7_LOAD_STATE_EXCLUDED: frozenset(),
})

DATA_DB_KIND_SHARED = "shared"
DATA_DB_KIND_INSTANCE = "instance"
DATA_DB_KIND_UDT_LAYOUT_SOURCE = "udt_layout_source"

DATA_INSTANCE_DB_KIND_SHARED = DATA_DB_KIND_SHARED
DATA_INSTANCE_DB_KIND_INSTANCE = DATA_DB_KIND_INSTANCE
DATA_INSTANCE_DB_KIND_UDT_LAYOUT_SOURCE = DATA_DB_KIND_UDT_LAYOUT_SOURCE

DATA_INSTANCE_DB_KINDS = frozenset((
    DATA_DB_KIND_SHARED,
    DATA_DB_KIND_INSTANCE,
))

UDT_LAYOUT_DB_KINDS = frozenset((DATA_DB_KIND_UDT_LAYOUT_SOURCE,))


class MC7LoadState(str, enum.Enum):
    """Load lifecycle states for ordinary MC7 artifacts."""
    CANDIDATE = MC7_LOAD_STATE_CANDIDATE
    VALIDATED = MC7_LOAD_STATE_VALIDATED
    DECODED = MC7_LOAD_STATE_DECODED
    LOADED = MC7_LOAD_STATE_LOADED
    REJECTED = MC7_LOAD_STATE_REJECTED
    EXCLUDED = MC7_LOAD_STATE_EXCLUDED
    EXECUTED = MC7_LOAD_STATE_EXECUTED
    FAILED = MC7_LOAD_STATE_FAILED


class DataInstanceDbKind(str, enum.Enum):
    """Classic data-block roles tracked by the MC7 load model."""
    SHARED = DATA_DB_KIND_SHARED
    INSTANCE = DATA_DB_KIND_INSTANCE
    UDT_LAYOUT_SOURCE = DATA_DB_KIND_UDT_LAYOUT_SOURCE


def _coerce_block_type(block_type: object) -> BlockType:
    try:
        if isinstance(block_type, BlockType):
            return block_type
        return BlockType(block_type)
    except (TypeError, ValueError):
        raise ValueError(f"invalid block type: {block_type!r}")


def _validate_non_negative_int(name: str, value: Optional[int]) -> int:
    if value is None or int(value) < 0:
        raise ValueError(f"invalid {name}: {value!r}")
    return int(value)


def _require_validated_frame(
    validation: BlockFrameValidation,
    allowed_types: frozenset,
) -> BlockType:
    if validation.status != BLOCK_FRAME_VALIDATION_VALIDATED:
        raise ValueError(
            "block frame must be validated before creating a load candidate"
        )
    block_type = _coerce_block_type(validation.block_type)
    if block_type not in allowed_types:
        raise ValueError(f"unsupported validated block type: {block_type.name}")
    if validation.declared_body_length != validation.observed_body_length:
        raise ValueError("validated block frame body length mismatch")
    if validation.body_ref is None:
        raise ValueError("validated block frame has no body reference")
    return block_type


def _transition_load_state(
    current_state: str,
    next_state: str,
    valid_states: frozenset,
    transitions: Mapping[str, frozenset],
) -> str:
    if current_state not in valid_states:
        raise ValueError(f"invalid MC7 load state: {current_state!r}")
    if next_state not in MC7_LOAD_STATES:
        raise ValueError(f"invalid MC7 load state: {next_state!r}")
    if next_state not in valid_states:
        raise ValueError(f"invalid MC7 load state: {next_state!r}")
    if next_state == current_state:
        return next_state
    allowed = transitions.get(current_state, frozenset())
    if next_state not in allowed:
        raise ValueError(
            f"invalid MC7 load-state transition: {current_state!r} -> "
            f"{next_state!r}"
        )
    return next_state


def is_valid_mc7_code_block_load_transition(
    current_state: str,
    next_state: str,
) -> bool:
    """Return whether a code-block state change follows the MC7 model."""
    try:
        _transition_load_state(
            current_state,
            next_state,
            MC7_CODE_BLOCK_LOAD_STATES,
            MC7_CODE_BLOCK_LOAD_TRANSITIONS,
        )
    except ValueError:
        return False
    return True


def is_valid_data_db_load_transition(
    current_state: str,
    next_state: str,
) -> bool:
    """Return whether a DB/UDT state change follows the MC7 model."""
    try:
        _transition_load_state(
            current_state,
            next_state,
            MC7_DATA_DB_LOAD_STATES,
            MC7_DATA_DB_LOAD_TRANSITIONS,
        )
    except ValueError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class MC7CodeBlock:
    """Validated/loadable ordinary OB, FC, or FB MC7 code block."""
    __hash__ = None

    block_type: str
    block_number: int
    language_marker: int
    properties: Mapping[str, object]
    version: int
    payload_length: int
    local_data_size: int
    body_ref: object = field(repr=False)
    footer_metadata: Mapping[str, object]
    source_record_ref: Optional[str] = None
    load_state: str = MC7_LOAD_STATE_CANDIDATE
    diagnostic: Optional[str] = None

    def __post_init__(self) -> None:
        if self.block_type not in ("OB", "FC", "FB"):
            raise ValueError(f"invalid MC7 code block type: {self.block_type!r}")
        object.__setattr__(
            self,
            "block_number",
            _validate_non_negative_int("block number", self.block_number),
        )
        object.__setattr__(
            self,
            "payload_length",
            _validate_non_negative_int("payload length", self.payload_length),
        )
        object.__setattr__(
            self,
            "local_data_size",
            _validate_non_negative_int("local data size", self.local_data_size),
        )
        if self.load_state not in MC7_CODE_BLOCK_LOAD_STATES:
            raise ValueError(f"invalid code-block load state: {self.load_state!r}")
        object.__setattr__(self, "properties", MappingProxyType(dict(self.properties)))
        object.__setattr__(
            self,
            "footer_metadata",
            MappingProxyType(dict(self.footer_metadata)),
        )

    @property
    def block_id(self) -> Tuple[str, int]:
        return (self.block_type, self.block_number)

    @classmethod
    def from_validated_frame(
        cls,
        validation: BlockFrameValidation,
        source_record_ref: Optional[str] = None,
        load_state: str = MC7_LOAD_STATE_VALIDATED,
    ) -> "MC7CodeBlock":
        block_type = _require_validated_frame(
            validation,
            frozenset((BlockType.OB, BlockType.FC, BlockType.FB)),
        )
        _transition_load_state(
            MC7_LOAD_STATE_CANDIDATE,
            load_state,
            MC7_CODE_BLOCK_LOAD_STATES,
            MC7_CODE_BLOCK_LOAD_TRANSITIONS,
        )
        return cls(
            block_type=block_type.name,
            block_number=_validate_non_negative_int(
                "block number",
                validation.block_number,
            ),
            language_marker=_validate_non_negative_int(
                "language marker",
                validation.language_marker,
            ),
            properties=validation.properties,
            version=_validate_non_negative_int("version", validation.version),
            payload_length=_validate_non_negative_int(
                "payload length",
                validation.observed_body_length,
            ),
            local_data_size=_validate_non_negative_int(
                "local data size",
                validation.local_data_size,
            ),
            body_ref=validation.body_ref,
            footer_metadata=validation.footer_metadata,
            source_record_ref=source_record_ref,
            load_state=load_state,
            diagnostic=validation.diagnostic,
        )

    def transition(self, next_state: str, diagnostic: Optional[str] = None):
        _transition_load_state(
            self.load_state,
            next_state,
            MC7_CODE_BLOCK_LOAD_STATES,
            MC7_CODE_BLOCK_LOAD_TRANSITIONS,
        )
        if diagnostic is None:
            diagnostic = self.diagnostic
        return replace(self, load_state=next_state, diagnostic=diagnostic)


MC7CodeBlockCandidate = MC7CodeBlock


@dataclass(frozen=True, slots=True)
class DataInstanceDb:
    """Shared or instance DB state visible to the MC7 VM."""
    __hash__ = None

    db_number: int
    db_kind: str
    initial_bytes_ref: object = field(repr=False)
    current_memory_ref: object = field(default=None, repr=False)
    layout_metadata: Mapping[str, object] = field(default_factory=dict)
    associated_fb: Optional[int] = None
    load_state: str = MC7_LOAD_STATE_CANDIDATE
    diagnostic: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "db_number",
            _validate_non_negative_int("DB number", self.db_number),
        )
        if self.db_kind not in DATA_INSTANCE_DB_KINDS:
            raise ValueError(f"invalid DB kind: {self.db_kind!r}")
        if self.associated_fb is not None:
            object.__setattr__(
                self,
                "associated_fb",
                _validate_non_negative_int("associated FB", self.associated_fb),
            )
        if self.load_state not in MC7_DATA_DB_LOAD_STATES:
            raise ValueError(f"invalid DB load state: {self.load_state!r}")
        object.__setattr__(
            self,
            "layout_metadata",
            MappingProxyType(dict(self.layout_metadata)),
        )

    @classmethod
    def from_validated_frame(
        cls,
        validation: BlockFrameValidation,
        current_memory_ref: object = None,
        load_state: str = MC7_LOAD_STATE_VALIDATED,
    ) -> "DataInstanceDb":
        _require_validated_frame(validation, frozenset((BlockType.DB,)))
        _transition_load_state(
            MC7_LOAD_STATE_CANDIDATE,
            load_state,
            MC7_DATA_DB_LOAD_STATES,
            MC7_DATA_DB_LOAD_TRANSITIONS,
        )
        db_kind = validation.properties.get("db_kind", DATA_DB_KIND_SHARED)
        if db_kind not in DATA_INSTANCE_DB_KINDS:
            raise ValueError(f"invalid DB kind for DB frame: {db_kind!r}")
        layout_metadata = {
            "size": _validate_non_negative_int(
                "DB size",
                validation.observed_body_length,
            ),
            "declared_body_length": _validate_non_negative_int(
                "declared body length",
                validation.declared_body_length,
            ),
        }
        layout_metadata.update(validation.footer_metadata)
        return cls(
            db_number=_validate_non_negative_int(
                "DB number",
                validation.block_number,
            ),
            db_kind=db_kind,
            initial_bytes_ref=validation.body_ref,
            current_memory_ref=current_memory_ref,
            layout_metadata=layout_metadata,
            associated_fb=validation.properties.get("associated_fb"),
            load_state=load_state,
            diagnostic=validation.diagnostic,
        )

    def transition(
        self,
        next_state: str,
        current_memory_ref: object = None,
        diagnostic: Optional[str] = None,
    ):
        _transition_load_state(
            self.load_state,
            next_state,
            MC7_DATA_DB_LOAD_STATES,
            MC7_DATA_DB_LOAD_TRANSITIONS,
        )
        if current_memory_ref is None:
            current_memory_ref = self.current_memory_ref
        if diagnostic is None:
            diagnostic = self.diagnostic
        return replace(
            self,
            current_memory_ref=current_memory_ref,
            load_state=next_state,
            diagnostic=diagnostic,
        )


DataInstanceDB = DataInstanceDb


@dataclass(frozen=True, slots=True)
class UDTLayout:
    """UDT layout evidence retained separately from executable code."""
    __hash__ = None

    udt_number: int
    layout_ref: object = field(default=None, repr=False)
    layout_metadata: Mapping[str, object] = field(default_factory=dict)
    load_state: str = MC7_LOAD_STATE_CANDIDATE
    diagnostic: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "udt_number",
            _validate_non_negative_int("UDT number", self.udt_number),
        )
        if self.load_state not in MC7_UDT_LAYOUT_LOAD_STATES:
            raise ValueError(f"invalid UDT layout load state: {self.load_state!r}")
        object.__setattr__(
            self,
            "layout_metadata",
            MappingProxyType(dict(self.layout_metadata)),
        )

    @classmethod
    def from_validated_frame(
        cls,
        validation: BlockFrameValidation,
        load_state: str = MC7_LOAD_STATE_VALIDATED,
    ) -> "UDTLayout":
        _require_validated_frame(validation, frozenset((BlockType.UDT,)))
        _transition_load_state(
            MC7_LOAD_STATE_CANDIDATE,
            load_state,
            MC7_UDT_LAYOUT_LOAD_STATES,
            MC7_DATA_DB_LOAD_TRANSITIONS,
        )
        db_kind = validation.properties.get(
            "db_kind",
            DATA_DB_KIND_UDT_LAYOUT_SOURCE,
        )
        if db_kind not in UDT_LAYOUT_DB_KINDS:
            raise ValueError(f"invalid DB kind for UDT frame: {db_kind!r}")
        layout_metadata = {
            "layout_length": _validate_non_negative_int(
                "layout length",
                validation.footer_metadata.get("layout_length", 0),
            ),
        }
        layout_metadata.update(validation.footer_metadata)
        return cls(
            udt_number=_validate_non_negative_int(
                "UDT number",
                validation.block_number,
            ),
            layout_ref=validation.body_ref,
            layout_metadata=layout_metadata,
            load_state=load_state,
            diagnostic=validation.diagnostic,
        )

    def transition(self, next_state: str, diagnostic: Optional[str] = None):
        _transition_load_state(
            self.load_state,
            next_state,
            MC7_UDT_LAYOUT_LOAD_STATES,
            MC7_DATA_DB_LOAD_TRANSITIONS,
        )
        if diagnostic is None:
            diagnostic = self.diagnostic
        return replace(self, load_state=next_state, diagnostic=diagnostic)


@dataclass(frozen=True, slots=True)
class MC7OrdinaryProgramLoad:
    """Container shape for loaded ordinary MC7 code, DB, and UDT artifacts."""
    __hash__ = None

    load_state: str
    code_blocks: Mapping[Tuple[str, int], MC7CodeBlock] = field(
        default_factory=dict
    )
    data_blocks: Mapping[int, DataInstanceDb] = field(default_factory=dict)
    udt_layouts: Mapping[int, UDTLayout] = field(default_factory=dict)
    diagnostics: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.load_state not in MC7_LOAD_STATES:
            raise ValueError(
                f"invalid ordinary program load state: {self.load_state!r}"
            )
        diagnostics = tuple(self.diagnostics)
        object.__setattr__(
            self,
            "code_blocks",
            MappingProxyType(dict(self.code_blocks)),
        )
        object.__setattr__(
            self,
            "data_blocks",
            MappingProxyType(dict(self.data_blocks)),
        )
        object.__setattr__(
            self,
            "udt_layouts",
            MappingProxyType(dict(self.udt_layouts)),
        )
        object.__setattr__(self, "diagnostics", diagnostics)


MC7_CLASSIC_TARGET_FAMILIES = frozenset((
    "S7-300",
    "S7-400",
))

MC7_CLASSIC_ORDINARY_BLOCK_TYPES = frozenset((
    BlockType.OB,
    BlockType.FC,
    BlockType.FB,
    BlockType.DB,
    BlockType.UDT,
))

MC7_CLASSIC_EXCLUDED_BLOCK_TYPES = frozenset((
    BlockType.SFC,
    BlockType.SFB,
    BlockType.VAT,
))

MC7_CLASSIC_EXCLUDED_TARGET_FAMILIES = frozenset((
    "S7-1200",
    "S7-1500",
))

MC7_CLASSIC_EXCLUDED_PROTOCOLS = frozenset((
    "S7comm-Plus",
))

MC7_CLASSIC_EXCLUDED_PROTECTION_CLASSES = frozenset((
    "encrypted",
    "protected",
))

MC7_CLASSIC_EXCLUDED_SYSTEM_CLASSES = frozenset((
    "firmware/system",
    "SDB hardware configuration",
    "third-party library",
))

MC7_CLASSIC_EXCLUDED_NON_ENUM_CATEGORIES = frozenset((
    "S7-1200",
    "S7-1500",
    "S7comm-Plus",
    "encrypted",
    "protected",
    "firmware/system",
    "SDB hardware configuration",
    "third-party library",
))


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
