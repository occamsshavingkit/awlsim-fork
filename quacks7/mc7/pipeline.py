# -*- coding: utf-8 -*-
#
# QuackS7 — shared MC7 live-ingest validation pipeline.
#

from __future__ import annotations

import copy
import re
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass, field
from types import MappingProxyType

from awlsim.awlcompiler.tokenizer import AwlParser
from awlsim.common.sources import AwlSource
from awlsim.core.main import AwlSim

from quacks7.mc7.awl_writer import block_to_awl
from quacks7.mc7.blockparse import (
    LiveCodeLoadMemoryDecodeError,
    decode_live_code_load_memory,
    parse_block_frame,
)
from quacks7.mc7.disasm import disassemble_mc7
from quacks7.mc7.model import (
    BLOCK_FRAME_VALIDATION_VALIDATED,
    DECODE_STATUS_DECODED,
    DECODE_STATUS_MALFORMED_OPERAND,
    DECODE_STATUS_UNSUPPORTED_ENCODING,
    MC7_LOAD_STATE_DECODED,
    MC7_LOAD_STATE_LOADED,
    MC7_LOAD_STATE_REJECTED,
    MC7_LOAD_STATE_VALIDATED,
    BlockBody,
    BlockFrameValidation,
    BlockHeader,
    BlockType,
    DataInstanceDb,
    INSTRUCTION_FAMILY_ACCUMULATOR,
    INSTRUCTION_FAMILY_ARITHMETIC,
    INSTRUCTION_FAMILY_BOOLEAN_NESTING,
    INSTRUCTION_FAMILY_CALL,
    INSTRUCTION_FAMILY_COMPARISON,
    INSTRUCTION_FAMILY_DB_OPEN,
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
    INSTRUCTION_FAMILY_POINTER,
    LOWER_STATUS_BITS,
    InterfaceSection,
    MC7CodeBlock,
    MC7OrdinaryProgramLoad,
    ParsedBlock,
    STATUS_BIT_BR,
    STATUS_BIT_CC0,
    STATUS_BIT_CC1,
    STATUS_BIT_FC,
    STATUS_BIT_OR,
    STATUS_BIT_OS,
    STATUS_BIT_OV,
    STATUS_BIT_RLO,
    STATUS_BIT_STA,
    UDTLayout,
    normalize_status_bits,
)
from quacks7.mc7.reject_log import (
    DIAG_NESTING_OVERFLOW,
    DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
    execution_mismatch_runtime_diagnostic,
    malformed_pointer_runtime_diagnostic,
    out_of_bounds_memory_runtime_diagnostic,
    unsupported_instruction_runtime_diagnostic,
)
from quacks7.mc7.symbols import (
    decode_any_pointer,
    normalize_pointer_operand,
    resolve_ar_relative_operand,
)


_DEFERABLE_CALL_TARGET_RE = re.compile(
    r"Code block '?(FC|FB|SFC|SFB) +([0-9]+)'? "
    r"referenced in CALL does not exist")
_DEFERABLE_CALL_INSTANCE_DB_RE = re.compile(
    r"Data block 'DB +([0-9]+)' referenced in CALL does not exist")
_MISSING_INSTANCE_DB_CALL_RE = re.compile(
    r"^\s*CALL\s+FB\s+([0-9]+)\s*$", re.MULTILINE)
_CALL_LINE_RE = re.compile(
    r"^(\s*)CALL\s+(FC|FB|SFC|SFB)\s+([0-9]+)\b.*$")
_CALL_INSTANCE_DB_LINE_RE = re.compile(
    r"^\s*CALL\s+FB\s+[0-9]+\s*,\s*DB\s+([0-9]+)\b.*$")
_CALL_FB_WITHOUT_INSTANCE_DB_LINE_RE = re.compile(
    r"^\s*CALL\s+FB\s+([0-9]+)\s*$")
_EXPLICIT_DB_REF_RE = re.compile(r"\b(?:AUF|OPN)\s+DB\s+([0-9]+)\b")
_CALL_INSTANCE_DB_REF_RE = re.compile(
    r"\bCALL\s+FB\s+[0-9]+\s*,\s*DB\s+([0-9]+)\b")
_VALID_MC7_INSTRUCTION_LENGTHS = frozenset((2, 4, 6))
_BYTEARRAY_MEMORY_AREAS = frozenset(("I", "Q", "M", "L", "V", "T", "C"))
_DB_MEMORY_AREA_REGISTERS = {"DB": "db1", "DI": "db2"}
_MAX_FIXTURE_CALL_DEPTH = 8
_MAX_BOOLEAN_NESTING_DEPTH = 7
_MISSING = object()


@dataclass(frozen=True, slots=True)
class InstructionFrameReport:
    """Minimal frame-gate decode report for one disassembled instruction."""
    __hash__ = None

    block_id: tuple
    byte_offset: int
    instruction_length: int
    diagnostic: object = None
    decode_status: str = DECODE_STATUS_DECODED

    def __post_init__(self):
        if self.byte_offset < 0:
            raise ValueError(
                "invalid instruction byte offset: %r" % self.byte_offset
            )
        if self.instruction_length <= 0:
            raise ValueError(
                "invalid instruction length: %r" % self.instruction_length
            )


@dataclass(frozen=True, slots=True)
class DecodeBlockReport:
    """Redacted decode summary for a validated ordinary code block."""
    __hash__ = None

    block_id: tuple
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


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """Result of an ordinary MC7 block execution/translation attempt."""
    __hash__ = None

    status: str
    final_vm_state: object
    memory_deltas: list = field(default_factory=list)
    call_outcomes: list = field(default_factory=list)
    diagnostics: list = field(default_factory=list)
    translated_artifact: object = None
    evidence_ref: object = field(default_factory=dict)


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


def decode_block(frame):
    """Decode only validated ordinary OB/FC/FB frames into report metadata."""
    validation = _validated_frame(frame)
    block_type = _frame_block_type(validation)
    if block_type not in (BlockType.OB, BlockType.FC, BlockType.FB):
        raise ValueError(
            "only validated ordinary code frames can be decoded"
        )

    code_block = MC7CodeBlock.from_validated_frame(
        validation,
        load_state=MC7_LOAD_STATE_VALIDATED,
    )
    body = _frame_body_bytes(validation)
    instructions = []
    diagnostics = []
    unsupported_encodings = []
    disassembled = tuple(disassemble_mc7(body))
    frame_diagnostics, coverage_diagnostics = (
        _instruction_frame_diagnostics(disassembled, len(body)))
    for index, insn in enumerate(disassembled):
        diagnostic = frame_diagnostics.get(index)
        if diagnostic is None:
            diagnostic = _diagnostic_category(insn.comment)
        _record_decode_diagnostic(
            diagnostic, diagnostics, unsupported_encodings)
        instructions.append(
            _decode_result(code_block.block_id, insn, diagnostic))
    for diagnostic in coverage_diagnostics:
        _record_decode_diagnostic(
            diagnostic, diagnostics, unsupported_encodings)

    return DecodeBlockReport(
        block_id=code_block.block_id,
        instructions=tuple(instructions),
        diagnostics=tuple(diagnostics),
        unsupported_encodings=tuple(unsupported_encodings),
        coverage_summary={
            "block_type": code_block.block_type,
            "block_number": code_block.block_number,
            "instruction_count": len(instructions),
            "load_state": MC7_LOAD_STATE_DECODED,
        },
    )


def load_ordinary_program(blocks):
    """Validate and load ordinary MC7 code, DB, and UDT frame artifacts."""
    validations = tuple(_validated_frame(block) for block in blocks)
    decode_reports = {}
    diagnostics = []
    for validation in validations:
        block_type = _frame_block_type(validation)
        if block_type in (BlockType.OB, BlockType.FC, BlockType.FB):
            report = decode_block(validation)
            decode_reports[(block_type.name, validation.block_number)] = report
            diagnostics.extend(report.diagnostics)
            diagnostics.extend(report.unsupported_encodings)
        elif block_type not in (BlockType.DB, BlockType.UDT):
            raise ValueError(
                "unsupported ordinary block type: %s" % BlockType.label(
                    int(block_type)
                )
            )

    if diagnostics or any(not _decode_report_is_loadable(report)
           for report in decode_reports.values()):
        return MC7OrdinaryProgramLoad(
            load_state=MC7_LOAD_STATE_REJECTED,
            diagnostics=tuple(diagnostics),
        )

    code_blocks = {}
    data_blocks = {}
    udt_layouts = {}

    for validation in validations:
        block_type = _frame_block_type(validation)
        if block_type in (BlockType.OB, BlockType.FC, BlockType.FB):
            code_block = MC7CodeBlock.from_validated_frame(
                validation,
                load_state=MC7_LOAD_STATE_VALIDATED,
            )
            code_block = code_block.transition(MC7_LOAD_STATE_DECODED)
            code_block = code_block.transition(MC7_LOAD_STATE_LOADED)
            code_blocks[code_block.block_id] = code_block
        elif block_type == BlockType.DB:
            data_block = DataInstanceDb.from_validated_frame(
                validation,
                load_state=MC7_LOAD_STATE_VALIDATED,
            )
            data_block = data_block.transition(
                MC7_LOAD_STATE_LOADED,
                current_memory_ref=bytearray(_frame_body_bytes(validation)),
            )
            data_blocks[data_block.db_number] = data_block
        elif block_type == BlockType.UDT:
            udt_layout = UDTLayout.from_validated_frame(
                validation,
                load_state=MC7_LOAD_STATE_VALIDATED,
            )
            udt_layout = udt_layout.transition(MC7_LOAD_STATE_LOADED)
            udt_layouts[udt_layout.udt_number] = udt_layout
        else:
            raise ValueError(
                "unsupported ordinary block type: %s" % BlockType.label(
                    int(block_type)
                )
            )

    return MC7OrdinaryProgramLoad(
        load_state=MC7_LOAD_STATE_LOADED,
        code_blocks=code_blocks,
        data_blocks=data_blocks,
        udt_layouts=udt_layouts,
        diagnostics=tuple(diagnostics),
    )


def execute_or_translate(
        block, vm_state, mode="interpret", oracle_comparison=None):
    """Execute a loaded ordinary block slice against a copied VM state."""
    initial_state = copy.deepcopy(vm_state)
    if mode != "interpret":
        return _execution_failed(
            initial_state,
            "unsupported execution mode: %s" % mode,
        )

    instructions = _value_from(block, "instructions", _MISSING)
    if instructions is _MISSING or instructions is None:
        return _execution_failed(
            initial_state,
            "block has no executable instruction metadata",
        )
    if isinstance(instructions, (str, bytes, bytearray)):
        return _execution_failed(
            initial_state,
            "block instruction metadata is not iterable",
        )

    try:
        instructions = tuple(instructions)
    except TypeError:
        return _execution_failed(
            initial_state,
            "block instruction metadata is not iterable",
        )

    if not isinstance(initial_state, Mapping):
        return _execution_failed(
            initial_state,
            "VM state must be a mapping",
        )

    final_state = copy.deepcopy(vm_state)
    if not isinstance(final_state, MutableMapping):
        return _execution_failed(
            initial_state,
            "VM state must be mutable for interpretation",
        )
    try:
        _normalize_vm_status_bits(final_state)
    except ValueError as exc:
        return _execution_failed(initial_state, str(exc))

    memory_deltas = []
    call_outcomes = []
    diagnostics = []
    pointer_any_references = []
    registry = _call_target_registry(block)
    diagnostic = _execute_block_instructions(
        block,
        final_state,
        instructions,
        memory_deltas,
        call_outcomes,
        registry,
        call_depth=0,
        pointer_any_references=pointer_any_references,
    )
    if diagnostic is not None:
        diagnostics.append(diagnostic)

    if diagnostics:
        return ExecutionResult(
            status="failed",
            final_vm_state=initial_state,
            memory_deltas=[],
            call_outcomes=[],
            diagnostics=diagnostics,
            evidence_ref={"pointer_any_references": []},
        )

    mismatch_diagnostic = _oracle_mismatch_diagnostic(
        block, instructions, oracle_comparison)
    if mismatch_diagnostic is not None:
        return ExecutionResult(
            status="failed",
            final_vm_state=initial_state,
            memory_deltas=[],
            call_outcomes=[],
            diagnostics=[mismatch_diagnostic],
            evidence_ref={"pointer_any_references": []},
        )

    return ExecutionResult(
        status="completed",
        final_vm_state=final_state,
        memory_deltas=memory_deltas,
        call_outcomes=call_outcomes,
        diagnostics=[],
        evidence_ref={"pointer_any_references": pointer_any_references},
    )


def validate_live_code_load_memory(
        raw_bytes, expected_block_type, expected_block_number,
        expected_load_memory_length, expected_mc7_length,
        validation_cpu=None, validate_semantics=True,
        defer_unresolved_call_targets=False):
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
        awl_text = block_to_awl(
            parsed_block, prefer_source=False, body_is_mc7=True)
        if not awl_text:
            raise LiveCodeIngestError("AWL writer emitted no block")
        parse_tree = _parse_and_load_validate(
            awl_text,
            validation_cpu=validation_cpu,
            replacing_block_type=parsed_block.header.block_type,
            replacing_block_number=parsed_block.header.block_number,
            validate_semantics=validate_semantics,
            defer_unresolved_call_targets=defer_unresolved_call_targets)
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


def _execute_block_instructions(
        block, vm_state, instructions, memory_deltas, call_outcomes,
        registry, call_depth, formal_frame=None, pointer_any_references=None):
    if pointer_any_references is None:
        pointer_any_references = []
    if (
            call_depth == 0
            and not _has_caller_prepared_l_call_fixture(block, instructions)):
        _apply_ob_local_start_information(vm_state, block)

    for index, instruction in enumerate(instructions):
        family = _value_from(instruction, "instruction_family")
        operands = _value_from(instruction, "normalized_operands", {})
        if operands is None:
            operands = {}

        if family == INSTRUCTION_FAMILY_DB_OPEN:
            diagnostic = _execute_db_open(vm_state, instruction, operands, index)
            if diagnostic is not None:
                return diagnostic
        elif family == INSTRUCTION_FAMILY_ACCUMULATOR:
            diagnostic = _execute_accumulator(
                vm_state, instruction, operands, index)
            if diagnostic is not None:
                return diagnostic
        elif family == INSTRUCTION_FAMILY_ARITHMETIC:
            diagnostic = _execute_arithmetic(
                vm_state, instruction, operands, index)
            if diagnostic is not None:
                return diagnostic
        elif family == INSTRUCTION_FAMILY_COMPARISON:
            diagnostic = _execute_comparison(
                vm_state, instruction, operands, index)
            if diagnostic is not None:
                return diagnostic
        elif family == INSTRUCTION_FAMILY_POINTER:
            diagnostic = _execute_pointer(
                vm_state,
                instruction,
                operands,
                index,
                memory_deltas,
                pointer_any_references,
            )
            if diagnostic is not None:
                return diagnostic
        elif family == INSTRUCTION_FAMILY_BOOLEAN_NESTING:
            diagnostic = _execute_boolean_nesting(
                vm_state, instruction, operands, index)
            if diagnostic is not None:
                return diagnostic
        elif family == INSTRUCTION_FAMILY_LOAD_TRANSFER:
            if _direct_timer_counter_kind(operands) is not None:
                ok, delta_or_diagnostic = _execute_timer_counter(
                    vm_state, instruction, operands, index)
            elif _is_fb_instance_formal_access(operands, formal_frame):
                ok, delta_or_diagnostic = _execute_fb_instance_byte_load_transfer(
                    vm_state, instruction, operands, index, formal_frame)
            elif _value_from(operands, "access") == "formal_parameter":
                ok, delta_or_diagnostic = _execute_formal_byte_load_transfer(
                    vm_state, instruction, operands, index, formal_frame)
            else:
                ok, delta_or_diagnostic = _execute_byte_load_transfer(
                    vm_state, instruction, operands, index)
            if not ok:
                return delta_or_diagnostic
            if delta_or_diagnostic is not None:
                memory_deltas.append(delta_or_diagnostic)
        elif family == INSTRUCTION_FAMILY_CALL:
            diagnostic = _execute_direct_unconditional_fc_call(
                block,
                vm_state,
                instruction,
                operands,
                index,
                memory_deltas,
                call_outcomes,
                registry,
                call_depth,
                pointer_any_references,
            )
            if diagnostic is not None:
                return diagnostic
        else:
            return unsupported_instruction_runtime_diagnostic(
                index,
                "instruction %d unsupported instruction family: %s"
                % (index, family),
                instruction_family=family,
            )
    return None


def _execute_boolean_nesting(vm_state, instruction, operands, index):
    operation = _value_from(operands, "operation")
    if operation == "open":
        return _execute_boolean_nesting_open(
            vm_state, instruction, operands, index)
    if operation == "close":
        return _execute_boolean_nesting_close(vm_state, instruction, index)
    return _unsupported_runtime_diagnostic(
        index,
        instruction,
        "instruction %d unsupported boolean nesting operands" % index,
        operation=operation,
    )


def _execute_boolean_nesting_open(vm_state, instruction, operands, index):
    depth = _boolean_nesting_depth(vm_state)
    next_depth = depth + 1
    if next_depth > _MAX_BOOLEAN_NESTING_DEPTH:
        return {
            "category": DIAG_NESTING_OVERFLOW,
            "instruction_index": index,
            "depth": next_depth,
            "limit": _MAX_BOOLEAN_NESTING_DEPTH,
            "message": (
                "instruction %d boolean nesting depth exceeded limit: %d > %d"
                % (index, next_depth, _MAX_BOOLEAN_NESTING_DEPTH)
            ),
        }

    frame = {
        "operator": _value_from(operands, "operator"),
        "negated": bool(_value_from(operands, "negated", False)),
    }
    boolean_stack = _boolean_nesting_stack(vm_state, "boolean_stack", index)
    if not isinstance(boolean_stack, list):
        return boolean_stack
    nesting_stack = _boolean_nesting_stack(vm_state, "nesting_stack", index)
    if not isinstance(nesting_stack, list):
        return nesting_stack
    boolean_stack.append(dict(frame))
    nesting_stack.append(dict(frame))
    _set_boolean_nesting_depths(vm_state, next_depth)
    _advance_pc(vm_state, instruction)
    return None


def _execute_boolean_nesting_close(vm_state, instruction, index):
    depth = _boolean_nesting_depth(vm_state)
    if depth <= 0:
        return malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d boolean nesting close without open" % index,
            operation="close",
        )

    boolean_stack = _boolean_nesting_stack(vm_state, "boolean_stack", index)
    if not isinstance(boolean_stack, list):
        return boolean_stack
    nesting_stack = _boolean_nesting_stack(vm_state, "nesting_stack", index)
    if not isinstance(nesting_stack, list):
        return nesting_stack
    if boolean_stack:
        boolean_stack.pop()
    if nesting_stack:
        nesting_stack.pop()
    _set_boolean_nesting_depths(vm_state, depth - 1)
    _advance_pc(vm_state, instruction)
    return None


def _boolean_nesting_depth(vm_state):
    depths = []
    for key in ("paren_stack_depth", "boolean_stack_depth"):
        value = vm_state.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            depths.append(value)
    for key in ("boolean_stack", "nesting_stack"):
        value = vm_state.get(key)
        if isinstance(value, list):
            depths.append(len(value))
    if not depths:
        return 0
    return max(depths)


def _boolean_nesting_stack(vm_state, key, index):
    stack = vm_state.get(key)
    if stack is None:
        stack = []
        vm_state[key] = stack
    if not isinstance(stack, list):
        return malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d boolean nesting %s must be a list"
            % (index, key),
            stack=key,
        )
    return stack


def _set_boolean_nesting_depths(vm_state, depth):
    if "paren_stack_depth" in vm_state:
        vm_state["paren_stack_depth"] = depth
    if "boolean_stack_depth" in vm_state:
        vm_state["boolean_stack_depth"] = depth


def _execute_db_open(vm_state, instruction, operands, index):
    db_number = _db_open_number(operands)
    if db_number is None:
        return _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d DB open missing db_number" % index,
            operation="DB_OPEN",
        )
    if not isinstance(db_number, int) or isinstance(db_number, bool):
        return malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d DB open invalid db_number: %r"
            % (index, db_number),
            db_number=db_number,
        )
    if db_number < 0:
        return malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d DB open invalid db_number: %r"
            % (index, db_number),
            db_number=db_number,
        )
    db_register = _db_open_register(operands)
    if db_register is None:
        return malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d DB open invalid db_register: %r"
            % (index, _value_from(operands, "db_register")),
            db_register=_value_from(operands, "db_register"),
        )
    vm_state[db_register] = db_number
    _advance_pc(vm_state, instruction)
    return None


def _execute_pointer(
        vm_state, instruction, operands, index, memory_deltas,
        pointer_any_references):
    operation = _value_from(operands, "operation")
    addressing = _value_from(operands, "addressing")

    if operation == "load_address_register" and addressing == "pointer_literal":
        return _execute_pointer_literal_load(vm_state, instruction, operands, index)
    if operation == "copy_any_reference" and addressing == "any_literal":
        return _execute_any_literal_copy(
            vm_state,
            instruction,
            operands,
            index,
            memory_deltas,
            pointer_any_references,
        )
    return unsupported_instruction_runtime_diagnostic(
        index,
        "instruction %d unsupported pointer operands" % index,
        operation=operation,
        addressing=addressing,
    )


def _execute_pointer_literal_load(vm_state, instruction, operands, index):
    register = _value_from(operands, "register")
    if isinstance(register, str):
        register_key = register.lower()
    else:
        register_key = None
    if register_key not in ("ar1", "ar2"):
        return malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d pointer load invalid register: %r"
            % (index, register),
            register=register,
        )

    try:
        pointer = normalize_pointer_operand(operands)
    except ValueError as exc:
        return malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d pointer load invalid pointer literal: %s"
            % (index, exc),
            operation="load_address_register",
        )

    vm_state[register_key] = pointer.to_dict()
    _advance_pc(vm_state, instruction)
    return None


def _execute_any_literal_copy(
        vm_state, instruction, operands, index, memory_deltas,
        pointer_any_references):
    try:
        any_pointer = decode_any_pointer(_value_from(operands, "any_bytes"))
    except ValueError as exc:
        return malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d malformed ANY pointer: %s" % (index, exc),
            operation="copy_any_reference",
        )

    if any_pointer.data_type_or_object_type != "BYTE":
        return unsupported_instruction_runtime_diagnostic(
            index,
            "instruction %d unsupported ANY copy type: %s"
            % (index, any_pointer.data_type_or_object_type),
            data_type_or_object_type=any_pointer.data_type_or_object_type,
            operation="copy_any_reference",
        )
    if any_pointer.bit_offset != 0:
        return malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d ANY BYTE copy requires bit_offset 0" % index,
            bit_offset=any_pointer.bit_offset,
            operation="copy_any_reference",
        )

    ok, source_or_diagnostic = _any_source_bytes(vm_state, any_pointer, index)
    if not ok:
        return source_or_diagnostic
    values = source_or_diagnostic

    ok, destination_or_diagnostic = _any_destination_memory(
        vm_state, operands, index, len(values))
    if not ok:
        return destination_or_diagnostic
    destination_memory, destination = destination_or_diagnostic
    destination_offset = destination["byte_offset"]
    destination_memory[destination_offset:destination_offset + len(values)] = (
        bytes(values)
    )

    pointer_any_references.append(any_pointer.to_dict())
    delta = {
        "area": destination["area"],
        "byte_offset": destination_offset,
        "values": list(values),
        "source": {
            "area": any_pointer.area,
            "byte_offset": any_pointer.byte_offset,
        },
    }
    if any_pointer.db_number is not None:
        delta["source"]["db_number"] = any_pointer.db_number
    if destination.get("db_number") is not None:
        delta["db_number"] = destination["db_number"]
    memory_deltas.append(delta)
    _advance_pc(vm_state, instruction)
    return None


def _any_source_bytes(vm_state, any_pointer, index):
    operands = _direct_pointer_memory_operands(any_pointer)
    ok, routed = _routed_byte_memory(
        vm_state, operands, any_pointer.area, index, "load")
    if not ok:
        return False, routed

    memory, _db_number, _db_register_update = routed
    start = any_pointer.byte_offset
    end = start + any_pointer.quantity
    if start < 0 or end > len(memory):
        return False, _out_of_bounds_memory_diagnostic(
            index,
            any_pointer.area,
            start,
            "load",
            any_pointer.db_number,
            length=any_pointer.quantity,
        )
    return True, list(memory[start:end])


def _any_destination_memory(vm_state, operands, index, length):
    destination = _value_from(operands, "destination")
    if not isinstance(destination, Mapping):
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d ANY copy destination must be a mapping" % index,
            operation="copy_any_reference",
        )

    area = _value_from(destination, "area")
    byte_offset = _value_from(destination, "byte_offset")
    bit_offset = _value_from(destination, "bit_offset", 0)
    if isinstance(byte_offset, bool) or not isinstance(byte_offset, int):
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d ANY copy destination invalid byte_offset: %r"
            % (index, byte_offset),
            operation="copy_any_reference",
        )
    if bit_offset != 0:
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d ANY BYTE copy destination requires bit_offset 0"
            % index,
            bit_offset=bit_offset,
            operation="copy_any_reference",
        )

    ok, routed = _routed_byte_memory(
        vm_state, destination, area, index, "transfer")
    if not ok:
        return False, routed

    memory, db_number, _db_register_update = routed
    end = byte_offset + length
    if byte_offset < 0 or end > len(memory):
        return False, _out_of_bounds_memory_diagnostic(
            index,
            area,
            byte_offset,
            "transfer",
            db_number,
            length=length,
        )

    normalized = {
        "area": area,
        "byte_offset": byte_offset,
        "db_number": db_number,
    }
    return True, (memory, normalized)


def _direct_pointer_memory_operands(pointer):
    operands = {
        "area": pointer.area,
        "byte_offset": pointer.byte_offset,
        "bit_offset": pointer.bit_offset,
    }
    if pointer.db_number is not None:
        operands.update({
            "addressing": "direct-qualified",
            "db_number": pointer.db_number,
            "db_qualified": True,
        })
    return operands


def _execute_accumulator(vm_state, instruction, operands, index):
    if _value_from(operands, "operation") != "push_accumulator_stack":
        return _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d unsupported accumulator operands" % index,
            operation=_value_from(operands, "operation"),
        )

    accu1 = vm_state.get("accu1", 0)
    accu2 = vm_state.get("accu2", 0)
    accu3 = vm_state.get("accu3", 0)
    vm_state["accu2"] = accu1
    vm_state["accu3"] = accu2
    vm_state["accu4"] = accu3
    _advance_pc(vm_state, instruction)
    return None


def _execute_arithmetic(vm_state, instruction, operands, index):
    if (
            _value_from(operands, "operation") != "+I"
            or _value_from(operands, "numeric_type") != "int16"
            or _value_from(operands, "source") != "ACCU2"
            or _value_from(operands, "target") != "ACCU1"):
        return _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d unsupported arithmetic operands" % index,
            operation=_value_from(operands, "operation"),
        )

    ok, accu1_or_diagnostic = _integer_accumulator_value(
        vm_state, "accu1", index)
    if not ok:
        return accu1_or_diagnostic
    ok, accu2_or_diagnostic = _integer_accumulator_value(
        vm_state, "accu2", index)
    if not ok:
        return accu2_or_diagnostic

    result = accu2_or_diagnostic + accu1_or_diagnostic
    vm_state["accu1"] = result
    _apply_int16_arithmetic_result_status_bits(vm_state, result)
    _advance_pc(vm_state, instruction)
    return None


def _execute_comparison(vm_state, instruction, operands, index):
    if (
            _value_from(operands, "operator") != "=="
            or _value_from(operands, "numeric_type") != "int16"
            or _value_from(operands, "left") != "ACCU2"
            or _value_from(operands, "right") != "ACCU1"):
        return _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d unsupported comparison operands" % index,
            operator=_value_from(operands, "operator"),
        )

    ok, left_or_diagnostic = _integer_accumulator_value(
        vm_state, "accu2", index)
    if not ok:
        return left_or_diagnostic
    ok, right_or_diagnostic = _integer_accumulator_value(
        vm_state, "accu1", index)
    if not ok:
        return right_or_diagnostic

    _apply_integer_equality_status_bits(
        vm_state, left_or_diagnostic == right_or_diagnostic)
    _advance_pc(vm_state, instruction)
    return None


def _integer_accumulator_value(vm_state, register, index):
    value = vm_state.get(register, 0)
    if isinstance(value, bool) or not isinstance(value, int):
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d invalid %s: %r" % (index, register, value),
            register=register,
        )
    return True, value


def _advance_pc(vm_state, instruction):
    pc = vm_state.get("pc")
    length = _value_from(instruction, "instruction_length")
    if (
            isinstance(pc, bool)
            or not isinstance(pc, int)
            or isinstance(length, bool)
            or not isinstance(length, int)
            or length < 0):
        return
    vm_state["pc"] = pc + length


def _execute_direct_unconditional_fc_call(
        caller_block, vm_state, instruction, operands, index, memory_deltas,
        call_outcomes, registry, call_depth, pointer_any_references):
    if call_depth >= _MAX_FIXTURE_CALL_DEPTH:
        return _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d fixture call depth exceeded limit: %d"
            % (index, _MAX_FIXTURE_CALL_DEPTH),
            limit=_MAX_FIXTURE_CALL_DEPTH,
        )

    target_id = _direct_unconditional_fc_target(operands)
    call_kind = "unconditional"
    if target_id is None:
        target_id = _direct_parameterized_fc_target(operands)
        call_kind = "parameterized"
    if target_id is None:
        target_id = _direct_parameterized_fb_target(operands)
        call_kind = "parameterized_fb"
    multi_instance = None
    if target_id is None:
        target_id = _direct_unconditional_fb_target(operands)
        if target_id is not None:
            ok, multi_instance_or_diagnostic = _fixture_multi_instance(
                caller_block, instruction, index, target_id)
            if not ok:
                if multi_instance_or_diagnostic is not _MISSING:
                    return multi_instance_or_diagnostic
                target_id = None
            else:
                call_kind = "multi_instance_fb"
                multi_instance = multi_instance_or_diagnostic
    if target_id is None:
        return _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d unsupported call operands" % index,
            addressing=_value_from(operands, "addressing"),
            block_type=_value_from(operands, "block_type"),
            call_kind=_value_from(operands, "call_kind"),
        )

    callee = _call_target_block(caller_block, registry, target_id)
    if callee is None:
        return out_of_bounds_memory_runtime_diagnostic(
            index,
            "instruction %d missing direct FC call target: %r"
            % (index, target_id),
            operation="call",
            target_id=target_id,
        )

    callee_instructions = _executable_instructions(callee)
    if callee_instructions is _MISSING:
        return _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d call target has no executable metadata: %r"
            % (index, target_id),
            target_id=target_id,
        )

    if call_kind == "parameterized":
        return _execute_parameterized_fc_call(
            caller_block,
            callee,
            vm_state,
            instruction,
            index,
            target_id,
            callee_instructions,
            memory_deltas,
            call_outcomes,
            registry,
            call_depth,
            pointer_any_references,
        )
    if call_kind == "parameterized_fb":
        return _execute_parameterized_fb_call(
            caller_block,
            callee,
            vm_state,
            instruction,
            operands,
            index,
            target_id,
            callee_instructions,
            memory_deltas,
            call_outcomes,
            registry,
            call_depth,
            pointer_any_references,
        )
    if call_kind == "multi_instance_fb":
        return _execute_multi_instance_fb_call(
            callee,
            vm_state,
            instruction,
            index,
            target_id,
            callee_instructions,
            memory_deltas,
            call_outcomes,
            registry,
            call_depth,
            multi_instance,
            pointer_any_references,
        )

    callee_registry = _call_target_registry(callee)
    if callee_registry is None:
        callee_registry = registry
    saved_frame = _caller_visible_call_frame(vm_state)
    delta_start = len(memory_deltas)
    try:
        diagnostic = _execute_block_instructions(
            callee,
            vm_state,
            callee_instructions,
            memory_deltas,
            call_outcomes,
            callee_registry,
            call_depth + 1,
            pointer_any_references=pointer_any_references,
        )
    finally:
        _restore_caller_visible_call_frame(vm_state, saved_frame)
        _discard_local_l_deltas(memory_deltas, delta_start)
    if diagnostic is not None:
        return diagnostic

    _advance_pc(vm_state, instruction)
    call_outcomes.append({
        "block_id": target_id,
        "call_kind": "unconditional",
    })
    return None


def _executable_instructions(block):
    instructions = _value_from(block, "instructions", _MISSING)
    if instructions is _MISSING or instructions is None:
        return _MISSING
    if isinstance(instructions, (str, bytes, bytearray)):
        return _MISSING
    try:
        return tuple(instructions)
    except TypeError:
        return _MISSING


def _direct_unconditional_fc_target(operands):
    if (
            _value_from(operands, "call_kind") != "unconditional"
            or _value_from(operands, "block_type") != "FC"
            or _value_from(operands, "addressing") != "direct"):
        return None
    block_number = _value_from(operands, "block_number")
    if (
            isinstance(block_number, bool)
            or not isinstance(block_number, int)
            or block_number < 0):
        return None
    return ("FC", block_number)


def _direct_unconditional_fb_target(operands):
    if (
            _value_from(operands, "call_kind") != "unconditional"
            or _value_from(operands, "block_type") != "FB"
            or _value_from(operands, "addressing") != "direct"):
        return None
    block_number = _value_from(operands, "block_number")
    if (
            isinstance(block_number, bool)
            or not isinstance(block_number, int)
            or block_number < 0):
        return None
    return ("FB", block_number)


def _direct_parameterized_fc_target(operands):
    if (
            _value_from(operands, "call_kind") != "parameterized"
            or _value_from(operands, "block_type") != "FC"
            or _value_from(operands, "addressing") != "direct"):
        return None
    block_number = _value_from(operands, "block_number")
    if (
            isinstance(block_number, bool)
            or not isinstance(block_number, int)
            or block_number < 0):
        return None
    return ("FC", block_number)


def _direct_parameterized_fb_target(operands):
    if (
            _value_from(operands, "call_kind") != "parameterized"
            or _value_from(operands, "block_type") != "FB"
            or _value_from(operands, "instance_db_type") != "DB"
            or _value_from(operands, "addressing") != "direct"):
        return None
    block_number = _value_from(operands, "block_number")
    instance_db_number = _value_from(operands, "instance_db_number")
    if (
            isinstance(block_number, bool)
            or not isinstance(block_number, int)
            or block_number < 0
            or isinstance(instance_db_number, bool)
            or not isinstance(instance_db_number, int)
            or instance_db_number < 0):
        return None
    return ("FB", block_number)


def _execute_parameterized_fc_call(
        caller_block, callee, vm_state, instruction, index, target_id,
        callee_instructions, memory_deltas, call_outcomes, registry,
        call_depth, pointer_any_references):
    ok, formal_frame_or_diagnostic = _parameterized_fc_formal_frame(
        caller_block, vm_state, instruction, index)
    if not ok:
        return formal_frame_or_diagnostic
    formal_frame = formal_frame_or_diagnostic

    callee_registry = _call_target_registry(callee)
    if callee_registry is None:
        callee_registry = registry
    saved_frame = _caller_visible_call_frame(vm_state)
    delta_start = len(memory_deltas)
    try:
        diagnostic = _execute_block_instructions(
            callee,
            vm_state,
            callee_instructions,
            memory_deltas,
            call_outcomes,
            callee_registry,
            call_depth + 1,
            formal_frame=formal_frame,
            pointer_any_references=pointer_any_references,
        )
    finally:
        _restore_caller_visible_call_frame(vm_state, saved_frame)
        _discard_local_l_deltas(memory_deltas, delta_start)
    if diagnostic is not None:
        return diagnostic

    ok, delta_or_diagnostic = _copy_parameterized_fc_outputs(
        vm_state, formal_frame, index)
    if not ok:
        return delta_or_diagnostic
    memory_deltas.extend(delta_or_diagnostic)

    call_outcomes.append({
        "block_id": target_id,
        "call_kind": "parameterized",
        "formal_reads": dict(formal_frame["formal_reads"]),
    })
    _advance_pc(vm_state, instruction)
    return None


def _execute_parameterized_fb_call(
        caller_block, callee, vm_state, instruction, operands, index, target_id,
        callee_instructions, memory_deltas, call_outcomes, registry,
        call_depth, pointer_any_references):
    instance_db_number = _value_from(operands, "instance_db_number")
    ok, formal_frame_or_diagnostic = _parameterized_fb_formal_frame(
        caller_block,
        callee,
        vm_state,
        instruction,
        index,
        instance_db_number,
    )
    if not ok:
        return formal_frame_or_diagnostic
    formal_frame = formal_frame_or_diagnostic

    ok, diagnostic = _copy_parameterized_fb_inputs(
        vm_state, formal_frame, index)
    if not ok:
        return diagnostic

    saved_frame = _caller_visible_call_frame(vm_state)
    delta_start = len(memory_deltas)
    vm_state["db2"] = instance_db_number

    callee_registry = _call_target_registry(callee)
    if callee_registry is None:
        callee_registry = registry
    try:
        diagnostic = _execute_block_instructions(
            callee,
            vm_state,
            callee_instructions,
            memory_deltas,
            call_outcomes,
            callee_registry,
            call_depth + 1,
            formal_frame=formal_frame,
            pointer_any_references=pointer_any_references,
        )
    finally:
        _restore_caller_visible_call_frame(vm_state, saved_frame)
        _discard_local_l_deltas(memory_deltas, delta_start)
    if diagnostic is not None:
        return diagnostic

    ok, delta_or_diagnostic = _copy_parameterized_fb_outputs(
        vm_state, formal_frame, index)
    if not ok:
        return delta_or_diagnostic
    memory_deltas.extend(delta_or_diagnostic)

    call_outcomes.append({
        "block_id": target_id,
        "call_kind": "parameterized",
        "instance_db_number": instance_db_number,
        "formal_reads": dict(formal_frame["formal_reads"]),
    })
    _advance_pc(vm_state, instruction)
    return None


def _execute_multi_instance_fb_call(
        callee, vm_state, instruction, index, target_id, callee_instructions,
        memory_deltas, call_outcomes, registry, call_depth, multi_instance,
        pointer_any_references):
    ok, formal_frame_or_diagnostic = _multi_instance_fb_formal_frame(
        callee, vm_state, index, multi_instance)
    if not ok:
        return formal_frame_or_diagnostic
    formal_frame = formal_frame_or_diagnostic

    saved_frame = _caller_visible_call_frame(vm_state)
    delta_start = len(memory_deltas)
    vm_state["db2"] = formal_frame["instance_db_number"]
    vm_state["ar2"] = _byte_offset_to_pointer_value(
        formal_frame["absolute_ar2_base_offset"])

    callee_registry = _call_target_registry(callee)
    if callee_registry is None:
        callee_registry = registry
    try:
        diagnostic = _execute_block_instructions(
            callee,
            vm_state,
            callee_instructions,
            memory_deltas,
            call_outcomes,
            callee_registry,
            call_depth + 1,
            formal_frame=formal_frame,
            pointer_any_references=pointer_any_references,
        )
    finally:
        _restore_caller_visible_call_frame(vm_state, saved_frame)
        _discard_local_l_deltas(memory_deltas, delta_start)
    if diagnostic is not None:
        return diagnostic

    call_outcomes.append({
        "block_id": target_id,
        "call_kind": "multi_instance",
        "inherited_db2": formal_frame["instance_db_number"],
        "ar2_base_offset": formal_frame["ar2_base_offset"],
        "stat_reads": {
            name: tuple(values)
            for name, values in formal_frame["stat_reads"].items()
        },
    })
    _advance_pc(vm_state, instruction)
    return None


def _parameterized_fc_formal_frame(caller_block, vm_state, instruction, index):
    bindings = _fixture_parameter_bindings(caller_block, instruction)
    if bindings is _MISSING:
        return False, (
            "instruction %d missing fixture parameter bindings" % index
        )

    formal_frame = {
        "bindings": {},
        "defined": set(),
        "formal_reads": {},
        "values": {},
    }
    for binding in bindings:
        formal_name = _value_from(binding, "formal_name")
        direction = _value_from(binding, "direction")
        actual = _value_from(binding, "actual")
        if not isinstance(formal_name, str) or not formal_name:
            return False, (
                "instruction %d invalid FC parameter formal_name: %r"
                % (index, formal_name)
            )
        if formal_name in formal_frame["bindings"]:
            return False, (
                "instruction %d duplicate FC formal parameter binding: %s"
                % (index, formal_name)
            )
        if direction not in ("IN", "OUT", "IN_OUT"):
            return False, (
                "instruction %d invalid FC parameter direction: %r"
                % (index, direction)
            )
        if not isinstance(actual, Mapping):
            return False, (
                "instruction %d FC parameter actual must be a mapping"
                % index
            )
        formal_frame["bindings"][formal_name] = {
            "direction": direction,
            "actual": actual,
        }
        if direction in ("IN", "IN_OUT"):
            ok, value_or_diagnostic = _fixture_actual_m_byte_value(
                vm_state, actual, index, "load")
            if not ok:
                return False, value_or_diagnostic
            formal_frame["values"][formal_name] = value_or_diagnostic
            formal_frame["defined"].add(formal_name)

    return True, formal_frame


def _parameterized_fb_formal_frame(
        caller_block, callee, vm_state, instruction, index,
        instance_db_number):
    bindings = _fixture_parameter_bindings(caller_block, instruction)
    if bindings is _MISSING:
        return False, (
            "instruction %d missing fixture parameter bindings" % index
        )

    ok, instance_db_or_diagnostic = _fixture_instance_db_memory(
        vm_state, instance_db_number, index)
    if not ok:
        return False, instance_db_or_diagnostic

    ok, interface_or_diagnostic = _fb_byte_interface(callee, index)
    if not ok:
        return False, interface_or_diagnostic
    interface = interface_or_diagnostic

    formal_frame = {
        "kind": "parameterized_fb",
        "bindings": {},
        "formal_reads": {},
        "instance_db_memory": instance_db_or_diagnostic,
        "instance_db_number": instance_db_number,
        "interface": interface,
    }
    for binding in bindings:
        formal_name = _value_from(binding, "formal_name")
        binding_direction = _value_from(binding, "direction")
        actual = _value_from(binding, "actual")
        if not isinstance(formal_name, str) or not formal_name:
            return False, (
                "instruction %d invalid FB parameter formal_name: %r"
                % (index, formal_name)
            )
        if formal_name in formal_frame["bindings"]:
            return False, (
                "instruction %d duplicate FB formal parameter binding: %s"
                % (index, formal_name)
            )
        entry = interface.get(formal_name)
        if entry is None or entry["direction"] == "STAT":
            return False, (
                "instruction %d unknown FB formal parameter: %r"
                % (index, formal_name)
            )
        if binding_direction != entry["direction"]:
            return False, (
                "instruction %d FB parameter direction mismatch: %s"
                % (index, formal_name)
            )
        if not isinstance(actual, Mapping):
            return False, (
                "instruction %d FB parameter actual must be a mapping"
                % index
            )
        formal_frame["bindings"][formal_name] = {
            "actual": actual,
            "direction": entry["direction"],
            "instance_db_offset": entry["instance_db_offset"],
        }

    return True, formal_frame


def _fixture_multi_instance(caller_block, instruction, index, target_id):
    multi_instances = _value_from(caller_block, "fixture_multi_instances")
    if not isinstance(multi_instances, Mapping):
        return False, _MISSING

    block_id = _value_from(caller_block, "block_id")
    byte_offset = _value_from(instruction, "byte_offset")
    if (
            not isinstance(block_id, (tuple, list))
            or len(block_id) < 2
            or isinstance(byte_offset, bool)
            or not isinstance(byte_offset, int)):
        return False, _MISSING

    descriptor = multi_instances.get(
        (block_id[0], block_id[1], byte_offset), _MISSING)
    if descriptor is _MISSING:
        return False, _MISSING
    if not isinstance(descriptor, Mapping):
        return False, (
            "instruction %d invalid multi-instance fixture" % index
        )
    if _value_from(descriptor, "child_block_id") != target_id:
        return False, (
            "instruction %d multi-instance child mismatch: %r"
            % (index, target_id)
        )
    return True, descriptor


def _multi_instance_fb_formal_frame(callee, vm_state, index, multi_instance):
    instance_db_number = _value_from(multi_instance, "inherited_di")
    base_offset = _value_from(multi_instance, "base_offset")
    if (
            isinstance(instance_db_number, bool)
            or not isinstance(instance_db_number, int)
            or instance_db_number < 0):
        return False, (
            "instruction %d invalid multi-instance inherited DI: %r"
            % (index, instance_db_number)
        )
    if (
            isinstance(base_offset, bool)
            or not isinstance(base_offset, int)
            or base_offset < 0):
        return False, (
            "instruction %d invalid multi-instance base_offset: %r"
            % (index, base_offset)
        )

    ok, caller_ar2_base_or_diagnostic = _pointer_byte_offset(
        vm_state.get("ar2", 0), index, "AR2")
    if not ok:
        return False, caller_ar2_base_or_diagnostic
    absolute_base_offset = caller_ar2_base_or_diagnostic + base_offset

    ok, instance_db_or_diagnostic = _fixture_instance_db_memory(
        vm_state, instance_db_number, index)
    if not ok:
        return False, instance_db_or_diagnostic

    ok, interface_or_diagnostic = _fb_byte_interface(callee, index)
    if not ok:
        return False, interface_or_diagnostic
    interface = interface_or_diagnostic

    ok, layout_or_diagnostic = _multi_instance_byte_layout(
        multi_instance, index)
    if not ok:
        return False, layout_or_diagnostic
    layout = layout_or_diagnostic

    multi_interface = {}
    for formal_name, entry in interface.items():
        layout_entry = layout.get(formal_name)
        if layout_entry is None:
            return False, (
                "instruction %d missing multi-instance layout member: %s"
                % (index, formal_name)
            )
        multi_interface[formal_name] = {
            "direction": entry["direction"],
            "instance_db_offset": (
                absolute_base_offset + layout_entry["relative_offset"]),
            "width": entry["width"],
        }

    return True, {
        "kind": "multi_instance_fb",
        "bindings": {},
        "formal_reads": {},
        "stat_reads": {},
        "instance_db_memory": instance_db_or_diagnostic,
        "instance_db_number": instance_db_number,
        "interface": multi_interface,
        "ar2_base_offset": base_offset,
        "absolute_ar2_base_offset": absolute_base_offset,
    }


def _pointer_byte_offset(pointer, index, register_name):
    if pointer is _MISSING or pointer is None:
        return True, 0
    if isinstance(pointer, Mapping):
        byte_offset = pointer.get("byte_offset")
    elif hasattr(pointer, "byte_offset"):
        byte_offset = getattr(pointer, "byte_offset")
    elif hasattr(pointer, "getByteOffset"):
        byte_offset = pointer.getByteOffset()
    elif isinstance(pointer, int) and not isinstance(pointer, bool):
        byte_offset = pointer >> 3
    else:
        return False, (
            "instruction %d invalid %s pointer: %r"
            % (index, register_name, pointer)
        )
    if (
            isinstance(byte_offset, bool)
            or not isinstance(byte_offset, int)
            or byte_offset < 0):
        return False, (
            "instruction %d invalid %s byte_offset: %r"
            % (index, register_name, byte_offset)
        )
    return True, byte_offset


def _byte_offset_to_pointer_value(byte_offset):
    return byte_offset << 3


def _multi_instance_byte_layout(multi_instance, index):
    layout = _value_from(multi_instance, "layout")
    if not isinstance(layout, Mapping):
        return False, (
            "instruction %d invalid multi-instance layout" % index
        )

    normalized = {}
    for name, entry in layout.items():
        width = _value_from(entry, "width")
        relative_offset = _value_from(entry, "relative_offset")
        if (
                not isinstance(name, str)
                or not name
                or width != "byte"
                or isinstance(relative_offset, bool)
                or not isinstance(relative_offset, int)
                or relative_offset < 0):
            return False, (
                "instruction %d invalid multi-instance layout entry: %r"
                % (index, entry)
            )
        normalized[name] = {
            "relative_offset": relative_offset,
            "width": width,
        }
    return True, normalized


def _fixture_instance_db_memory(vm_state, instance_db_number, index):
    memory_areas = vm_state.get("memory_areas")
    if not isinstance(memory_areas, Mapping):
        return False, (
            "instruction %d FB call missing memory_areas mapping" % index
        )
    dbs = memory_areas.get("DB")
    if not isinstance(dbs, Mapping):
        return False, (
            "instruction %d FB call missing DB memory mapping" % index
        )
    if instance_db_number not in dbs:
        return False, (
            "instruction %d FB call references missing instance DB %s"
            % (index, instance_db_number)
        )
    memory = dbs[instance_db_number]
    if not isinstance(memory, bytearray):
        return False, (
            "instruction %d FB call requires mutable bytearray instance DB %s"
            % (index, instance_db_number)
        )
    return True, memory


def _fb_byte_interface(callee, index):
    entries = _value_from(callee, "interface", ())
    if isinstance(entries, (str, bytes, bytearray)):
        return False, "instruction %d FB interface metadata is invalid" % index
    interface = {}
    try:
        iterator = iter(entries)
    except TypeError:
        return False, "instruction %d FB interface metadata is invalid" % index

    for entry in iterator:
        name = _value_from(entry, "name")
        direction = _value_from(entry, "direction")
        width = _value_from(entry, "width")
        offset = _value_from(entry, "instance_db_offset")
        if (
                not isinstance(name, str)
                or not name
                or direction not in ("IN", "OUT", "IN_OUT", "STAT")
                or width != "byte"
                or isinstance(offset, bool)
                or not isinstance(offset, int)
                or offset < 0):
            return False, (
                "instruction %d invalid FB interface entry: %r"
                % (index, entry)
            )
        if name in interface:
            return False, (
                "instruction %d duplicate FB interface entry: %s"
                % (index, name)
            )
        interface[name] = {
            "direction": direction,
            "instance_db_offset": offset,
            "width": width,
        }
    return True, interface


def _copy_parameterized_fb_inputs(vm_state, formal_frame, index):
    for formal_name, binding in formal_frame["bindings"].items():
        if binding["direction"] not in ("IN", "IN_OUT"):
            continue
        ok, value_or_diagnostic = _fixture_actual_m_byte_value(
            vm_state, binding["actual"], index, "load")
        if not ok:
            return False, value_or_diagnostic
        ok, diagnostic = _set_fb_instance_db_byte(
            formal_frame,
            binding["instance_db_offset"],
            value_or_diagnostic,
            index,
            formal_name,
        )
        if not ok:
            return False, diagnostic
    return True, None


def _copy_parameterized_fb_outputs(vm_state, formal_frame, index):
    deltas = []
    for formal_name, binding in formal_frame["bindings"].items():
        if binding["direction"] not in ("OUT", "IN_OUT"):
            continue
        ok, value_or_diagnostic = _fb_instance_db_byte(
            formal_frame, binding["instance_db_offset"], index, formal_name)
        if not ok:
            return False, value_or_diagnostic
        ok, delta_or_diagnostic = _set_fixture_actual_m_byte_value(
            vm_state, binding["actual"], value_or_diagnostic, index)
        if not ok:
            return False, delta_or_diagnostic
        deltas.append(delta_or_diagnostic)
    return True, deltas


def _fixture_parameter_bindings(caller_block, instruction):
    parameter_bindings = _value_from(caller_block, "fixture_parameter_bindings")
    if not isinstance(parameter_bindings, Mapping):
        return _MISSING

    block_id = _value_from(caller_block, "block_id")
    byte_offset = _value_from(instruction, "byte_offset")
    if (
            not isinstance(block_id, (tuple, list))
            or isinstance(byte_offset, bool)
            or not isinstance(byte_offset, int)):
        return _MISSING

    bindings = parameter_bindings.get(tuple(block_id) + (byte_offset,), _MISSING)
    if bindings is _MISSING or isinstance(bindings, (str, bytes, bytearray)):
        return _MISSING
    try:
        return tuple(bindings)
    except TypeError:
        return _MISSING


def _execute_formal_byte_load_transfer(
        vm_state, instruction, operands, index, formal_frame):
    direction = _value_from(operands, "direction")
    if (
            formal_frame is None
            or _value_from(operands, "width") != "byte"
            or direction not in ("load", "transfer")):
        return False, _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d unsupported load/transfer operands" % index,
            direction=direction,
        )

    formal_name = _value_from(operands, "formal_name")
    if formal_name not in formal_frame["bindings"]:
        return False, (
            "instruction %d unknown FC formal parameter: %r"
            % (index, formal_name)
        )

    if direction == "load":
        if formal_name not in formal_frame["defined"]:
            formal_frame["formal_reads"][formal_name] = {
                "kind": "undefined",
            }
            return False, (
                "instruction %d undefined OUT formal read: %s"
                % (index, formal_name)
            )
        value = formal_frame["values"][formal_name]
        vm_state["accu1"] = value
        formal_frame["formal_reads"][formal_name] = value
        _advance_pc(vm_state, instruction)
        return True, None

    ok, value_or_diagnostic = _byte_transfer_value(
        vm_state, operands, index, "formal %s" % formal_name)
    if not ok:
        return False, value_or_diagnostic
    formal_frame["values"][formal_name] = value_or_diagnostic & 0xFF
    formal_frame["defined"].add(formal_name)
    _advance_pc(vm_state, instruction)
    return True, None


def _is_fb_instance_formal_access(operands, formal_frame):
    if (
            not isinstance(formal_frame, Mapping)
            or formal_frame.get("kind") not in (
                "parameterized_fb", "multi_instance_fb")):
        return False
    return _value_from(operands, "access") in ("formal_parameter", "stat")


def _execute_fb_instance_byte_load_transfer(
        vm_state, instruction, operands, index, formal_frame):
    direction = _value_from(operands, "direction")
    access = _value_from(operands, "access")
    if (
            _value_from(operands, "area") != "DI"
            or _value_from(operands, "width") != "byte"
            or direction not in ("load", "transfer")
            or access not in ("formal_parameter", "stat")):
        return False, _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d unsupported load/transfer operands" % index,
            access=access,
            direction=direction,
        )

    formal_name = _value_from(operands, "formal_name")
    entry = formal_frame["interface"].get(formal_name)
    if entry is None:
        return False, (
            "instruction %d unknown FB instance member: %r"
            % (index, formal_name)
        )
    if access == "stat" and entry["direction"] != "STAT":
        return False, (
            "instruction %d FB instance member is not STAT: %r"
            % (index, formal_name)
        )
    if access == "formal_parameter" and entry["direction"] == "STAT":
        return False, (
            "instruction %d FB instance member is not a formal: %r"
            % (index, formal_name)
        )

    byte_offset = entry["instance_db_offset"]
    if direction == "load":
        ok, value_or_diagnostic = _fb_instance_db_byte(
            formal_frame, byte_offset, index, formal_name)
        if not ok:
            return False, value_or_diagnostic
        vm_state["accu1"] = value_or_diagnostic
        formal_frame["formal_reads"][formal_name] = value_or_diagnostic
        if (
                formal_frame.get("kind") == "multi_instance_fb"
                and access == "stat"):
            formal_frame["stat_reads"].setdefault(
                formal_name, []).append(value_or_diagnostic)
        _advance_pc(vm_state, instruction)
        return True, None

    ok, value_or_diagnostic = _byte_transfer_value(
        vm_state, operands, index, "DI")
    if not ok:
        return False, value_or_diagnostic
    ok, diagnostic = _set_fb_instance_db_byte(
        formal_frame, byte_offset, value_or_diagnostic, index, formal_name)
    if not ok:
        return False, diagnostic
    _advance_pc(vm_state, instruction)
    return True, {
        "area": "DI",
        "db_number": formal_frame["instance_db_number"],
        "byte_offset": byte_offset,
        "value": value_or_diagnostic & 0xFF,
    }


def _fb_instance_db_byte(formal_frame, byte_offset, index, formal_name):
    memory = formal_frame["instance_db_memory"]
    if byte_offset >= len(memory):
        return False, _out_of_bounds_memory_diagnostic(
            index,
            "DI",
            byte_offset,
            "load",
            formal_frame["instance_db_number"],
        )
    return True, memory[byte_offset]


def _set_fb_instance_db_byte(
        formal_frame, byte_offset, value, index, formal_name):
    memory = formal_frame["instance_db_memory"]
    if byte_offset >= len(memory):
        return False, _out_of_bounds_memory_diagnostic(
            index,
            "DI",
            byte_offset,
            "transfer",
            formal_frame["instance_db_number"],
        )
    memory[byte_offset] = value & 0xFF
    return True, None


def _restore_vm_registers(vm_state, saved_registers):
    for name, value in saved_registers.items():
        if value is _MISSING:
            vm_state.pop(name, None)
        else:
            vm_state[name] = value


def _caller_visible_call_frame(vm_state):
    memory_areas = vm_state.get("memory_areas")
    local_memory = _MISSING
    if isinstance(memory_areas, Mapping) and "L" in memory_areas:
        local_memory = copy.deepcopy(memory_areas["L"])
    return {
        "registers": {
            "pc": vm_state.get("pc", _MISSING),
            "db1": vm_state.get("db1", _MISSING),
            "db2": vm_state.get("db2", _MISSING),
            "ar2": vm_state.get("ar2", _MISSING),
        },
        "local_memory": local_memory,
    }


def _restore_caller_visible_call_frame(vm_state, saved_frame):
    _restore_vm_registers(vm_state, saved_frame["registers"])
    memory_areas = vm_state.get("memory_areas")
    if saved_frame["local_memory"] is _MISSING:
        if isinstance(memory_areas, MutableMapping):
            memory_areas.pop("L", None)
        return

    if not isinstance(memory_areas, MutableMapping):
        memory_areas = _mutable_memory_areas(vm_state)
    memory_areas["L"] = copy.deepcopy(saved_frame["local_memory"])


def _discard_local_l_deltas(memory_deltas, start_index):
    if start_index >= len(memory_deltas):
        return
    kept = [
        delta
        for delta in memory_deltas[start_index:]
        if not (isinstance(delta, Mapping) and delta.get("area") == "L")
    ]
    del memory_deltas[start_index:]
    memory_deltas.extend(kept)


def _copy_parameterized_fc_outputs(vm_state, formal_frame, index):
    deltas = []
    for formal_name, binding in formal_frame["bindings"].items():
        direction = binding["direction"]
        if direction not in ("OUT", "IN_OUT"):
            continue
        if formal_name not in formal_frame["defined"]:
            continue
        ok, delta_or_diagnostic = _set_fixture_actual_m_byte_value(
            vm_state,
            binding["actual"],
            formal_frame["values"][formal_name],
            index,
        )
        if not ok:
            return False, delta_or_diagnostic
        deltas.append(delta_or_diagnostic)
    return True, deltas


def _fixture_actual_m_byte_value(vm_state, actual, index, direction):
    ok, memory_offset_or_diagnostic = _fixture_actual_m_byte_memory(
        vm_state, actual, index, direction)
    if not ok:
        return False, memory_offset_or_diagnostic
    memory, byte_offset = memory_offset_or_diagnostic
    return True, memory[byte_offset]


def _set_fixture_actual_m_byte_value(vm_state, actual, value, index):
    ok, memory_offset_or_diagnostic = _fixture_actual_m_byte_memory(
        vm_state, actual, index, "transfer")
    if not ok:
        return False, memory_offset_or_diagnostic
    memory, byte_offset = memory_offset_or_diagnostic
    value = value & 0xFF
    memory[byte_offset] = value
    return True, {
        "area": "M",
        "byte_offset": byte_offset,
        "value": value,
    }


def _fixture_actual_m_byte_memory(vm_state, actual, index, direction):
    area = _value_from(actual, "area")
    byte_offset = _value_from(actual, "byte_offset")
    if area != "M" or _value_from(actual, "width") != "byte":
        return False, (
            "instruction %d unsupported FC parameter actual" % index
        )
    if isinstance(byte_offset, bool) or not isinstance(byte_offset, int):
        return False, (
            "instruction %d M byte %s invalid byte_offset: %r"
            % (index, direction, byte_offset)
        )

    ok, routed = _routed_byte_memory(vm_state, {}, "M", index, direction)
    if not ok:
        return False, routed

    memory, _db_number, _db_register_update = routed
    if byte_offset < 0 or byte_offset >= len(memory):
        return False, _out_of_bounds_memory_diagnostic(
            index, "M", byte_offset, direction)
    return True, (memory, byte_offset)


def _has_caller_prepared_l_call_fixture(block, instructions):
    fixture_blocks = _value_from(block, "fixture_blocks")
    if not isinstance(fixture_blocks, Mapping):
        return False
    return any(
        _direct_fixture_fc_target(
            _value_from(instruction, "normalized_operands", {}) or {}
        ) is not None
        for instruction in instructions
        if _value_from(instruction, "instruction_family")
        == INSTRUCTION_FAMILY_CALL
    )


def _direct_fixture_fc_target(operands):
    target = _direct_unconditional_fc_target(operands)
    if target is not None:
        return target
    target = _direct_parameterized_fc_target(operands)
    if target is not None:
        return target
    return _direct_parameterized_fb_target(operands)


def _call_target_registry(block):
    fixture_blocks = _value_from(block, "fixture_blocks")
    if isinstance(fixture_blocks, Mapping):
        return fixture_blocks

    code_blocks = _value_from(block, "code_blocks")
    if isinstance(code_blocks, Mapping):
        return code_blocks

    program_load = _value_from(block, "program_load")
    code_blocks = _value_from(program_load, "code_blocks")
    if isinstance(code_blocks, Mapping):
        return code_blocks

    loaded_registry = _value_from(block, "loaded_registry")
    code_blocks = _value_from(loaded_registry, "code_blocks")
    if isinstance(code_blocks, Mapping):
        return code_blocks

    return None


def _call_target_block(caller_block, registry, target_id):
    local_registry = _call_target_registry(caller_block)
    if local_registry is not None and target_id in local_registry:
        return local_registry[target_id]
    if registry is not None and target_id in registry:
        return registry[target_id]
    return None


def _execution_failed(vm_state, diagnostic):
    return ExecutionResult(
        status="failed",
        final_vm_state=vm_state,
        memory_deltas=[],
        call_outcomes=[],
        diagnostics=[diagnostic],
        evidence_ref={"pointer_any_references": []},
    )


def _unsupported_runtime_diagnostic(index, instruction, message, **fields):
    fields.setdefault(
        "instruction_family",
        _value_from(instruction, "instruction_family"),
    )
    return unsupported_instruction_runtime_diagnostic(index, message, **fields)


def _oracle_mismatch_diagnostic(block, instructions, oracle_comparison):
    if oracle_comparison is None:
        oracle_comparison = _value_from(block, "oracle_comparison")
    if not isinstance(oracle_comparison, Mapping):
        return None

    matches = _value_from(oracle_comparison, "matches")
    mismatch = _value_from(oracle_comparison, "mismatch")
    status = _value_from(oracle_comparison, "status")
    if matches is not False and mismatch is not True and status != "mismatch":
        return None

    instruction_index = _value_from(oracle_comparison, "instruction_index")
    if (
            isinstance(instruction_index, bool)
            or not isinstance(instruction_index, int)
            or instruction_index < 0):
        instruction_index = max(len(instructions) - 1, 0)

    fields = {}
    for name in (
            "actual",
            "comparison_id",
            "expected",
            "field",
            "oracle_name",
    ):
        value = _value_from(oracle_comparison, name, _MISSING)
        if value is not _MISSING:
            fields[name] = value

    message = _value_from(
        oracle_comparison, "message", "oracle comparison mismatch")
    return execution_mismatch_runtime_diagnostic(
        instruction_index, message, **fields)


def _value_from(container, name, default=None):
    if isinstance(container, Mapping):
        return container.get(name, default)
    return getattr(container, name, default)


def _db_open_number(operands):
    db_number = _value_from(operands, "db_number")
    if db_number is None:
        db_number = _value_from(operands, "block_number")
    return db_number


def _db_open_register(operands):
    register = _value_from(operands, "db_register", "db1")
    if register is None:
        register = "db1"
    if isinstance(register, str):
        register = register.lower()
    if register in ("db1", "db2"):
        return register
    return None


def _apply_ob_local_start_information(vm_state, block):
    ob_number = _ob_block_number(block)
    if ob_number is None:
        return

    memory_areas = _mutable_memory_areas(vm_state)
    local_size = _valid_local_data_size(_value_from(block, "local_data_size", 0))
    required_size = max(local_size, 20)
    local_data = _local_bytearray(memory_areas.get("L"), required_size)
    local_data[:20] = _ob_start_info_record(ob_number)
    memory_areas["L"] = local_data


def _ob_block_number(block):
    block_id = _value_from(block, "block_id")
    if not isinstance(block_id, (tuple, list)) or len(block_id) < 2:
        return None

    block_type, block_number = block_id[0], block_id[1]
    if block_type != "OB":
        return None
    if isinstance(block_number, bool) or not isinstance(block_number, int):
        return None
    if block_number < 0:
        return None
    return block_number


def _mutable_memory_areas(vm_state):
    memory_areas = vm_state.get("memory_areas")
    if isinstance(memory_areas, MutableMapping):
        return memory_areas
    if isinstance(memory_areas, Mapping):
        memory_areas = dict(memory_areas)
    else:
        memory_areas = {}
    vm_state["memory_areas"] = memory_areas
    return memory_areas


def _valid_local_data_size(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def _local_bytearray(memory, required_size):
    if isinstance(memory, bytearray):
        local_data = memory
    else:
        try:
            local_data = bytearray(memory)
        except (TypeError, ValueError):
            local_data = bytearray()

    if len(local_data) < required_size:
        local_data.extend(b"\x00" * (required_size - len(local_data)))
    return local_data


def _ob_start_info_record(ob_number):
    if ob_number == 1:
        return bytearray((
            0x11, 0x03, 0x01, 0x01,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ))
    if ob_number == 35:
        return bytearray((
            0x11, 0x00, 0x0C, 0x23,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ))
    return bytearray((
        0x11, 0x00, 0x00, ob_number & 0xFF,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ))


def _normalize_vm_status_bits(vm_state):
    status_bits = dict(normalize_status_bits(vm_state.get("status_bits", {})))
    vm_state["status_bits"] = status_bits
    return status_bits


def _apply_lower_status_bits(vm_state, lower_status_bits):
    current_bits = dict(normalize_status_bits(vm_state.get("status_bits", {})))
    update_bits = normalize_status_bits(lower_status_bits)
    for bit in LOWER_STATUS_BITS:
        current_bits[bit] = update_bits[bit]
    for key, value in update_bits.items():
        if key not in LOWER_STATUS_BITS:
            current_bits[key] = value
    vm_state["status_bits"] = dict(normalize_status_bits(current_bits))
    return vm_state["status_bits"]


def _apply_int16_arithmetic_result_status_bits(vm_state, result):
    if isinstance(result, bool) or not isinstance(result, int):
        raise ValueError("invalid int16 arithmetic result: %r" % (result,))
    return _apply_lower_status_bits(
        vm_state,
        {
            STATUS_BIT_FC: True,
            STATUS_BIT_RLO: result != 0,
            STATUS_BIT_STA: result != 0,
            STATUS_BIT_OR: False,
            STATUS_BIT_OS: result < -32768 or result > 32767,
            STATUS_BIT_OV: result < -32768 or result > 32767,
            STATUS_BIT_CC0: result < 0,
            STATUS_BIT_CC1: result > 0,
            STATUS_BIT_BR: True,
        },
    )


def _apply_integer_equality_status_bits(vm_state, is_equal):
    if not isinstance(is_equal, bool):
        raise ValueError("invalid integer equality result: %r" % (is_equal,))
    return _apply_lower_status_bits(
        vm_state,
        {
            STATUS_BIT_FC: True,
            STATUS_BIT_RLO: is_equal,
            STATUS_BIT_STA: is_equal,
            STATUS_BIT_OR: False,
            STATUS_BIT_OS: False,
            STATUS_BIT_OV: False,
            STATUS_BIT_CC0: False,
            STATUS_BIT_CC1: False,
            STATUS_BIT_BR: True,
        },
    )


def _apply_timer_counter_status_bits(vm_state, value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("invalid timer/counter result: %r" % (value,))
    active = value != 0
    return _apply_lower_status_bits(
        vm_state,
        {
            STATUS_BIT_FC: True,
            STATUS_BIT_RLO: active,
            STATUS_BIT_STA: active,
            STATUS_BIT_OR: False,
            STATUS_BIT_OS: False,
            STATUS_BIT_OV: False,
            STATUS_BIT_CC0: False,
            STATUS_BIT_CC1: value > 0,
            STATUS_BIT_BR: True,
        },
    )


def _direct_timer_counter_kind(operands):
    if _value_from(operands, "area") is not None:
        return None
    kind = _value_from(operands, "kind")
    addressing = _value_from(operands, "addressing")
    if kind in ("timer", "counter") and addressing == "direct":
        return kind
    return None


def _execute_timer_counter(vm_state, instruction, operands, index):
    kind = _direct_timer_counter_kind(operands)
    if kind is None:
        return False, _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d unsupported timer/counter operands" % index,
            addressing=_value_from(operands, "addressing"),
            kind=_value_from(operands, "kind"),
        )

    ok, tc_index_or_diagnostic = _timer_counter_index(operands, index, kind)
    if not ok:
        return False, tc_index_or_diagnostic
    tc_index = tc_index_or_diagnostic

    ok, storage_or_diagnostic = _timer_counter_storage(
        vm_state, index, kind)
    if not ok:
        return False, storage_or_diagnostic
    storage = storage_or_diagnostic

    direction = _value_from(operands, "direction")
    operation = _value_from(operands, "operation")
    if direction == "load" and operation is None:
        ok, delta_or_diagnostic = _load_timer_counter_value(
            vm_state, storage, index, kind, tc_index)
    elif kind == "timer" and operation == "start_pulse" and direction is None:
        ok, delta_or_diagnostic = _start_pulse_timer(
            vm_state, storage, index, kind, tc_index)
    elif kind == "counter" and operation == "increment" and direction is None:
        ok, delta_or_diagnostic = _increment_counter(
            vm_state, storage, index, kind, tc_index)
    else:
        return False, unsupported_instruction_runtime_diagnostic(
            index,
            "instruction %d unsupported %s operation: %r"
            % (index, kind, operation if operation is not None else direction),
            kind=kind,
            operation=operation if operation is not None else direction,
        )
    if ok:
        _advance_pc(vm_state, instruction)
    return ok, delta_or_diagnostic


def _timer_counter_index(operands, instruction_index, kind):
    tc_index = _value_from(operands, "index")
    if tc_index is None:
        return False, (
            "instruction %d %s missing index" % (instruction_index, kind)
        )
    if (
            isinstance(tc_index, bool)
            or not isinstance(tc_index, int)
            or tc_index < 0):
        return False, (
            "instruction %d %s invalid index: %r"
            % (instruction_index, kind, tc_index)
        )
    return True, tc_index


def _timer_counter_storage(vm_state, instruction_index, kind):
    state_key = "timers" if kind == "timer" else "counters"
    area = "T" if kind == "timer" else "C"
    if state_key in vm_state:
        return True, vm_state[state_key]

    memory_areas = vm_state.get("memory_areas")
    if isinstance(memory_areas, Mapping) and area in memory_areas:
        return True, memory_areas[area]

    return False, (
        "instruction %d %s missing %s storage"
        % (instruction_index, kind, state_key)
    )


def _load_timer_counter_value(
        vm_state, storage, instruction_index, kind, tc_index):
    ok, value_or_diagnostic = _timer_counter_value(
        storage, instruction_index, kind, tc_index, "load")
    if not ok:
        return False, value_or_diagnostic
    vm_state["accu1"] = value_or_diagnostic
    return True, None


def _start_pulse_timer(vm_state, storage, instruction_index, kind, tc_index):
    ok, source_or_diagnostic = _timer_counter_source_value(
        vm_state, instruction_index, kind)
    if not ok:
        return False, source_or_diagnostic
    new_value = source_or_diagnostic
    ok, diagnostic = _set_timer_counter_value(
        storage, instruction_index, kind, tc_index, new_value,
        "start_pulse")
    if not ok:
        return False, diagnostic
    _apply_timer_counter_status_bits(vm_state, new_value)
    return True, {
        "area": "T",
        "kind": kind,
        "index": tc_index,
        "operation": "start_pulse",
        "value": new_value,
    }


def _increment_counter(vm_state, storage, instruction_index, kind, tc_index):
    ok, value_or_diagnostic = _timer_counter_value(
        storage, instruction_index, kind, tc_index, "increment")
    if not ok:
        return False, value_or_diagnostic
    new_value = value_or_diagnostic + 1
    ok, diagnostic = _set_timer_counter_value(
        storage, instruction_index, kind, tc_index, new_value, "increment")
    if not ok:
        return False, diagnostic
    _apply_timer_counter_status_bits(vm_state, new_value)
    return True, {
        "area": "C",
        "kind": kind,
        "index": tc_index,
        "operation": "increment",
        "value": new_value,
    }


def _timer_counter_source_value(vm_state, instruction_index, kind):
    value = vm_state.get("accu1", 0)
    if isinstance(value, bool) or not isinstance(value, int):
        return False, (
            "instruction %d %s invalid accu1: %r"
            % (instruction_index, kind, value)
        )
    return True, value


def _timer_counter_value(
        storage, instruction_index, kind, tc_index, operation):
    ok, entry_or_diagnostic = _timer_counter_entry(
        storage, instruction_index, kind, tc_index, operation)
    if not ok:
        return False, entry_or_diagnostic
    return _timer_counter_entry_value(
        entry_or_diagnostic, instruction_index, kind, tc_index, operation)


def _timer_counter_entry(
        storage, instruction_index, kind, tc_index, operation):
    if isinstance(storage, Mapping):
        if tc_index not in storage:
            return False, (
                "instruction %d %s %s references missing index: %r"
                % (instruction_index, kind, operation, tc_index)
            )
        return True, storage[tc_index]

    if isinstance(storage, (bytearray, list, tuple)):
        if tc_index >= len(storage):
            return False, _out_of_bounds_timer_counter_diagnostic(
                instruction_index, kind, tc_index, operation)
        return True, storage[tc_index]

    return False, (
        "instruction %d %s %s requires mapping or sequence storage"
        % (instruction_index, kind, operation)
    )


def _timer_counter_entry_value(
        entry, instruction_index, kind, tc_index, operation):
    value = entry
    if isinstance(entry, Mapping):
        if "value" in entry:
            value = entry["value"]
        elif "current_value" in entry:
            value = entry["current_value"]
        else:
            return False, (
                "instruction %d %s %s index %r missing value"
                % (instruction_index, kind, operation, tc_index)
            )

    if isinstance(value, bool) or not isinstance(value, int):
        return False, (
            "instruction %d %s %s index %r invalid value: %r"
            % (instruction_index, kind, operation, tc_index, value)
        )
    return True, value


def _set_timer_counter_value(
        storage, instruction_index, kind, tc_index, value, operation):
    ok, entry_or_diagnostic = _timer_counter_entry(
        storage, instruction_index, kind, tc_index, operation)
    if not ok:
        return False, entry_or_diagnostic

    if isinstance(storage, MutableMapping):
        entry = entry_or_diagnostic
        if isinstance(entry, MutableMapping):
            entry["value"] = value
            if kind == "timer" and operation == "start_pulse":
                entry["running"] = value != 0
        else:
            storage[tc_index] = value
        return True, None

    if isinstance(storage, bytearray):
        if value < 0 or value > 0xFF:
            return False, (
                "instruction %d %s %s index %r bytearray value out of range: %r"
                % (instruction_index, kind, operation, tc_index, value)
            )
        storage[tc_index] = value
        return True, None

    if isinstance(storage, list):
        entry = entry_or_diagnostic
        if isinstance(entry, MutableMapping):
            entry["value"] = value
            if kind == "timer" and operation == "start_pulse":
                entry["running"] = value != 0
        else:
            storage[tc_index] = value
        return True, None

    return False, (
        "instruction %d %s %s requires mutable storage"
        % (instruction_index, kind, operation)
    )


def _out_of_bounds_timer_counter_diagnostic(
        instruction_index, kind, tc_index, operation):
    area = "T" if kind == "timer" else "C"
    return out_of_bounds_memory_runtime_diagnostic(
        instruction_index,
        "instruction %d %s %s index out of range: %s"
        % (instruction_index, kind, operation, tc_index),
        area=area,
        index=tc_index,
        operation=operation,
    )


def _execute_byte_load_transfer(vm_state, instruction, operands, index):
    area = _byte_memory_area(operands)
    direction = _value_from(operands, "direction")
    if (
            area is None
            or _value_from(operands, "width") != "byte"
            or direction not in ("load", "transfer")):
        return False, _unsupported_runtime_diagnostic(
            index,
            instruction,
            "instruction %d unsupported load/transfer operands" % index,
            area=area,
            direction=direction,
        )

    resolved_operands = operands
    ar_relative = _value_from(operands, "addressing") == "ar_relative"
    ar_register = _value_from(operands, "register")
    if ar_relative:
        ok, resolved_or_diagnostic = _resolve_ar_relative_byte_operands(
            vm_state, operands, index)
        if not ok:
            return False, resolved_or_diagnostic
        resolved_operands = resolved_or_diagnostic
        area = resolved_operands["area"]

    byte_offset = _value_from(operands, "byte_offset")
    if ar_relative:
        byte_offset = resolved_operands["byte_offset"]
    if byte_offset is None:
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d %s byte %s missing byte_offset"
            % (index, area, direction),
            area=area,
            operation=direction,
        )
    if not isinstance(byte_offset, int):
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d %s byte %s invalid byte_offset: %r"
            % (index, area, direction, byte_offset),
            area=area,
            byte_offset=byte_offset,
            operation=direction,
        )

    ok, routed = _routed_byte_memory(
        vm_state, resolved_operands, area, index, direction)
    if not ok:
        return False, routed

    memory, db_number, db_register_update = routed
    if ar_relative:
        db_register_update = None
    if byte_offset < 0 or byte_offset >= len(memory):
        return False, _out_of_bounds_memory_diagnostic(
            index, area, byte_offset, direction, db_number)

    if direction == "load":
        value = memory[byte_offset]
        _commit_db_register_update(vm_state, db_register_update)
        vm_state["accu1"] = value
        _advance_pc(vm_state, instruction)
        return True, None

    ok, value_or_diagnostic = _byte_transfer_value(vm_state, operands, index, area)
    if not ok:
        return False, value_or_diagnostic

    value = value_or_diagnostic & 0xFF
    memory[byte_offset] = value
    _commit_db_register_update(vm_state, db_register_update)
    delta = {
        "area": area,
        "byte_offset": byte_offset,
        "value": value,
    }
    if db_number is not None:
        delta["db_number"] = db_number
    if ar_relative:
        delta["addressing"] = "ar_relative"
        delta["register"] = ar_register
    _advance_pc(vm_state, instruction)
    return True, delta


def _resolve_ar_relative_byte_operands(vm_state, operands, index):
    address_registers = {
        "AR1": vm_state.get("ar1"),
        "AR2": vm_state.get("ar2"),
    }
    try:
        pointer = resolve_ar_relative_operand(operands, address_registers)
    except ValueError as exc:
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d malformed AR-relative pointer: %s" % (index, exc),
            operation="ar_relative",
            register=_value_from(operands, "register"),
        )

    if pointer.bit_offset != 0:
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d byte access requires pointer bit_offset 0" % index,
            bit_offset=pointer.bit_offset,
            operation="ar_relative",
            register=_value_from(operands, "register"),
        )

    resolved = dict(operands)
    resolved["area"] = pointer.area
    resolved["byte_offset"] = pointer.byte_offset
    resolved["bit_offset"] = pointer.bit_offset
    if pointer.db_number is not None:
        resolved.update({
            "addressing": "direct-qualified",
            "db_number": pointer.db_number,
            "db_qualified": True,
        })
    return True, resolved


def _byte_memory_area(operands):
    area = _value_from(operands, "area")
    if area is None:
        kind = _value_from(operands, "kind")
        if kind == "timer":
            return "T"
        if kind == "counter":
            return "C"
    return area


def _routed_byte_memory(vm_state, operands, area, index, direction):
    memory_areas = vm_state.get("memory_areas")
    if not isinstance(memory_areas, Mapping):
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d %s byte %s missing memory_areas mapping"
            % (index, area, direction),
            area=area,
            operation=direction,
        )

    if area in _BYTEARRAY_MEMORY_AREAS:
        memory = memory_areas.get(area)
        if not isinstance(memory, bytearray):
            return False, out_of_bounds_memory_runtime_diagnostic(
                index,
                "instruction %d %s byte %s requires mutable bytearray area"
                % (index, area, direction),
                area=area,
                operation=direction,
            )
        return True, (memory, None, None)

    register = _DB_MEMORY_AREA_REGISTERS.get(area)
    if register is None:
        return False, unsupported_instruction_runtime_diagnostic(
            index,
            "instruction %d unsupported load/transfer operands" % index,
            area=area,
            operation=direction,
        )

    ok, db_number_or_diagnostic = _direct_db_qualified_number(
        operands, area, index, direction)
    if not ok:
        return False, db_number_or_diagnostic

    db_number = db_number_or_diagnostic
    db_register_update = None
    if db_number is not None:
        db_register_update = (register, db_number)
    else:
        db_number = vm_state.get(register)
    if db_number is None:
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d %s byte %s without active %s"
            % (index, area, direction, register),
            area=area,
            operation=direction,
            register=register,
        )

    dbs = memory_areas.get("DB")
    if not isinstance(dbs, Mapping):
        return False, out_of_bounds_memory_runtime_diagnostic(
            index,
            "instruction %d %s byte %s missing DB memory mapping"
            % (index, area, direction),
            area=area,
            db_number=db_number,
            operation=direction,
        )

    if db_number not in dbs:
        return False, out_of_bounds_memory_runtime_diagnostic(
            index,
            "instruction %d %s byte %s references unopened memory DB %s"
            % (index, area, direction, db_number),
            area=area,
            db_number=db_number,
            operation=direction,
        )

    memory = dbs[db_number]
    if not isinstance(memory, bytearray):
        return False, out_of_bounds_memory_runtime_diagnostic(
            index,
            "instruction %d %s byte %s requires mutable bytearray DB %s"
            % (index, area, direction, db_number),
            area=area,
            db_number=db_number,
            operation=direction,
        )

    return True, (memory, db_number, db_register_update)


def _commit_db_register_update(vm_state, db_register_update):
    if db_register_update is None:
        return
    register, db_number = db_register_update
    vm_state[register] = db_number


def _direct_db_qualified_number(operands, area, index, direction):
    if (
            area != "DB"
            or _value_from(operands, "db_qualified") is not True
            or _value_from(operands, "addressing") != "direct-qualified"):
        return True, None

    db_number = _value_from(operands, "db_number")
    if db_number is None:
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d %s byte %s missing db_number"
            % (index, area, direction),
            area=area,
            operation=direction,
        )
    if not isinstance(db_number, int) or isinstance(db_number, bool):
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d %s byte %s invalid db_number: %r"
            % (index, area, direction, db_number),
            area=area,
            db_number=db_number,
            operation=direction,
        )
    if db_number < 0:
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d %s byte %s invalid db_number: %r"
            % (index, area, direction, db_number),
            area=area,
            db_number=db_number,
            operation=direction,
        )
    return True, db_number


def _byte_transfer_value(vm_state, operands, index, area):
    source = _value_from(operands, "source", "accu1")
    if source in (None, "accu1"):
        value = vm_state.get("accu1", 0)
        source_name = "accu1"
    elif source == "immediate":
        value = _value_from(operands, "value")
        source_name = "immediate value"
    else:
        return False, unsupported_instruction_runtime_diagnostic(
            index,
            "instruction %d %s byte transfer unsupported source: %r"
            % (index, area, source),
            area=area,
            source=source,
        )

    if not isinstance(value, int):
        return False, malformed_pointer_runtime_diagnostic(
            index,
            "instruction %d %s byte transfer invalid %s: %r"
            % (index, area, source_name, value),
            area=area,
            source=source_name,
        )

    return True, value


def _out_of_bounds_memory_diagnostic(
        index, area, byte_offset, direction, db_number=None, length=None):
    return out_of_bounds_memory_runtime_diagnostic(
        index,
        "instruction %d %s byte %s byte_offset out of range: %s"
        % (index, area, direction, byte_offset),
        area=area,
        byte_offset=byte_offset,
        db_number=db_number,
        length=length,
        operation=direction,
    )


def _validated_frame(frame):
    if isinstance(frame, BlockFrameValidation):
        validation = frame
    else:
        validation = parse_block_frame(frame)
    if validation.status != BLOCK_FRAME_VALIDATION_VALIDATED:
        raise ValueError(
            "block frame must be validated before decode/load: %s"
            % validation.status
        )
    return validation


def _frame_block_type(validation):
    try:
        return BlockType(validation.block_type)
    except (TypeError, ValueError):
        raise ValueError(
            "validated block frame has unsupported block type: %r"
            % (validation.block_type,)
        )


def _frame_body_bytes(validation):
    if validation.body_ref is None:
        return b""
    if isinstance(validation.body_ref, bytes):
        return validation.body_ref
    if isinstance(validation.body_ref, bytearray):
        return bytes(validation.body_ref)
    if isinstance(validation.body_ref, memoryview):
        return validation.body_ref.tobytes()
    return bytes(validation.body_ref)


def _decode_result(block_id, insn, diagnostic=None):
    return InstructionFrameReport(
        block_id=block_id,
        byte_offset=insn.offset,
        instruction_length=max(len(insn.raw), 1),
        diagnostic=diagnostic,
        decode_status=(
            DECODE_STATUS_UNSUPPORTED_ENCODING
            if diagnostic == DIAG_UNSUPPORTED_INSTRUCTION_ENCODING
            else DECODE_STATUS_MALFORMED_OPERAND
            if diagnostic is not None
            else DECODE_STATUS_DECODED
        ),
    )


def _decode_report_is_loadable(report):
    return (
        not report.unsupported_encodings
        and not report.diagnostics
        and all(
            instruction.decode_status == DECODE_STATUS_DECODED
            for instruction in report.instructions
        )
    )


def _is_unsupported_encoding(comment):
    if not comment:
        return False
    lowered = comment.lower()
    return "unknown opcode" in lowered or "unsupported" in lowered


def _diagnostic_category(comment):
    if not comment:
        return None
    if _is_unsupported_encoding(comment):
        return DIAG_UNSUPPORTED_INSTRUCTION_ENCODING
    return DECODE_STATUS_MALFORMED_OPERAND


def _record_decode_diagnostic(diagnostic, diagnostics, unsupported_encodings):
    if diagnostic == DIAG_UNSUPPORTED_INSTRUCTION_ENCODING:
        unsupported_encodings.append(diagnostic)
    elif diagnostic is not None:
        diagnostics.append(diagnostic)


def _instruction_frame_diagnostics(insns, body_length):
    frame_diagnostics = {}
    coverage_diagnostics = []
    cursor = 0

    for index, insn in enumerate(insns):
        diagnostic = _instruction_frame_diagnostic(
            insn, body_length, cursor)
        if diagnostic is not None:
            frame_diagnostics[index] = diagnostic

        raw_length = len(insn.raw)
        if raw_length > 0 and 0 <= insn.offset <= body_length:
            cursor = max(cursor, min(body_length, insn.offset + raw_length))

    if cursor != body_length:
        coverage_diagnostics.append(DECODE_STATUS_MALFORMED_OPERAND)

    return frame_diagnostics, coverage_diagnostics


def _instruction_frame_diagnostic(insn, body_length, expected_offset):
    raw_length = len(insn.raw)
    if (
            insn.offset < 0
            or insn.offset != expected_offset
            or raw_length <= 0
            or insn.offset + raw_length > body_length):
        return DECODE_STATUS_MALFORMED_OPERAND
    if raw_length not in _VALID_MC7_INSTRUCTION_LENGTHS:
        return DECODE_STATUS_MALFORMED_OPERAND
    return None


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
    mc7_bytes = body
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
                             replacing_block_number=None,
                             validate_semantics=True,
                             defer_unresolved_call_targets=False):
    parser = AwlParser()
    parser.parseData(awl_text.encode(AwlSource.ENCODING))
    parse_tree = parser.getParseTree()
    deferred_targets = set()
    deferred_call_dbs = set()
    deferred_missing_instance_fbs = set()
    while True:
        sim = AwlSim()
        sim.reset()
        if validation_cpu is not None:
            _seed_shadow_cpu(
                sim.getCPU(), validation_cpu,
                replacing_block_type, replacing_block_number)
        validation_parse_tree = parse_tree
        validation_awl_text = awl_text
        if (deferred_targets or deferred_call_dbs
                or deferred_missing_instance_fbs):
            validation_awl_text = _deferred_call_targets_elided_awl(
                awl_text, deferred_targets, deferred_call_dbs,
                deferred_missing_instance_fbs)
            validation_parse_tree = _parse_awl_text(validation_awl_text)
        try:
            sim.load(validation_parse_tree, rebuild=validate_semantics)
            break
        except Exception as exc:
            target = _deferable_call_target_from_error(exc)
            instance_db = _deferable_call_instance_db_from_error(exc)
            missing_instance_fb = (
                _deferable_missing_instance_fb_from_error(exc))
            if (not validate_semantics
                    or not defer_unresolved_call_targets
                    or (target is None and instance_db is None
                        and missing_instance_fb is None)):
                raise
            if target is not None:
                if target in deferred_targets:
                    raise
                deferred_targets.add(target)
            if instance_db is not None:
                if instance_db in deferred_call_dbs:
                    raise
                deferred_call_dbs.add(instance_db)
            if missing_instance_fb is not None:
                if missing_instance_fb in deferred_missing_instance_fbs:
                    raise
                deferred_missing_instance_fbs.add(missing_instance_fb)
    return parse_tree


def _parse_awl_text(awl_text):
    parser = AwlParser()
    parser.parseData(awl_text.encode(AwlSource.ENCODING))
    return parser.getParseTree()


def _deferred_call_targets_elided_awl(
        awl_text, targets, instance_db_numbers=None,
        missing_instance_fb_numbers=None):
    instance_db_numbers = instance_db_numbers or frozenset()
    missing_instance_fb_numbers = (
        missing_instance_fb_numbers or frozenset())
    lines = []
    for line in awl_text.splitlines(True):
        content = line.rstrip("\r\n")
        ending = line[len(content):]
        match = _CALL_LINE_RE.match(content)
        if match is not None:
            indent, block_type_name, block_number_text = match.groups()
            block_type = {
                "FC": BlockType.FC,
                "FB": BlockType.FB,
                "SFC": BlockType.SFC,
                "SFB": BlockType.SFB,
            }[block_type_name]
            if (block_type, int(block_number_text)) in targets:
                line = indent + "NOP 0" + ending
            else:
                instance_match = _CALL_INSTANCE_DB_LINE_RE.match(content)
                if (instance_match is not None
                        and int(instance_match.group(1))
                        in instance_db_numbers):
                    line = indent + "NOP 0" + ending
                else:
                    missing_instance_match = (
                        _CALL_FB_WITHOUT_INSTANCE_DB_LINE_RE.match(content))
                    if (missing_instance_match is not None
                            and int(missing_instance_match.group(1))
                            in missing_instance_fb_numbers):
                        line = indent + "NOP 0" + ending
        lines.append(line)
    return "".join(lines)


def _deferable_call_target_from_error(exc):
    match = _DEFERABLE_CALL_TARGET_RE.search(str(exc))
    if match is None:
        return None
    block_type_name, block_number_text = match.groups()
    block_type = {
        "FC": BlockType.FC,
        "FB": BlockType.FB,
        "SFC": BlockType.SFC,
        "SFB": BlockType.SFB,
    }[block_type_name]
    return block_type, int(block_number_text)


def _deferable_call_instance_db_from_error(exc):
    match = _DEFERABLE_CALL_INSTANCE_DB_RE.search(str(exc))
    if match is None:
        return None
    return int(match.group(1))


def _deferable_missing_instance_fb_from_error(exc):
    message = str(exc)
    if "Missing DB in function block call" not in message:
        return None
    match = _MISSING_INSTANCE_DB_CALL_RE.search(message)
    if match is None:
        return None
    return int(match.group(1))


def _deferred_call_targets_parse_tree(targets):
    awl_parts = []
    for block_type, block_number in sorted(
            targets, key=lambda item: (int(item[0]), item[1])):
        if block_type == BlockType.FC:
            awl_parts.append(
                "FUNCTION FC %d : VOID\r\n"
                "BEGIN\r\n"
                "    NOP 0\r\n"
                "END_FUNCTION\r\n" % block_number)
        elif block_type == BlockType.FB:
            awl_parts.append(
                "FUNCTION_BLOCK FB %d\r\n"
                "BEGIN\r\n"
                "    NOP 0\r\n"
                "END_FUNCTION_BLOCK\r\n" % block_number)
    parser = AwlParser()
    parser.parseData("".join(awl_parts).encode(AwlSource.ENCODING))
    return parser.getParseTree()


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
