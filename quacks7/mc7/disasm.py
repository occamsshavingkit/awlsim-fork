# -*- coding: utf-8 -*-
"""
MC7 bytecode disassembler for S7-300/400.

Decodes raw MC7 bytes from ParsedBlock.body.raw into a list of
DisassembledInsn objects, each carrying the AWL/STL mnemonic, operand
text, and byte offset within the block.

Opcode encoding reference:
  - Siemens S7-400 Instruction List (6ES7498-8AA05-8BN0)
  - rz-libmc7 / simatic.c (rizinorg)
  - Naumenko MC7 opcode gist
  - awlsim instruction set (awlsim/core/instructions/)

MC7 format: big-endian, variable-length (2/4/6 bytes).
First byte = opcode class.  Operand encoding varies by class.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from quacks7.mc7.model import (
    DECODE_STATUS_DECODED,
    DECODE_STATUS_MALFORMED_OPERAND,
    DECODE_STATUS_OUT_OF_SCOPE,
    DECODE_STATUS_UNSUPPORTED_ENCODING,
    INSTRUCTION_FAMILY_ARITHMETIC,
    INSTRUCTION_FAMILY_ACCUMULATOR,
    INSTRUCTION_FAMILY_BIT_LOGIC,
    INSTRUCTION_FAMILY_BOOLEAN_NESTING,
    INSTRUCTION_FAMILY_BRANCHING,
    INSTRUCTION_FAMILY_CALL,
    INSTRUCTION_FAMILY_COMPARISON,
    INSTRUCTION_FAMILY_DB_OPEN,
    INSTRUCTION_FAMILY_LOAD_TRANSFER,
    INSTRUCTION_FAMILY_NO_OP,
    INSTRUCTION_FAMILY_POINTER,
    INSTRUCTION_FAMILY_SET_RESET_ASSIGN,
    INSTRUCTION_FAMILY_WORD_LOGIC,
    OPERAND_CLASS_BLOCK,
    OPERAND_CLASS_BRANCH_TARGET,
    OPERAND_CLASS_COUNTER,
    OPERAND_CLASS_IMMEDIATE,
    OPERAND_CLASS_MEMORY,
    OPERAND_CLASS_NONE,
    OPERAND_CLASS_POINTER,
    OPERAND_CLASS_TIMER,
    STATE_EFFECT_ACCUMULATOR,
    STATE_EFFECT_ADDRESS_REGISTER,
    STATE_EFFECT_CALL_STACK,
    STATE_EFFECT_DIAGNOSTIC,
    STATE_EFFECT_DB_REGISTER,
    STATE_EFFECT_MEMORY,
    STATE_EFFECT_PC,
    STATE_EFFECT_STATUS_WORD,
    STATE_EFFECT_TIMER_COUNTER,
    InstructionDecodeResult,
)
from quacks7.mc7.reject_log import (
    DIAG_BOUNDARY_CLASSIFICATION,
    DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
)


class DisassembledInsn:
    """One disassembled MC7 instruction."""
    __slots__ = ("offset", "raw", "mnemonic", "operand", "comment")

    def __init__(self, offset: int, raw: bytes, mnemonic: str,
                 operand: str = "", comment: str = ""):
        self.offset = offset
        self.raw = raw
        self.mnemonic = mnemonic
        self.operand = operand
        self.comment = comment

    def to_awl(self) -> str:
        """Format as AWL source line (German mnemonics)."""
        if self.operand:
            return f"\t{self.mnemonic}\t{self.operand}"
        return f"\t{self.mnemonic}"

    def __repr__(self) -> str:
        raw_hex = " ".join(f"{b:02X}" for b in self.raw)
        return f"[{self.offset:04X}] {raw_hex:20s} {self.mnemonic} {self.operand}"


# ---------------------------------------------------------------------------
# Area codes -- bits [6:4] of the operand byte encode the memory area
# ---------------------------------------------------------------------------

AREA_CODES = {
    0x00: ("PE", "PEB", "PEW", "PED"),   # Peripheral input (default)
    0x01: ("E",  "EB",  "EW",  "ED"),    # Input (Eingang)
    0x02: ("A",  "AB",  "AW",  "AD"),    # Output (Ausgang)
    0x03: ("M",  "MB",  "MW",  "MD"),    # Merker (flags)
    0x04: ("DBX","DBB", "DBW", "DBD"),   # Data block
    0x05: ("DIX","DIB", "DIW", "DID"),   # Instance data block
    0x06: ("L",  "LB",  "LW",  "LD"),    # Local data
    0x07: ("V",  "VB",  "VW",  "VD"),    # V-area (global data, rare)
}


# Write mnemonics -- periphery output uses PA* instead of PE*
_WRITE_MNEMONICS = frozenset({"=", "S", "R", "T"})


def _area_bit(area_code: int, byte_addr: int, bit: int, mnem: str = "") -> str:
    """Format a bit address like 'M 10.3' or 'E 0.0'.
    For periphery (area 0x00), use process-image E/A bit syntax because
    awlsim only accepts PE/PA for byte/word/dword peripheral operands."""
    if area_code == 0x00:
        prefix = "A" if mnem in _WRITE_MNEMONICS else "E"
        return f"{prefix} {byte_addr}.{bit}"
    names = AREA_CODES.get(area_code)
    if not names:
        return f"?AREA{area_code} {byte_addr}.{bit}"
    return f"{names[0]} {byte_addr}.{bit}"


def _area_byte(area_code: int, byte_addr: int, mnem: str = "") -> str:
    if area_code == 0x00:
        return f"{'PAB' if mnem in _WRITE_MNEMONICS else 'PEB'} {byte_addr}"
    names = AREA_CODES.get(area_code)
    if not names:
        return f"?AREA{area_code}B {byte_addr}"
    return f"{names[1]} {byte_addr}"


def _area_word(area_code: int, byte_addr: int, mnem: str = "") -> str:
    if area_code == 0x00:
        return f"{'PAW' if mnem in _WRITE_MNEMONICS else 'PEW'} {byte_addr}"
    names = AREA_CODES.get(area_code)
    if not names:
        return f"?AREA{area_code}W {byte_addr}"
    return f"{names[2]} {byte_addr}"


def _area_dword(area_code: int, byte_addr: int, mnem: str = "") -> str:
    if area_code == 0x00:
        return f"{'PAD' if mnem in _WRITE_MNEMONICS else 'PED'} {byte_addr}"
    names = AREA_CODES.get(area_code)
    if not names:
        return f"?AREA{area_code}D {byte_addr}"
    return f"{names[3]} {byte_addr}"


# ---------------------------------------------------------------------------
# Bit-logic first-byte ranges  (0x80..0xFF encode bit ops on M/I/Q)
# ---------------------------------------------------------------------------

# 0x80-0x87: U M x.n   (AND memory bit)
# 0x88-0x8F: O M x.n   (OR memory bit)
# 0x90-0x97: S M x.n   (Set memory bit)
# 0x98-0x9F: = M x.n   (Assign memory bit)
# 0xA0-0xA7: UN M x.n  (AND NOT memory bit)
# 0xA8-0xAF: ON M x.n  (OR NOT memory bit)
# 0xB0-0xB7: R M x.n   (Reset memory bit)
# 0xC0-0xC7: U E/A x.n (AND input/output bit, high bit of byte2 = I/Q)
# 0xC8-0xCF: O E/A x.n
# 0xD0-0xD7: S E/A x.n
# 0xD8-0xDF: = E/A x.n
# 0xE0-0xE7: UN E/A x.n
# 0xE8-0xEF: ON E/A x.n
# 0xF0-0xF7: R E/A x.n

_BITOP_M = {
    0x80: "U",   0x88: "O",   0x90: "S",   0x98: "=",
    0xA0: "UN",  0xA8: "ON",  0xB0: "R",
}

_BITOP_EAQ = {
    0xC0: "U",   0xC8: "O",   0xD0: "S",   0xD8: "=",
    0xE0: "UN",  0xE8: "ON",  0xF0: "R",
}

_READ_BIT_MNEMONICS = frozenset(("U", "UN", "O", "ON", "X", "XN"))
_WRITE_BIT_MNEMONICS = frozenset(("S", "R", "="))


# ---------------------------------------------------------------------------
# Timer / Counter logic via first byte
# ---------------------------------------------------------------------------
_TIMER_COUNTER_OPS = {
    # Timer load/control  (awlsim German mnemonics: SI/SV/SE/SS/SA)
    0x02: ("L",  "T"),    # L T n
    0x04: ("FR", "T"),    # FR T n
    0x0C: ("LC", "T"),    # LC T n
    0x14: ("SA", "T"),    # SA T n  (OFF delay = Ausschaltverzögerung)
    0x1C: ("SV", "T"),    # SV T n  (extended pulse = Verlängerter Impuls)
    0x24: ("SE", "T"),    # SE T n  (ON delay = Einschaltverzögerung)
    0x2C: ("SS", "T"),    # SS T n  (retentive ON delay)
    0x34: ("SI", "T"),    # SI T n  (pulse = Impuls)
    0x3C: ("R",  "T"),    # R T n
    # Counter load/control
    0x42: ("L",  "Z"),    # L Z n  (load counter)
    0x44: ("FR", "Z"),    # FR Z n
    0x4C: ("LC", "Z"),    # LC Z n  (load counter BCD)
    0x54: ("ZR", "Z"),    # ZR Z n  (decrement counter)
    0x5C: ("S",  "Z"),    # S Z n   (set counter)
    0x6C: ("ZV", "Z"),    # ZV Z n  (increment counter)
    0x7C: ("R",  "Z"),    # R Z n
    # Timer/counter bit logic
    0xB8: ("U",  "T"),    # U T n
    0xB9: ("O",  "T"),    # O T n
    0xBC: ("UN", "T"),    # UN T n
    0xBD: ("ON", "T"),    # ON T n
    0xF8: ("U",  "Z"),    # U Z n
    0xF9: ("O",  "Z"),    # O Z n
    0xFC: ("UN", "Z"),    # UN Z n
    0xFD: ("ON", "Z"),    # ON Z n
}

_TIMER_COUNTER_LOAD_MNEMONICS = frozenset(("L", "LC"))

_TIMER_COUNTER_OPERATION_NAMES = {
    ("FR", "T"): "enable_timer",
    ("SA", "T"): "start_off_delay",
    ("SV", "T"): "start_extended_pulse",
    ("SE", "T"): "start_on_delay",
    ("SS", "T"): "start_retentive_on_delay",
    ("SI", "T"): "start_pulse",
    ("R", "T"): "reset",
    ("FR", "Z"): "enable_counter",
    ("ZR", "Z"): "decrement",
    ("S", "Z"): "set",
    ("ZV", "Z"): "increment",
    ("R", "Z"): "reset",
}

_TIMER_COUNTER_BIT_OPERATION_NAMES = {
    "U": "and",
    "UN": "and_not",
    "O": "or",
    "ON": "or_not",
    "X": "xor",
    "XN": "xor_not",
}

_BF_TIMER_COUNTER_LW_INDEXED_OPS = {
    0x60: ("U", "T"),
    0x69: ("LC", "T"),
    0xE0: ("U", "Z"),
    0xE9: ("LC", "Z"),
}

_BF_TIMER_COUNTER_DIRECT_OPS = {
    0x00: "L",   0x01: "LC",
    0x02: "SI",  0x03: "SV",  0x04: "SE",
    0x05: "SS",  0x06: "SA",
    0x07: "FR",  0x08: "R",
    0x09: "U",   0x0A: "UN",
    0x0B: "O",   0x0C: "ON",
    0x0D: "X",   0x0E: "XN",
    0x10: "S",
    0x11: "ZV",  0x12: "ZR",
}


def _is_bf_direct_timer_counter_op_valid(mnem: str, tc_type: str) -> bool:
    if mnem in _TIMER_COUNTER_LOAD_MNEMONICS:
        return True
    if mnem in _TIMER_COUNTER_BIT_OPERATION_NAMES:
        return True
    return (mnem, tc_type) in _TIMER_COUNTER_OPERATION_NAMES


# ---------------------------------------------------------------------------
# 2-byte memory load/transfer (byte addressing)
# ---------------------------------------------------------------------------
_MEM_BYTE_OPS = {
    0x0A: ("L", 1),   # L MB n    (byte2 = byte address)
    0x0B: ("T", 1),   # T MB n
    0x12: ("L", 2),   # L MW n
    0x13: ("T", 2),   # T MW n
    0x1A: ("L", 4),   # L MD n
    0x1B: ("T", 4),   # T MD n
}

# 2-byte local-data byte load: 0x18 L LB n
# Kept separate because the operand area name ("LB") differs from _MEM_BYTE_OPS.
# Evidence: real corpus block daa6b17f684a (FC1, reject-log) contains 0x18 0x00
# at offset 22 -- correctly decoded as L LB 0 once added here.
# Note: 0x19 is DEC (decrement ACCU1 low byte), handled in _TIMER_COUNTER_OPS
# dispatch; do NOT add 0x19 here.
_LOCAL_BYTE_OPS = {
    0x18: "L",   # L LB n  (load local-data byte at address n)
}

_PERIPHERAL_BYTE_OPS = {
    0x06: ("L", "PE", 1),  # L PEB n
    0x07: ("T", "PA", 1),  # T PAB n
    0x0E: ("L", "PE", 2),  # L PEW n
    0x0F: ("T", "PA", 2),  # T PAW n
    0x16: ("L", "PE", 4),  # L PED n
    0x17: ("T", "PA", 4),  # T PAD n
}


# ---------------------------------------------------------------------------
# Jump instruction opcodes (4 bytes: opcode + 0x00 + signed-16-offset)
# ---------------------------------------------------------------------------
_JUMP_OPS = {
    # In the 0x70 range, subtype in byte[1].  4-byte encoding:
    # 0x70 [subtype] [offset_hi] [offset_lo]
    # Note: 0x70 0x02 is SSI 2 (shift signed integer right by 2),
    # NOT LOOP.  LOOP is at 0x12.  The 0x70 prefix is shared between
    # jump instructions (subtypes listed here) and SSI n (all other
    # subtype values, decoded as 2-byte instructions).
    0x00: "SPA",    # JU  - unconditional jump
    0x01: "SPL",    # JL  - jump list
    0x03: "SPB",    # JC  - jump if RLO=1
    0x04: "SPBN",   # JCN - jump if RLO=0
    0x05: "SPBB",   # JCB - jump if RLO=1, save RLO in BR
    0x06: "SPBNB",  # JNB - jump if RLO=0, save RLO in BR
    0x07: "SPBI",   # JBI - jump if BR=1
    0x08: "SPBIN",  # JNBI- jump if BR=0
    0x09: "SPO",    # JO  - jump if OV=1
    0x0A: "SPS",    # JOS - jump if OS=1
    0x0B: "SPZ",    # JZ  - jump if result=0
    0x0C: "SPN",    # JN  - jump if result!=0
    0x0D: "SPP",    # JP  - jump if result>0
    0x0E: "SPM",    # JM  - jump if result<0
    0x0F: "SPPZ",   # JPZ - jump if result>=0
    0x10: "SPMZ",   # JMZ - jump if result<=0
    0x11: "SPU",    # JUO - jump if unordered
    0x12: "LOOP",   # LOOP - decrement ACCU1 low word, jump if non-zero
}

_JUMP_MNEMONICS = frozenset(_JUMP_OPS.values())


# ---------------------------------------------------------------------------
# 0x68 xx extended opcodes (2-byte, parameterless operations)
# ---------------------------------------------------------------------------
_EXTENDED_68 = {
    0x01: "TAK",
    0x02: "PUSH",
    0x03: "POP",
    0x04: "ENT",
    0x05: "LEAVE",
    0x06: "MCRA",
    0x07: "MCRD",
    0x09: "L STW",    # awlsim: not separate, treat as "L STW"
    0x0A: "T STW",
    0x0D: "BEB",      # BEC: end block conditionally
    0x0E: "NOT",
    0x0F: "CLR",
    0x10: "SET",
    0x11: "SAVE",
}


# ---------------------------------------------------------------------------
# 0x60 xx accumulator/math operations
# ---------------------------------------------------------------------------
_MATH_60 = {
    0x00: "+I",
    0x01: "-I",
    0x02: "*I",
    0x03: "/I",
    0x04: "+R",
    0x05: None,       # special: L DW#... (6-byte literal)
    0x06: "+D",
    0x07: "-D",
    0x08: "*D",
    0x09: "/D",
    0x0A: "MOD",
    0x0B: "-R",
    0x0C: "*R",
    0x0D: "/R",
    0x0E: "NEGR",
    0x0F: "ABS",
    0x10: "SQR",
    0x11: "SQRT",
    0x12: "EXP",
    0x13: "LN",
    0x14: "SIN",
    0x15: "COS",
    0x16: "TAN",
    0x17: "ASIN",
    0x18: "ACOS",
    0x19: "ATAN",
    0x1A: "ATAN",
    0x1B: "EXP",
    0x1C: "SQR",
}

# ---------------------------------------------------------------------------
# 0x68 xx extended operations (accumulator / conversion / word logic)
# ---------------------------------------------------------------------------
_EXTENDED_68_FULL = {
    # Conversion
    0x20: "DTR",
    0x22: "ITD",
    0x24: "ITB",
    0x26: "DTB",
    0x28: "BTI",
    0x2A: "BTD",
    0x2E: "RND",
    0x30: "TRUNC",
    0x32: "RND+",
    0x34: "RND-",

    # Complement
    0x1A: "INVI",
    0x1C: "INVD",
    0x1E: "NEGI",
    0x36: "NEGD",

    # Word swap
    0x38: "TAW",
    0x3A: "TAD",
    0x3C: "CAW",    # awlsim: TAW = CAW for 16 bit
    0x3E: "CAD",    # awlsim: TAD = CAD for 32 bit

    # Word logic (ACCU1 op ACCU2)
    0x40: "UW",
    0x42: "OW",
    0x44: "XOW",
    0x46: "UD",
    0x48: "OD",
    0x4A: "XOD",

    # Shift/rotate
    0x50: "SSI",
    0x52: "SSD",
    0x54: "SLW",
    0x56: "SRW",
    0x58: "SLD",
    0x5A: "SRD",
    0x5C: "RLD",
    0x5E: "RRD",
    0x60: "RLDA",
    0x62: "RRDA",

    # The entries below repeat from _EXTENDED_68 but let's merge
    0x01: "TAK",
    0x02: "PUSH",
    0x03: "POP",
    0x04: "ENT",
    0x05: "LEAVE",
    0x06: "MCRA",
    0x07: "MCRD",
    0x0E: "NOT",
    0x0F: "CLR",
    0x10: "SET",
    0x11: "SAVE",
}

_ZERO_SUBTYPE_ACCUMULATOR_OPS = {
    op: _EXTENDED_68_FULL[op]
    for op in (
        0x1E,  # NEGI
        0x22,  # ITD
        0x26,  # DTB
        0x2A,  # BTD
        0x36,  # NEGD
    )
}

_NORMALIZED_ACCUMULATOR_STACK_OPS = {
    (0x68, 0x01): "exchange_accumulators",
    (0x68, 0x02): "push_accumulator_stack",
    (0x68, 0x03): "pop_accumulator_stack",
    (0x68, 0x04): "enter_accumulator_stack",
    (0x68, 0x05): "leave_accumulator_stack",
    (0x03, 0xC9): "exchange_accumulators",
    (0x03, 0xCB): "push_accumulator_stack",
    (0x03, 0xCD): "pop_accumulator_stack",
    (0x03, 0xCF): "enter_accumulator_stack",
    (0x03, 0xD1): "leave_accumulator_stack",
}

_WORD_LOGIC_OPS = frozenset(("UW", "OW", "XOW", "UD", "OD", "XOD"))

_WORD_LOGIC_SHORT = {
    (0x49, 0x00): "OW",
    (0x51, 0x00): "XOW",
}

_ARITHMETIC_NUMERIC_TYPES = {
    "+I": "int16",
    "-I": "int16",
    "*I": "int16",
    "/I": "int16",
    "+D": "int32",
    "-D": "int32",
    "*D": "int32",
    "/D": "int32",
    "MOD": "int32",
    "+R": "real",
    "-R": "real",
    "*R": "real",
    "/R": "real",
    "NEGR": "real",
    "ABS": "real",
    "SQR": "real",
    "SQRT": "real",
    "EXP": "real",
    "LN": "real",
    "SIN": "real",
    "COS": "real",
    "TAN": "real",
    "ASIN": "real",
    "ACOS": "real",
    "ATAN": "real",
}

_ARITHMETIC_BINARY_OPS = frozenset((
    "+I", "-I", "*I", "/I",
    "+D", "-D", "*D", "/D", "MOD",
    "+R", "-R", "*R", "/R",
))

_COMPARE_NUMERIC_TYPES = {
    0x21: "int16",
    0x31: "real",
    0x39: "int32",
}

_COMPARE_TYPE_SUFFIXES = {
    0x21: "I",
    0x31: "R",
    0x39: "D",
}

_COMPARE_OPERATORS = {
    0x00: "==",
    0x01: "<>",
    0x02: ">",
    0x03: "<",
    0x04: ">=",
    0x05: "<=",
    0x20: ">",
    0x40: ">=",
    0x60: "<>",
    0x80: "==",
    0xA0: "<",
    0xC0: "<=",
}

_COMPARE_ALIASES = {
    0x21: {
        0x81: "<>",
        0x82: ">",
        0x83: "<",
        0x84: ">=",
        0x85: "<=",
    },
    0x31: {
        0x5F: "<=",
    },
}


# ---------------------------------------------------------------------------
# 0x30 xx 4-byte literal load subtypes
# ---------------------------------------------------------------------------
_LIT16_SUBTYPES = {
    0x01: "L",     # L W#16#xxxx (16-bit constant)
    0x02: "L",     # L integer constant
    0x03: "L",     # L integer constant
    0x05: "+",     # + 16-bit constant to ACCU1
}


# ---------------------------------------------------------------------------
# 0x79 area-internal bit operations
# ---------------------------------------------------------------------------
_BITOP_79 = {
    0x01: "U",     # A (AND)
    0x02: "UN",    # AN (AND NOT)
    0x03: "O",     # O (OR)
    0x04: "ON",    # ON (OR NOT)
    0x05: "X",     # X (XOR)
    0x06: "XN",    # XN (XOR NOT)
    0x07: "S",     # S (Set)
    0x08: "R",     # R (Reset)
    0x09: "=",     # = (Assign)
    0x0A: "FP",    # FP (positive edge)
    0x0B: "FN",    # FN (negative edge)
    # 4-byte variants with 16-bit area+address
    0x40: "U",     0x41: "UN",    0x42: "O",     0x43: "ON",
    0x44: "X",     0x45: "XN",    0x46: "S",     0x47: "R",
    0x48: "=",     0x49: "FP",    0x4A: "FN",
    0x58: "U",     0x59: "UN",    0x5A: "O",     0x5B: "ON",
    0x5C: "X",     0x5D: "XN",    0x5E: "S",     0x5F: "R",
    0x60: "=",     0x61: "FP",    0x62: "FN",
    0xC0: "U",     0xC1: "UN",    0xC2: "O",     0xC3: "ON",
    0xC4: "X",     0xC5: "XN",    0xC6: "S",     0xC7: "R",
    0xC8: "=",     0xC9: "FP",    0xCA: "FN",
    0xD0: "U",     0xD1: "UN",    0xD2: "O",     0xD3: "ON",
    0xD4: "X",     0xD5: "XN",    0xD6: "S",     0xD7: "R",
    0xD8: "U",     0xD9: "UN",    0xDA: "O",     0xDB: "ON",
    0xDC: "=",     0xDD: "FP",    0xDE: "FN",
}

_BITOP_79_AR2_DIX = {
    0x58: "U",     0x59: "UN",    0x5A: "O",     0x5B: "ON",
    0x5C: "X",     0x5D: "XN",    0x5E: "S",     0x5F: "R",
    0x60: "=",     0x61: "FP",    0x62: "FN",
    0xD8: "S",     0xD9: "R",     0xDA: "=",
    0xDC: "FP",    0xDD: "FN",
}

_BITOP_79_AR_INDIRECT = {
    0x30: ("U", "M", "AR1"),
    0x38: ("U", "M", "AR2"),
    0x39: ("UN", "M", "AR2"),
    0x4B: ("ON", "DBX", "AR2"),
    0x50: ("U", "DIX", "AR1"),
    0x51: ("UN", "DIX", "AR1"),
    0x52: ("O", "DIX", "AR1"),
    0x53: ("ON", "DIX", "AR1"),
    0x54: ("X", "DIX", "AR1"),
    0x68: ("U", "L", "AR2"),
    0x69: ("UN", "L", "AR2"),
    0x6A: ("O", "L", "AR2"),
    0x6B: ("ON", "L", "AR2"),
    0xB8: ("S", "M", "AR2"),
    0xB9: ("R", "M", "AR2"),
    0xBA: ("=", "M", "AR2"),
    0xEA: ("=", "L", "AR2"),
}

_LD_INDEXED_LOAD_TRANSFER = {
    (0xBA, 0x63): ("L", "MB"),
    (0xBA, 0x64): ("L", "DBB"),
    (0xBA, 0x65): ("L", "DIB"),
    (0xBA, 0xE4): ("T", "DBB"),
    (0xBA, 0xE5): ("T", "DIB"),
    (0xBA, 0xE6): ("T", "LB"),
    (0xBB, 0x64): ("L", "DBW"),
    (0xBB, 0x65): ("L", "DIW"),
    (0xBB, 0x6C): ("L", "DBD"),
    (0xBB, 0x6D): ("L", "DID"),
    (0xBB, 0xE3): ("T", "MW"),
    (0xBB, 0xE4): ("T", "DBW"),
    (0xBB, 0xE5): ("T", "DIW"),
    (0xBB, 0xEC): ("T", "DBD"),
    (0xBB, 0xED): ("T", "DID"),
}

_FB_CB_BLD_VALUES = frozenset({0x02, 0x04, 0x06, 0x08, 0x0C, 0x14})

# ---------------------------------------------------------------------------
# 0x7E area-internal byte/word/dword load/transfer
# ---------------------------------------------------------------------------
_BYTEOP_7E = {
    0x01: ("L", 1),   # L byte
    0x02: ("T", 1),   # T byte
    0x03: ("L", 2),   # L word
    0x04: ("T", 2),   # T word
    0x05: ("L", 4),   # L dword
    0x06: ("T", 4),   # T dword
    # Extended 4-byte variants with wider address range
    0x40: ("L", 1),   0x41: ("T", 1),
    0x42: ("L", 2),   0x43: ("T", 2),
    0x44: ("L", 4),   0x45: ("T", 4),
    0x46: ("L", 1),   0x47: ("T", 1),
    0x50: ("L", 1),   0x51: ("T", 1),
    0x52: ("L", 2),   0x53: ("T", 2),
    0x54: ("L", 4),   0x55: ("T", 4),
    0x56: ("L", 2),   0x57: ("T", 2),
    0x30: ("L", 1),   0x31: ("T", 1),
    0x32: ("L", 2),   0x33: ("T", 2),
    0x34: ("L", 4),   0x35: ("T", 4),
    0x36: ("L", 2),   0x37: ("T", 2),
    0x60: ("L", 1),   0x61: ("T", 1),
    0x62: ("L", 2),   0x63: ("T", 2),
    0x64: ("L", 4),   0x65: ("T", 4),
    0x66: ("L", 2),   0x67: ("T", 2),
}

# ---------------------------------------------------------------------------
# I/Q short byte load/transfer (0x4A..0x5B)
# ---------------------------------------------------------------------------
_IQ_BYTE_OPS = {
    0x4A: ("L", 1),   # L IB/QB (byte2 sign bit = I/Q)
    0x4B: ("T", 1),   # T IB/QB
    0x50: ("L", 2),   # L IW/QW (alternate short word-load form)
    0x52: ("L", 2),   # L IW/QW
    0x53: ("T", 2),   # T IW/QW
    0x5A: ("L", 4),   # L ID/QD
    0x5B: ("T", 4),   # T ID/QD
}

_WIDTH_NAMES = {
    1: "byte",
    2: "word",
    4: "dword",
}

_EXTENDED_41_LOAD_TRANSFER = {
    0x10: ("L", "M", 1),   0x11: ("T", "M", 1),
    0x18: ("L", "M", 2),   0x19: ("T", "M", 2),
    0x20: ("L", "M", 4),   0x21: ("T", "M", 4),
    0x30: ("L", "PE", 2),  0x31: ("T", "PA", 2),
    0x38: ("L", "PE", 4),  0x39: ("T", "PA", 4),
    0x12: ("L", "I", 1),   0x13: ("T", "I", 1),
    0x14: ("L", "Q", 1),   0x15: ("T", "Q", 1),
    0x1A: ("L", "I", 2),   0x1B: ("T", "I", 2),
    0x1C: ("L", "Q", 2),   0x1D: ("T", "Q", 2),
    0x22: ("L", "I", 4),   0x23: ("T", "I", 4),
    0x24: ("L", "Q", 4),   0x25: ("T", "Q", 4),
    0x40: ("L", "DB", 1),  0x41: ("T", "DB", 1),
    0x42: ("L", "DI", 1),  0x43: ("T", "DI", 1),
    0x48: ("L", "DB", 2),  0x49: ("T", "DB", 2),
    0x4A: ("L", "DI", 2),  0x4B: ("T", "DI", 2),
    0x50: ("L", "DB", 4),  0x51: ("T", "DB", 4),
    0x52: ("L", "DI", 4),  0x53: ("T", "DI", 4),
    0x44: ("L", "L", 1),   0x45: ("T", "L", 1),
    0x4C: ("L", "L", 2),   0x4D: ("T", "L", 2),
    0x54: ("L", "L", 4),   0x55: ("T", "L", 4),
    0x32: ("L", "PE", 1),  0x33: ("T", "PA", 1),
    0x34: ("L", "PE", 1),  0x35: ("T", "PA", 1),
    0x36: ("L", "PE", 2),  0x37: ("T", "PA", 2),
    0x3A: ("L", "PE", 4),  0x3B: ("T", "PA", 4),
}

_AREA_CODE_NORMALIZED = {
    0x00: ("PE", "PA"),
    0x01: ("I", "I"),
    0x02: ("Q", "Q"),
    0x03: ("M", "M"),
    0x04: ("DB", "DB"),
    0x05: ("DI", "DI"),
    0x06: ("L", "L"),
    0x07: ("V", "V"),
}


# ---------------------------------------------------------------------------
# Block call / open (AUF/UC/CC)
# ---------------------------------------------------------------------------
_BLOCK_TYPE_CODES = {
    0x01: "DB",
    0x02: "DI",
    0x03: "FC",
    0x04: "FB",
    0x05: "SFC",
    0x06: "SFB",
}

_SHORT_CALL_OPS = {
    0x1D: ("conditional", "FC"),
    0x3D: ("unconditional", "FC"),
    0x55: ("conditional", "FB"),
    0x75: ("unconditional", "FB"),
}

_7F_CALL_OPS = {
    0xF8: ("parameterized", "FC"),
    0xFF: ("parameterized", "SFC"),
    0x78: ("unconditional", "FC"),
    0x7F: ("unconditional", "SFC"),
    0xB8: ("conditional", "FC"),
    0xBF: ("conditional", "SFC"),
    0xD0: ("unconditional", "FB"),
    0xD8: ("conditional", "FB"),
}

_FF_CALL_OPS = {
    0xB8: ("parameterized", "FB", False),
    0x78: ("unconditional", "FB", False),
    0xBF: ("parameterized", "SFB", False),
    0x7F: ("unconditional", "SFB", False),
    0xF1: ("parameterized", "FB", True),
}


# ---------------------------------------------------------------------------
# Comparison opcodes (2-byte, no operand)
# ---------------------------------------------------------------------------
_CMP_OPS = {
    0x21: ">I",
    0x29: ">R",      # Also: SLD if byte[1] <= 0x1F
    0x31: ">R",
    0x39: ">D",
}

_CMP_SHORT_FORMS = {
    0x20: ">",
    0x40: ">=",
    0x60: "<>",
    0x80: "==",
    0xA0: "<",
    0xC0: "<=",
}

_FF_REL_JUMP_OPS = {
    0x08: "SPS",  # JOS
    0x18: "SPO",  # JO
    0x28: "SPP",  # JP
    0x48: "SPM",  # JM
    0x58: "SPU",  # JUO
    0x68: "SPN",  # JN
    0x78: "SPBIN",  # JNBI
    0x88: "SPZ",  # JZ
    0x98: "SPBNB",  # JNB
    0xA8: "SPPZ",  # JPZ
    0xB8: "SPBN",  # JCN
    0xC8: "SPMZ",  # JMZ
    0xD8: "SPBB",  # JCB
    0xE8: "SPBI",  # JBI
    0xF8: "SPB",  # JC
}

# The writer emits German AWL mnemonics. awlsim build accepts U/UN/O/... BIE;
# BR is only valid with English mnemonic output such as A BR.
_FF_STATUS_WORD_LOGIC = {
    0x00: ("U", "OS"),    0x01: ("UN", "OS"),
    0x02: ("O", "OS"),    0x03: ("ON", "OS"),
    0x04: ("X", "OS"),    0x05: ("XN", "OS"),
    0x10: ("U", "OV"),    0x11: ("UN", "OV"),
    0x12: ("O", "OV"),    0x13: ("ON", "OV"),
    0x14: ("X", "OV"),    0x15: ("XN", "OV"),
    0x20: ("U", ">0"),    0x21: ("UN", ">0"),
    0x22: ("O", ">0"),    0x23: ("ON", ">0"),
    0x24: ("X", ">0"),    0x25: ("XN", ">0"),
    0x40: ("U", "<0"),    0x41: ("UN", "<0"),
    0x42: ("O", "<0"),    0x43: ("ON", "<0"),
    0x44: ("X", "<0"),    0x45: ("XN", "<0"),
    0x50: ("U", "UO"),    0x51: ("UN", "UO"),
    0x52: ("O", "UO"),    0x53: ("ON", "UO"),
    0x54: ("X", "UO"),    0x55: ("XN", "UO"),
    0x60: ("U", "<>0"),   0x61: ("UN", "<>0"),
    0x62: ("O", "<>0"),   0x63: ("ON", "<>0"),
    0x64: ("X", "<>0"),   0x65: ("XN", "<>0"),
    0x80: ("U", "==0"),   0x81: ("UN", "==0"),
    0x82: ("O", "==0"),   0x83: ("ON", "==0"),
    0x84: ("X", "==0"),   0x85: ("XN", "==0"),
    0xA0: ("U", ">=0"),   0xA1: ("UN", ">=0"),
    0xA2: ("O", ">=0"),   0xA3: ("ON", ">=0"),
    0xA4: ("X", ">=0"),   0xA5: ("XN", ">=0"),
    0xC0: ("U", "<=0"),   0xC1: ("UN", "<=0"),
    0xC2: ("O", "<=0"),   0xC3: ("ON", "<=0"),
    0xC4: ("X", "<=0"),   0xC5: ("XN", "<=0"),
    0xE0: ("U", "BIE"),   0xE1: ("UN", "BIE"),
    0xE2: ("O", "BIE"),   0xE3: ("ON", "BIE"),
    0xE4: ("X", "BIE"),   0xE5: ("XN", "BIE"),
}

_FF_PAREN_OPS = {
    0xF1: "UN(",
    0xF3: "ON(",
    0xF4: "X(",
    0xF5: "XN(",
}


# ---------------------------------------------------------------------------
# Main disassembly engine
# ---------------------------------------------------------------------------

def extract_mc7_from_mc5(body: bytes) -> bytes:
    """
    Extract pure MC7 instruction bytes from an MC5 body.

    The MC5CODE memo from SUBBLK contains a block-level header before
    the MC7 instructions.  The header encodes network title info in a
    Siemens-proprietary format.

    Format:
      - First 2 bytes:  0x06 NN  (title/network header marker)
        or 0x00 NN for SCL/compiler-generated blocks
      - Bytes 2-3:  big-endian offset from byte 0 to start of MC7 code
      - Then title text (null-terminated) up to the MC7 offset

    For blocks with body_len == mc7_length, there is no header.

    Returns:
        The MC7 instruction bytes with the title header stripped.
    """
    if not body or len(body) < 4:
        return body

    # Check for MC5 header marker
    b0 = body[0]
    if b0 == 0x06:
        # AWL/STL-compiled block with network titles
        mc7_offset = struct.unpack_from(">H", body, 2)[0]
        if 4 <= mc7_offset <= len(body):
            return body[mc7_offset:]
    elif b0 == 0x00 and len(body) > 8:
        # SCL/compiler-generated block -- 8-byte header
        return body[8:]

    # No recognized header -- return as-is
    return body


def extract_block_title(body: bytes) -> Optional[str]:
    """
    Extract the block title from an MC5 body header.

    The MC5 header (marker 0x06) contains:
      byte 0:    0x06 marker
      byte 1:    network count (NN)
      bytes 2-3: big-endian offset to MC7 code
      bytes 4+:  null-terminated title string (Latin-1)

    Returns:
        The block title string, or None if no header/title.
    """
    if not body or len(body) < 6:
        return None

    if body[0] != 0x06:
        return None

    mc7_offset = struct.unpack_from(">H", body, 2)[0]
    if mc7_offset <= 4 or mc7_offset > len(body):
        return None

    # Title is between byte 4 and the first null byte (or mc7_offset)
    title_region = body[4:mc7_offset]
    null_pos = title_region.find(0x00)
    if null_pos > 0:
        try:
            return title_region[:null_pos].decode("latin-1").strip()
        except Exception:
            return None
    return None


def extract_network_titles(body: bytes) -> List[str]:
    """
    Extract network titles from an MC5 body header.

    After the block title (null-terminated), subsequent network titles
    follow, each null-terminated.  The number of networks is in byte 1.

    Returns:
        List of network title strings (may contain empty strings).
    """
    if not body or len(body) < 6 or body[0] != 0x06:
        return []

    num_networks = body[1]
    mc7_offset = struct.unpack_from(">H", body, 2)[0]
    if mc7_offset <= 4 or mc7_offset > len(body):
        return []

    # Parse null-terminated strings from the header region
    title_region = body[4:mc7_offset]
    titles = []
    pos = 0
    while pos < len(title_region) and len(titles) <= num_networks:
        null_pos = title_region.find(0x00, pos)
        if null_pos < 0:
            break
        try:
            titles.append(title_region[pos:null_pos].decode("latin-1").strip())
        except Exception:
            titles.append("")
        pos = null_pos + 1

    # First entry is the block title; rest are network titles
    if titles:
        return titles[1:]  # skip block title
    return []


def disassemble_mc7(data: bytes, start_offset: int = 0) -> List[DisassembledInsn]:
    """
    Disassemble MC7 bytecode into a list of instructions.

    Args:
        data: raw MC7 bytes (ParsedBlock.body.raw)
        start_offset: byte offset for label generation (usually 0)

    Returns:
        List of DisassembledInsn objects.
    """
    insns: List[DisassembledInsn] = []
    pos = 0
    length = len(data)

    while pos < length:
        result = _decode_one(data, pos, length)
        if result is None:
            # Unknown opcode -- emit as comment and skip 2 bytes
            nbytes = _unknown_instruction_length(data, pos, length)
            raw = data[pos:pos + nbytes]
            hex_str = " ".join(f"0x{b:02X}" for b in raw)
            comment = f"UNKNOWN OPCODE: {hex_str}"
            if _is_truncated_7e_operand(data, pos, length):
                comment = DIAG_UNSUPPORTED_INSTRUCTION_ENCODING
            insns.append(DisassembledInsn(
                offset=start_offset + pos,
                raw=raw,
                mnemonic="NOP",
                operand="0",
                comment=comment,
            ))
            pos += nbytes
        else:
            insn, nbytes = result
            insn.offset = start_offset + pos
            insn.raw = data[pos:pos + nbytes]
            insns.append(insn)
            pos += nbytes

    _annotate_branch_boundary_diagnostics(insns)
    return insns


def decode_mc7(data: bytes, block_id=None, start_offset: int = 0) -> List[InstructionDecodeResult]:
    """Decode MC7 bytes into normalized, redacted instruction metadata."""
    results: List[InstructionDecodeResult] = []
    pos = 0
    length = len(data)

    while pos < length:
        result = _normalized_decode_one(data, pos, length, block_id, start_offset)
        results.append(result)
        pos += result.instruction_length

    return results


def _normalized_decode_one(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> InstructionDecodeResult:
    result = _normalized_no_op(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_bit_write(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_bit_read(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_load_transfer(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_pointer(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_accumulator(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_boolean_nesting(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_branch(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_call(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_db_open(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    result = _normalized_math_compare(data, pos, length, block_id, start_offset)
    if result is not None:
        return result

    decoded = _decode_one(data, pos, length)
    if decoded is None:
        nbytes = _unknown_instruction_length(data, pos, length)
    else:
        _insn, nbytes = decoded
        nbytes = min(nbytes, length - pos)
    return _make_decode_result(
        block_id,
        start_offset + pos,
        nbytes,
        INSTRUCTION_FAMILY_NO_OP,
        OPERAND_CLASS_NONE,
        {},
        (STATE_EFFECT_DIAGNOSTIC,),
        DECODE_STATUS_OUT_OF_SCOPE,
    )


def _normalized_branch(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0
    if b0 == 0x70 and b1 in _JUMP_OPS:
        mnemonic = _JUMP_OPS[b1]
        branch_kind, condition = _branch_kind_and_condition(b1)
    elif b0 == 0xFF and b1 in _ff_relative_branch_decode_opcodes():
        mnemonic = _FF_REL_JUMP_OPS[b1]
        branch_kind, condition = _branch_kind_and_condition_for_mnemonic(mnemonic)
    else:
        return None

    if pos + 3 >= length:
        return _make_decode_result(
            block_id,
            start_offset + pos,
            length - pos,
            INSTRUCTION_FAMILY_BRANCHING,
            OPERAND_CLASS_BRANCH_TARGET,
            {"diagnostic": "truncated_branch_operand"},
            (STATE_EFFECT_DIAGNOSTIC,),
            DECODE_STATUS_MALFORMED_OPERAND,
        )

    relative_word_offset = struct.unpack_from(">h", data, pos + 2)[0]
    target_pos = pos + relative_word_offset * 2
    boundary_status = _classify_instruction_boundary(data, length, target_pos)
    operands = {
        "branch_kind": branch_kind,
        "relative_word_offset": relative_word_offset,
        "target_byte_offset": start_offset + target_pos,
        "boundary_status": boundary_status,
    }
    if condition is not None:
        operands["condition"] = condition

    if boundary_status != "instruction_boundary":
        operands["diagnostic"] = DIAG_BOUNDARY_CLASSIFICATION
        return _make_decode_result(
            block_id,
            start_offset + pos,
            4,
            INSTRUCTION_FAMILY_BRANCHING,
            OPERAND_CLASS_BRANCH_TARGET,
            operands,
            (STATE_EFFECT_DIAGNOSTIC,),
            DECODE_STATUS_MALFORMED_OPERAND,
        )

    effects = (STATE_EFFECT_PC,) if branch_kind == "unconditional" else (
        STATE_EFFECT_PC,
        STATE_EFFECT_STATUS_WORD,
    )
    return _make_decode_result(
        block_id,
        start_offset + pos,
        4,
        INSTRUCTION_FAMILY_BRANCHING,
        OPERAND_CLASS_BRANCH_TARGET,
        operands,
        effects,
        DECODE_STATUS_DECODED,
    )


def _ff_relative_branch_decode_opcodes() -> frozenset:
    # FF 78 and FF B8 are decoded as calls by _decode_one; keep call
    # normalization behavior unchanged for the later call-decode work.
    return frozenset(_FF_REL_JUMP_OPS) - frozenset((0x78, 0xB8))


def _branch_kind_and_condition(subtype: int) -> Tuple[str, Optional[str]]:
    if subtype == 0x00:
        return "unconditional", None
    conditions = {
        0x03: "RLO_true",
        0x04: "RLO_false",
        0x05: "RLO_true_save_BR",
        0x06: "RLO_false_save_BR",
        0x07: "BR_true",
        0x08: "BR_false",
        0x09: "OV_true",
        0x0A: "OS_true",
        0x0B: "result_zero",
        0x0C: "result_nonzero",
        0x0D: "result_positive",
        0x0E: "result_negative",
        0x0F: "result_nonnegative",
        0x10: "result_nonpositive",
        0x11: "unordered",
        0x12: "loop_nonzero",
    }
    return "conditional", conditions.get(subtype)


def _branch_kind_and_condition_for_mnemonic(
    mnemonic: str,
) -> Tuple[str, Optional[str]]:
    if mnemonic == "SPA":
        return "unconditional", None
    conditions = {
        "SPB": "RLO_true",
        "SPBN": "RLO_false",
        "SPBB": "RLO_true_save_BR",
        "SPBNB": "RLO_false_save_BR",
        "SPBI": "BR_true",
        "SPBIN": "BR_false",
        "SPO": "OV_true",
        "SPS": "OS_true",
        "SPZ": "result_zero",
        "SPN": "result_nonzero",
        "SPP": "result_positive",
        "SPM": "result_negative",
        "SPPZ": "result_nonnegative",
        "SPMZ": "result_nonpositive",
        "SPU": "unordered",
        "LOOP": "loop_nonzero",
    }
    return "conditional", conditions.get(mnemonic)


def _classify_instruction_boundary(
    data: bytes,
    length: int,
    target_pos: int,
) -> str:
    if target_pos < 0 or target_pos > length:
        return "outside_block"
    spans = _instruction_spans(data, length)
    if any(start == target_pos for start, _end in spans):
        return "instruction_boundary"
    if target_pos == length:
        return "instruction_boundary"
    if any(start < target_pos < end for start, end in spans):
        return "inside_instruction"
    return "outside_block"


def _instruction_spans(data: bytes, length: int) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    pos = 0
    while pos < length:
        decoded = _decode_one(data, pos, length)
        if decoded is None:
            nbytes = _unknown_instruction_length(data, pos, length)
        else:
            _insn, nbytes = decoded
            nbytes = min(nbytes, length - pos)
        nbytes = max(nbytes, 1)
        spans.append((pos, pos + nbytes))
        pos += nbytes
    return spans


def _is_truncated_7e_operand(data: bytes, pos: int, length: int) -> bool:
    return (
        pos < length
        and data[pos] == 0x7E
        and pos + 1 < length
        and data[pos + 1] in _BYTEOP_7E
        and pos + 3 >= length
    )


def _unknown_instruction_length(data: bytes, pos: int, length: int) -> int:
    if _is_truncated_7e_operand(data, pos, length):
        return length - pos
    return min(2, length - pos)


def _annotate_branch_boundary_diagnostics(insns: List[DisassembledInsn]) -> None:
    if not insns:
        return

    start_offset = insns[0].offset
    boundaries = {insn.offset for insn in insns}
    spans = [(insn.offset, insn.offset + len(insn.raw)) for insn in insns]
    for insn in insns:
        if insn.mnemonic not in _JUMP_MNEMONICS or not insn.operand.startswith("$"):
            continue
        try:
            target_offset = start_offset + int(insn.operand[1:], 16)
        except ValueError:
            continue
        if target_offset in boundaries:
            continue
        if any(start < target_offset < end for start, end in spans):
            insn.comment = DIAG_BOUNDARY_CLASSIFICATION


def _make_decode_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    instruction_family: str,
    operand_class: str,
    normalized_operands,
    state_effects,
    decode_status: str,
) -> InstructionDecodeResult:
    return InstructionDecodeResult(
        block_id=block_id,
        byte_offset=byte_offset,
        instruction_length=max(instruction_length, 1),
        instruction_family=instruction_family,
        operand_class=operand_class,
        normalized_operands=normalized_operands,
        state_effects=tuple(state_effects),
        decode_status=decode_status,
    )


def _normalized_pointer(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0

    if b0 == 0x38 and b1 == 0x01:
        if pos + 5 >= length:
            return _pointer_diagnostic_result(
                block_id,
                start_offset + pos,
                length - pos,
                "truncated_pointer_literal",
                6,
            )
        pointer = _decode_pointer_literal(struct.unpack_from(">I", data, pos + 2)[0])
        return _make_decode_result(
            block_id,
            start_offset + pos,
            6,
            INSTRUCTION_FAMILY_POINTER,
            OPERAND_CLASS_POINTER,
            {
                "operation": "load_pointer_literal",
                "area": pointer[0],
                "byte_offset": pointer[1],
                "bit_offset": pointer[2],
                "addressing": "pointer_literal",
            },
            (STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
            DECODE_STATUS_DECODED,
        )

    if b0 != 0xFE:
        return None

    if b1 in (0x03, 0x10, 0x12):
        if pos + 5 >= length:
            return _pointer_diagnostic_result(
                block_id,
                start_offset + pos,
                length - pos,
                "truncated_pointer_literal",
                6,
            )
        registers = {0x03: "AR1", 0x10: "AR1", 0x12: "AR2"}
        pointer = _decode_pointer_literal(struct.unpack_from(">I", data, pos + 2)[0])
        return _make_decode_result(
            block_id,
            start_offset + pos,
            6,
            INSTRUCTION_FAMILY_POINTER,
            OPERAND_CLASS_POINTER,
            {
                "operation": "load_address_register",
                "register": registers[b1],
                "area": pointer[0],
                "byte_offset": pointer[1],
                "bit_offset": pointer[2],
                "addressing": "pointer_literal",
            },
            (STATE_EFFECT_PC, STATE_EFFECT_ADDRESS_REGISTER),
            DECODE_STATUS_DECODED,
        )

    ar_dword_memory = {
        0x63: ("load_address_register", "AR1"),
        0x67: ("load_address_register", "AR2"),
        0x6B: ("transfer_address_register", "AR1"),
        0x6F: ("transfer_address_register", "AR2"),
    }
    if b1 in ar_dword_memory:
        if pos + 3 >= length:
            return _pointer_diagnostic_result(
                block_id,
                start_offset + pos,
                length - pos,
                "truncated_address_register_memory_operand",
                4,
                OPERAND_CLASS_MEMORY,
            )
        operation, register = ar_dword_memory[b1]
        byte_offset = struct.unpack_from(">H", data, pos + 2)[0]
        effects = (
            (STATE_EFFECT_PC, STATE_EFFECT_ADDRESS_REGISTER)
            if operation == "load_address_register"
            else (STATE_EFFECT_PC, STATE_EFFECT_ADDRESS_REGISTER, STATE_EFFECT_MEMORY)
        )
        return _make_decode_result(
            block_id,
            start_offset + pos,
            4,
            INSTRUCTION_FAMILY_POINTER,
            OPERAND_CLASS_MEMORY,
            {
                "operation": operation,
                "register": register,
                "area": "L",
                "width": "dword",
                "byte_offset": byte_offset,
                "addressing": "direct",
            },
            effects,
            DECODE_STATUS_DECODED,
        )

    ar_add = {0x20: "AR1", 0x21: "AR2"}
    if b1 in ar_add:
        if pos + 3 >= length:
            return _pointer_diagnostic_result(
                block_id,
                start_offset + pos,
                length - pos,
                "truncated_pointer_offset",
                4,
            )
        pointer_word = struct.unpack_from(">H", data, pos + 2)[0]
        return _make_decode_result(
            block_id,
            start_offset + pos,
            4,
            INSTRUCTION_FAMILY_POINTER,
            OPERAND_CLASS_POINTER,
            {
                "operation": "add_address_register",
                "register": ar_add[b1],
                "byte_offset": pointer_word >> 3,
                "bit_offset": pointer_word & 0x07,
                "addressing": "pointer_offset",
            },
            (STATE_EFFECT_PC, STATE_EFFECT_ADDRESS_REGISTER),
            DECODE_STATUS_DECODED,
        )

    return None


def _decode_pointer_literal(value: int) -> Tuple[str, int, int]:
    area_code = (value >> 24) & 0xFF
    area = {
        0x81: "E",
        0x82: "A",
        0x83: "M",
        0x84: "DBX",
        0x85: "DIX",
        0x86: "L",
        0x87: "V",
    }.get(area_code, "")
    return area, (value >> 3) & 0xFFFF, value & 0x07


def _pointer_diagnostic_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    diagnostic: str,
    expected_length: int,
    operand_class: str = OPERAND_CLASS_POINTER,
) -> InstructionDecodeResult:
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_POINTER,
        operand_class,
        {
            "diagnostic": diagnostic,
            "expected_length": expected_length,
            "observed_length": instruction_length,
        },
        (STATE_EFFECT_DIAGNOSTIC,),
        DECODE_STATUS_MALFORMED_OPERAND,
    )


def _normalized_accumulator(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    if pos + 1 >= length:
        return None

    operation = _NORMALIZED_ACCUMULATOR_STACK_OPS.get((data[pos], data[pos + 1]))
    if operation is None:
        return None

    return _make_decode_result(
        block_id,
        start_offset + pos,
        2,
        INSTRUCTION_FAMILY_ACCUMULATOR,
        OPERAND_CLASS_NONE,
        {"operation": operation},
        (STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        DECODE_STATUS_DECODED,
    )


def _normalized_boolean_nesting(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    if b0 not in (0x03, 0xBA, 0xBB, 0xBF, 0xFF):
        return None

    if pos + 1 >= length:
        return _make_decode_result(
            block_id,
            start_offset + pos,
            length - pos,
            INSTRUCTION_FAMILY_BOOLEAN_NESTING,
            OPERAND_CLASS_NONE,
            {
                "diagnostic": "truncated_boolean_nesting",
                "expected_length": 2,
                "observed_length": length - pos,
            },
            (STATE_EFFECT_DIAGNOSTIC,),
            DECODE_STATUS_MALFORMED_OPERAND,
        )

    subtype = data[pos + 1]
    open_ops = {
        (0x03, 0xA6): ("and", False),
        (0x03, 0xA7): ("and", True),
        (0x03, 0xAE): ("or", False),
        (0x03, 0xAF): ("or", True),
        (0x03, 0xB6): ("xor", False),
        (0x03, 0xB7): ("xor", True),
        (0xBA, 0x00): ("and", False),
        (0xBA, 0x01): ("and", True),
        (0xBB, 0x00): ("or", False),
        (0xBB, 0x01): ("or", True),
        (0xBB, 0x02): ("xor", False),
        (0xBB, 0x03): ("xor", True),
        (0xFF, 0xF3): ("or", True),
        (0xFF, 0xF4): ("xor", False),
        (0xFF, 0xF5): ("xor", True),
    }
    entry = open_ops.get((b0, subtype))
    if entry is not None:
        operator, negated = entry
        return _make_decode_result(
            block_id,
            start_offset + pos,
            2,
            INSTRUCTION_FAMILY_BOOLEAN_NESTING,
            OPERAND_CLASS_NONE,
            {
                "operation": "open",
                "operator": operator,
                "negated": negated,
                "nesting_delta": 1,
            },
            (STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
            DECODE_STATUS_DECODED,
        )

    if (b0, subtype) in (
        (0x03, 0xBC),
        (0x03, 0xBD),
        (0x03, 0xBE),
        (0xBB, 0x04),
        (0xBF, 0x00),
    ):
        return _make_decode_result(
            block_id,
            start_offset + pos,
            2,
            INSTRUCTION_FAMILY_BOOLEAN_NESTING,
            OPERAND_CLASS_NONE,
            {"operation": "close", "nesting_delta": -1},
            (STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
            DECODE_STATUS_DECODED,
        )

    if b0 == 0xBA:
        return _make_decode_result(
            block_id,
            start_offset + pos,
            2,
            INSTRUCTION_FAMILY_BOOLEAN_NESTING,
            OPERAND_CLASS_NONE,
            {
                "diagnostic": "unsupported_boolean_nesting_subtype",
                "subtype": subtype,
            },
            (STATE_EFFECT_DIAGNOSTIC,),
            DECODE_STATUS_UNSUPPORTED_ENCODING,
        )

    return None


def _normalized_no_op(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0

    if b0 in (0x00, 0x0D) or (b0 == 0xFF and b1 == 0xFF):
        return _make_decode_result(
            block_id,
            start_offset + pos,
            2 if pos + 1 < length else 1,
            INSTRUCTION_FAMILY_NO_OP,
            OPERAND_CLASS_NONE,
            {},
            (STATE_EFFECT_PC,)
            if pos + 1 < length else (STATE_EFFECT_DIAGNOSTIC,),
            DECODE_STATUS_DECODED
            if pos + 1 < length else DECODE_STATUS_MALFORMED_OPERAND,
        )

    if b0 == 0x79 and b1 == 0x00:
        decoded = _decode_one(data, pos, length)
        if decoded is None:
            return _make_decode_result(
                block_id,
                start_offset + pos,
                length - pos,
                INSTRUCTION_FAMILY_NO_OP,
                OPERAND_CLASS_NONE,
                {},
                (STATE_EFFECT_DIAGNOSTIC,),
                DECODE_STATUS_MALFORMED_OPERAND,
            )
        _insn, nbytes = decoded
        return _make_decode_result(
            block_id,
            start_offset + pos,
            nbytes,
            INSTRUCTION_FAMILY_NO_OP,
            OPERAND_CLASS_NONE,
            {},
            (STATE_EFFECT_PC,),
            DECODE_STATUS_DECODED,
        )

    return None


def _normalized_bit_write(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0

    if 0x80 <= b0 <= 0xB7:
        return _normalized_short_m_bit_write(
            data, pos, length, block_id, start_offset, b0, b1)

    if 0xC0 <= b0 <= 0xF7 and b0 not in _TIMER_COUNTER_OPS:
        return _normalized_short_ea_bit_write(
            data, pos, length, block_id, start_offset, b0, b1)

    if b0 == 0x79:
        return _normalized_79_bit_write(
            data, pos, length, block_id, start_offset, b1)

    if b0 == 0x41:
        return _normalized_41_direct_bit_write(
            data, pos, length, block_id, start_offset, b1)

    if b0 == 0x09:
        return _normalized_high_address_bit_write(
            data, pos, length, block_id, start_offset, b0, b1)

    return None


def _normalized_short_m_bit_write(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
    b1: int,
) -> Optional[InstructionDecodeResult]:
    mnem = _BITOP_M.get(b0 & 0xF8)
    if mnem not in _WRITE_BIT_MNEMONICS:
        return None
    if pos + 1 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)
    return _bit_write_result(
        block_id, start_offset + pos, 2, "M", b1, b0 & 0x07)


def _normalized_short_ea_bit_write(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
    b1: int,
) -> Optional[InstructionDecodeResult]:
    mnem = _BITOP_EAQ.get(b0 & 0xF8)
    if mnem not in _WRITE_BIT_MNEMONICS:
        return None
    if pos + 1 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)
    area = "A" if b1 & 0x80 else "E"
    byte_addr = b1 & 0x7F if area == "A" else b1
    return _bit_write_result(
        block_id, start_offset + pos, 2, area, byte_addr, b0 & 0x07)


def _normalized_79_bit_write(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    op_code: int,
) -> Optional[InstructionDecodeResult]:
    if pos + 3 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)

    operand_word = struct.unpack_from(">H", data, pos + 2)[0]
    if (
        _decode_79_ar_indirect_bit(op_code, operand_word)
        or _decode_79_ar2_dix_bit(op_code, operand_word)
    ):
        return None

    mnem = _BITOP_79.get(op_code)
    if mnem is None:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, 4, DECODE_STATUS_UNSUPPORTED_ENCODING)
    if mnem not in _WRITE_BIT_MNEMONICS:
        return None

    area_code = (operand_word >> 12) & 0x07
    byte_addr = (operand_word >> 3) & 0x1FF
    bit_n = operand_word & 0x07
    return _bit_write_result(
        block_id,
        start_offset + pos,
        4,
        _normalized_bit_area(area_code, mnem),
        byte_addr,
        bit_n,
    )


def _normalized_41_direct_bit_write(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    subtype: int,
) -> Optional[InstructionDecodeResult]:
    if subtype not in (0x46, 0x47, 0x56, 0x57):
        return None
    if pos + 3 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)
    byte_addr = struct.unpack_from(">H", data, pos + 2)[0]
    area = "DBX" if subtype in (0x46, 0x47) else "DIX"
    return _bit_write_result(
        block_id, start_offset + pos, 4, area, byte_addr, subtype & 0x07)


def _normalized_high_address_bit_write(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    prefix: int,
    subtype: int,
) -> Optional[InstructionDecodeResult]:
    if subtype & 0x08 or not (
        0x10 <= (subtype & 0xF0) <= 0x60
        or 0x90 <= (subtype & 0xF0) <= 0xE0
    ):
        return None
    if prefix != 0x09:
        return None
    decoded = _decode_one(data, pos, length)
    if decoded is None and pos + 3 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)
    if decoded is None:
        return None
    insn, nbytes = decoded
    if nbytes != 4 or insn.mnemonic not in _WRITE_BIT_MNEMONICS:
        return None

    area_selector = subtype & 0xF0
    area_code = (area_selector >> 4) if area_selector < 0x80 else (area_selector >> 4) - 8
    byte_addr = struct.unpack_from(">H", data, pos + 2)[0]
    return _bit_write_result(
        block_id,
        start_offset + pos,
        4,
        _normalized_bit_area(area_code, insn.mnemonic),
        byte_addr,
        subtype & 0x07,
    )


def _normalized_bit_read(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0

    if 0x80 <= b0 <= 0xB7:
        return _normalized_short_m_bit_read(
            data, pos, length, block_id, start_offset, b0, b1)

    if 0xC0 <= b0 <= 0xF7 and b0 not in _TIMER_COUNTER_OPS:
        return _normalized_short_ea_bit_read(
            data, pos, length, block_id, start_offset, b0, b1)

    if b0 == 0x79:
        return _normalized_79_bit_read(
            data, pos, length, block_id, start_offset, b1)

    if b0 == 0x01:
        return _normalized_high_address_bit_read(
            data, pos, length, block_id, start_offset, b0, b1)

    if b0 == 0x15:
        return _normalized_local_bit_read(
            data, pos, length, block_id, start_offset, b1)

    return None


def _normalized_short_m_bit_read(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
    b1: int,
) -> Optional[InstructionDecodeResult]:
    mnem = _BITOP_M.get(b0 & 0xF8)
    if mnem not in _READ_BIT_MNEMONICS:
        return None
    if pos + 1 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)
    return _bit_read_result(
        block_id, start_offset + pos, 2, "M", b1, b0 & 0x07)


def _normalized_short_ea_bit_read(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
    b1: int,
) -> Optional[InstructionDecodeResult]:
    mnem = _BITOP_EAQ.get(b0 & 0xF8)
    if mnem not in _READ_BIT_MNEMONICS:
        return None
    if pos + 1 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)
    area = "A" if b1 & 0x80 else "E"
    byte_addr = b1 & 0x7F if area == "A" else b1
    return _bit_read_result(
        block_id, start_offset + pos, 2, area, byte_addr, b0 & 0x07)


def _normalized_local_bit_read(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b1: int,
) -> InstructionDecodeResult:
    if pos + 1 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)
    return _bit_read_result(
        block_id, start_offset + pos, 2, "L", b1 >> 3, b1 & 0x07)


def _normalized_79_bit_read(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    op_code: int,
) -> Optional[InstructionDecodeResult]:
    if pos + 3 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)

    if _decode_79_ar_indirect_bit(
        op_code, struct.unpack_from(">H", data, pos + 2)[0]
    ) or _decode_79_ar2_dix_bit(
        op_code, struct.unpack_from(">H", data, pos + 2)[0]
    ):
        return None

    mnem = _BITOP_79.get(op_code)
    if mnem is None:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, 4, DECODE_STATUS_UNSUPPORTED_ENCODING)
    if mnem not in _READ_BIT_MNEMONICS:
        return None

    operand_word = struct.unpack_from(">H", data, pos + 2)[0]
    area_code = (operand_word >> 12) & 0x07
    byte_addr = (operand_word >> 3) & 0x1FF
    bit_n = operand_word & 0x07
    return _bit_read_result(
        block_id,
        start_offset + pos,
        4,
        _normalized_bit_area(area_code, mnem),
        byte_addr,
        bit_n,
    )


def _normalized_high_address_bit_read(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    prefix: int,
    subtype: int,
) -> Optional[InstructionDecodeResult]:
    if subtype & 0x08 or not (
        0x10 <= (subtype & 0xF0) <= 0x70
        or 0x90 <= (subtype & 0xF0) <= 0xE0
    ):
        return None
    if pos + 3 >= length:
        return _bit_diagnostic_result(
            block_id, start_offset + pos, length - pos, DECODE_STATUS_MALFORMED_OPERAND)
    if prefix != 0x01:
        return None
    decoded = _decode_one(data, pos, length)
    if decoded is None:
        return None
    insn, nbytes = decoded
    if nbytes != 4 or insn.mnemonic not in _READ_BIT_MNEMONICS:
        return None

    area_selector = subtype & 0xF0
    area_code = (area_selector >> 4) if area_selector < 0x80 else (area_selector >> 4) - 8
    byte_addr = struct.unpack_from(">H", data, pos + 2)[0]
    return _bit_read_result(
        block_id,
        start_offset + pos,
        4,
        _normalized_bit_area(area_code, "O"),
        byte_addr,
        subtype & 0x07,
    )


def _normalized_bit_area(area_code: int, mnem: str) -> str:
    if area_code == 0x00:
        return "A" if mnem in _WRITE_MNEMONICS else "E"
    names = AREA_CODES.get(area_code)
    if names is None:
        return f"?AREA{area_code}"
    return names[0]


def _bit_read_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    area: str,
    byte_addr: int,
    bit_n: int,
) -> InstructionDecodeResult:
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_BIT_LOGIC,
        OPERAND_CLASS_MEMORY,
        {
            "area": area,
            "byte_offset": byte_addr,
            "bit_offset": bit_n,
            "addressing": "direct",
        },
        (STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        DECODE_STATUS_DECODED,
    )


def _bit_write_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    area: str,
    byte_addr: int,
    bit_n: int,
) -> InstructionDecodeResult:
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_SET_RESET_ASSIGN,
        OPERAND_CLASS_MEMORY,
        {
            "area": area,
            "byte_offset": byte_addr,
            "bit_offset": bit_n,
            "addressing": "direct",
        },
        (STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD, STATE_EFFECT_MEMORY),
        DECODE_STATUS_DECODED,
    )


def _bit_diagnostic_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    decode_status: str,
) -> InstructionDecodeResult:
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_BIT_LOGIC,
        OPERAND_CLASS_MEMORY,
        {},
        (STATE_EFFECT_DIAGNOSTIC,),
        decode_status,
    )


def _normalized_math_compare(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0

    result = _normalized_arithmetic(
        data, pos, length, block_id, start_offset, b0, b1)
    if result is not None:
        return result

    result = _normalized_word_logic(
        pos, length, block_id, start_offset, b0, b1)
    if result is not None:
        return result

    return _normalized_comparison(
        pos, length, block_id, start_offset, b0, b1)


def _normalized_arithmetic(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
    b1: int,
) -> Optional[InstructionDecodeResult]:
    if b0 == 0x30 and b1 == 0x05:
        if pos + 3 >= length:
            return _math_compare_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                INSTRUCTION_FAMILY_ARITHMETIC,
                DECODE_STATUS_MALFORMED_OPERAND)
        literal = struct.unpack_from(">h", data, pos + 2)[0]
        return _make_decode_result(
            block_id,
            start_offset + pos,
            4,
            INSTRUCTION_FAMILY_ARITHMETIC,
            OPERAND_CLASS_IMMEDIATE,
            {
                "operation": "+",
                "literal": literal,
                "literal_width_bits": 16,
                "target": "ACCU1",
            },
            (
                STATE_EFFECT_PC,
                STATE_EFFECT_STATUS_WORD,
                STATE_EFFECT_ACCUMULATOR,
            ),
            DECODE_STATUS_DECODED,
        )

    if b0 != 0x60:
        return None

    if pos + 1 >= length:
        return _math_compare_diagnostic_result(
            block_id, start_offset + pos, length - pos,
            INSTRUCTION_FAMILY_ARITHMETIC,
            DECODE_STATUS_MALFORMED_OPERAND)

    if b1 == 0x05:
        return None

    operation = _MATH_60.get(b1)
    if operation is None:
        return None

    normalized_operands = {
        "operation": operation,
        "numeric_type": _ARITHMETIC_NUMERIC_TYPES[operation],
        "target": "ACCU1",
    }
    normalized_operands["source"] = (
        "ACCU2" if operation in _ARITHMETIC_BINARY_OPS else "ACCU1"
    )
    return _make_decode_result(
        block_id,
        start_offset + pos,
        2,
        INSTRUCTION_FAMILY_ARITHMETIC,
        OPERAND_CLASS_NONE,
        normalized_operands,
        (
            STATE_EFFECT_PC,
            STATE_EFFECT_STATUS_WORD,
            STATE_EFFECT_ACCUMULATOR,
        ),
        DECODE_STATUS_DECODED,
    )


def _normalized_word_logic(
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
    b1: int,
) -> Optional[InstructionDecodeResult]:
    operation = None

    if b0 == 0x68:
        if pos + 1 >= length:
            return None
        operation = _EXTENDED_68_FULL.get(b1)
        if operation is None and 0x40 <= b1 <= 0x4A:
            return _math_compare_diagnostic_result(
                block_id, start_offset + pos, 2,
                INSTRUCTION_FAMILY_WORD_LOGIC,
                DECODE_STATUS_UNSUPPORTED_ENCODING)
    else:
        operation = _WORD_LOGIC_SHORT.get((b0, b1))

    if operation not in _WORD_LOGIC_OPS:
        return None

    return _make_decode_result(
        block_id,
        start_offset + pos,
        2,
        INSTRUCTION_FAMILY_WORD_LOGIC,
        OPERAND_CLASS_NONE,
        {
            "operation": operation,
            "width_bits": 32 if operation.endswith("D") else 16,
            "left": "ACCU2",
            "right": "ACCU1",
            "target": "ACCU1",
        },
        (
            STATE_EFFECT_PC,
            STATE_EFFECT_STATUS_WORD,
            STATE_EFFECT_ACCUMULATOR,
        ),
        DECODE_STATUS_DECODED,
    )


def _normalized_comparison(
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
    b1: int,
) -> Optional[InstructionDecodeResult]:
    numeric_type = _COMPARE_NUMERIC_TYPES.get(b0)
    if numeric_type is None:
        return None

    if pos + 1 >= length:
        return _math_compare_diagnostic_result(
            block_id, start_offset + pos, length - pos,
            INSTRUCTION_FAMILY_COMPARISON,
            DECODE_STATUS_MALFORMED_OPERAND)

    operator = _COMPARE_OPERATORS.get(b1)
    if operator is None:
        operator = _COMPARE_ALIASES.get(b0, {}).get(b1)
    if operator is None:
        return None

    return _make_decode_result(
        block_id,
        start_offset + pos,
        2,
        INSTRUCTION_FAMILY_COMPARISON,
        OPERAND_CLASS_NONE,
        {
            "operator": operator,
            "numeric_type": numeric_type,
            "left": "ACCU2",
            "right": "ACCU1",
        },
        (STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
        DECODE_STATUS_DECODED,
    )


def _math_compare_diagnostic_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    instruction_family: str,
    decode_status: str,
) -> InstructionDecodeResult:
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        instruction_family,
        OPERAND_CLASS_NONE,
        {},
        (STATE_EFFECT_DIAGNOSTIC,),
        decode_status,
    )


def _normalized_load_transfer(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0

    immediate = _normalized_immediate_load(
        data, pos, length, block_id, start_offset, b0, b1)
    if immediate is not None:
        return immediate

    timer_counter = _normalized_timer_counter(
        data, pos, length, block_id, start_offset, b0)
    if timer_counter is not None:
        return timer_counter

    memory = _normalized_memory_load_transfer(
        data, pos, length, block_id, start_offset, b0, b1)
    if memory is not None:
        return memory

    return None


def _normalized_db_open(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0

    if b0 == 0x20:
        if pos + 1 >= length:
            return _db_open_diagnostic_result(block_id, start_offset + pos, length - pos)
        if b1 in (0x00, 0x01):
            return _normalized_extended_db_open(
                data, pos, length, block_id, start_offset, b1)
        return _db_open_result(
            block_id, start_offset + pos, 2, b1, "DB1", "shared")

    if b0 == 0x7F and b1 in (0x00, 0x01):
        return _normalized_extended_db_open(
            data, pos, length, block_id, start_offset, b1)

    return None


def _normalized_call(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0

    short_call = _SHORT_CALL_OPS.get(b0)
    if short_call is not None:
        call_kind, block_type = short_call
        if pos + 1 >= length:
            return _call_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                {
                    "call_kind": call_kind,
                    "block_type": block_type,
                    "diagnostic": "truncated_block_operand",
                },
                DECODE_STATUS_MALFORMED_OPERAND,
            )
        nbytes = 2
        if block_type == "FC":
            nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 2)
        return _call_result(
            block_id, start_offset + pos, nbytes, call_kind, block_type, b1)

    if b0 == 0x7F:
        call = _7F_CALL_OPS.get(b1)
        if call is None:
            return None
        call_kind, block_type = call
        if pos + 3 >= length:
            return _call_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                {
                    "call_kind": call_kind,
                    "block_type": block_type,
                    "diagnostic": "truncated_block_operand",
                },
                DECODE_STATUS_MALFORMED_OPERAND,
            )
        block_num = struct.unpack_from(">H", data, pos + 2)[0]
        nbytes = 4
        if block_type in ("FC", "SFC"):
            nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 4)
        return _call_result(
            block_id, start_offset + pos, nbytes, call_kind, block_type, block_num)

    if b0 == 0x7A:
        if pos + 3 >= length:
            return _call_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                {"diagnostic": "truncated_block_operand"},
                DECODE_STATUS_MALFORMED_OPERAND,
            )
        block_type = _BLOCK_TYPE_CODES.get(b1 & 0x0F)
        if block_type not in ("FC", "FB", "SFC", "SFB"):
            return _call_diagnostic_result(
                block_id, start_offset + pos, 4,
                {
                    "addressing": "direct",
                    "diagnostic": DIAG_UNSUPPORTED_INSTRUCTION_ENCODING,
                },
                DECODE_STATUS_UNSUPPORTED_ENCODING,
            )
        block_num = struct.unpack_from(">H", data, pos + 2)[0]
        call_kind = "conditional" if (b1 & 0x40) else "unconditional"
        return _call_result(
            block_id, start_offset + pos, 4, call_kind, block_type, block_num)

    if b0 == 0xFF:
        call = _FF_CALL_OPS.get(b1)
        if call is None:
            return None
        call_kind, block_type, has_instance_db = call
        required_len = 6 if has_instance_db else 4
        if pos + required_len - 1 >= length:
            return _call_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                {
                    "call_kind": call_kind,
                    "block_type": block_type,
                    "diagnostic": "truncated_block_operand",
                },
                DECODE_STATUS_MALFORMED_OPERAND,
            )
        block_num = struct.unpack_from(">H", data, pos + 2)[0]
        instance_db = None
        if has_instance_db:
            instance_db = struct.unpack_from(">H", data, pos + 4)[0]
        return _call_result(
            block_id,
            start_offset + pos,
            required_len,
            call_kind,
            block_type,
            block_num,
            instance_db,
        )

    if b0 == 0xFB and b1 == 0x74:
        if pos + 3 >= length:
            return _call_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                {
                    "call_kind": "unconditional",
                    "block_type": "SFC",
                    "diagnostic": "truncated_block_operand",
                },
                DECODE_STATUS_MALFORMED_OPERAND,
            )
        block_num = struct.unpack_from(">H", data, pos + 2)[0]
        nbytes = _consume_fb_display_pointer_list(data, pos, length)
        return _call_result(
            block_id,
            start_offset + pos,
            nbytes,
            "unconditional",
            "SFC",
            block_num,
        )

    return None


def _call_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    call_kind: str,
    block_type: str,
    block_number: int,
    instance_db_number: Optional[int] = None,
) -> InstructionDecodeResult:
    operands = {
        "call_kind": call_kind,
        "block_type": block_type,
        "block_number": block_number,
        "addressing": "direct",
    }
    effects = [STATE_EFFECT_PC, STATE_EFFECT_CALL_STACK]
    if call_kind == "conditional":
        effects.append(STATE_EFFECT_STATUS_WORD)
    if instance_db_number is not None:
        operands["instance_db_type"] = "DB"
        operands["instance_db_number"] = instance_db_number
        effects.append(STATE_EFFECT_DB_REGISTER)

    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_CALL,
        OPERAND_CLASS_BLOCK,
        operands,
        tuple(effects),
        DECODE_STATUS_DECODED,
    )


def _call_diagnostic_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    normalized_operands,
    decode_status: str,
) -> InstructionDecodeResult:
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_CALL,
        OPERAND_CLASS_BLOCK,
        normalized_operands,
        (STATE_EFFECT_DIAGNOSTIC,),
        decode_status,
    )


def _normalized_extended_db_open(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    subtype: int,
) -> InstructionDecodeResult:
    if pos + 3 >= length:
        return _db_open_diagnostic_result(block_id, start_offset + pos, length - pos)

    block_num = struct.unpack_from(">H", data, pos + 2)[0]
    if subtype == 0x01:
        return _db_open_result(
            block_id, start_offset + pos, 4, block_num, "DB2", "instance")
    return _db_open_result(
        block_id, start_offset + pos, 4, block_num, "DB1", "shared")


def _db_open_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    block_number: int,
    db_register: str,
    db_kind: str,
) -> InstructionDecodeResult:
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_DB_OPEN,
        OPERAND_CLASS_BLOCK,
        {
            "block_type": "DB",
            "block_number": block_number,
            "db_register": db_register,
            "db_kind": db_kind,
            "addressing": "direct",
        },
        (STATE_EFFECT_PC, STATE_EFFECT_DB_REGISTER),
        DECODE_STATUS_DECODED,
    )


def _db_open_diagnostic_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
) -> InstructionDecodeResult:
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_DB_OPEN,
        OPERAND_CLASS_BLOCK,
        {"diagnostic": "truncated_block_operand"},
        (STATE_EFFECT_DIAGNOSTIC,),
        DECODE_STATUS_MALFORMED_OPERAND,
    )


def _normalized_immediate_load(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
    b1: int,
) -> Optional[InstructionDecodeResult]:
    if b0 == 0x28:
        if pos + 1 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_IMMEDIATE, DECODE_STATUS_MALFORMED_OPERAND)
        text = f"B#16#{b1:02X}"
        return _immediate_load_result(
            block_id,
            start_offset + pos,
            2,
            {"literal_kind": "byte", "value": b1, "text": text},
        )

    if b0 == 0x30 and b1 == 0x01:
        if pos + 3 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_IMMEDIATE, DECODE_STATUS_MALFORMED_OPERAND)
        value = struct.unpack_from(">H", data, pos + 2)[0]
        text = f"W#16#{value:04X}"
        return _immediate_load_result(
            block_id,
            start_offset + pos,
            4,
            {
                "literal_kind": "word_hex",
                "value": value,
                "text": text,
                "width": "word",
            },
        )

    if b0 == 0x30 and b1 == 0x03:
        if pos + 3 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_IMMEDIATE, DECODE_STATUS_MALFORMED_OPERAND)
        value = struct.unpack_from(">h", data, pos + 2)[0]
        return _immediate_load_result(
            block_id,
            start_offset + pos,
            4,
            {"literal_kind": "int", "value": value, "width": "word"},
        )

    if b0 == 0x38 and b1 in (0x00, 0x04, 0x06):
        if pos + 5 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_IMMEDIATE, DECODE_STATUS_MALFORMED_OPERAND)
        value = struct.unpack_from(">I", data, pos + 2)[0]
        text = f"DW#16#{value:08X}"
        return _immediate_load_result(
            block_id,
            start_offset + pos,
            6,
            {
                "literal_kind": "dword_hex",
                "value": value,
                "text": text,
                "width": "dword",
            },
        )

    if b0 == 0x38 and b1 == 0x02:
        if pos + 5 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_IMMEDIATE, DECODE_STATUS_MALFORMED_OPERAND)
        value = struct.unpack_from(">i", data, pos + 2)[0]
        return _immediate_load_result(
            block_id,
            start_offset + pos,
            6,
            {"literal_kind": "dint", "value": value, "width": "dword"},
        )

    if b0 == 0x60 and b1 == 0x05:
        if pos + 5 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_IMMEDIATE, DECODE_STATUS_MALFORMED_OPERAND)
        value = struct.unpack_from(">I", data, pos + 2)[0]
        text = f"DW#16#{value:08X}"
        return _immediate_load_result(
            block_id,
            start_offset + pos,
            6,
            {
                "literal_kind": "dword_hex",
                "value": value,
                "text": text,
                "width": "dword",
            },
        )

    return None


def _normalized_timer_counter(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
) -> Optional[InstructionDecodeResult]:
    if b0 == 0xBF:
        return _normalized_bf_timer_counter(
            data, pos, length, block_id, start_offset)

    entry = _TIMER_COUNTER_OPS.get(b0)
    if entry is None:
        return None

    mnem, tc = entry
    operand_class = OPERAND_CLASS_TIMER if tc == "T" else OPERAND_CLASS_COUNTER
    if pos + 1 >= length:
        return _load_transfer_diagnostic_result(
            block_id, start_offset + pos, length - pos,
            operand_class, DECODE_STATUS_MALFORMED_OPERAND)

    kind = "timer" if tc == "T" else "counter"
    normalized_operands = {
        "kind": kind,
        "index": data[pos + 1],
        "addressing": "direct",
    }

    if mnem in _TIMER_COUNTER_LOAD_MNEMONICS:
        normalized_operands["direction"] = "load"
        return _make_decode_result(
            block_id,
            start_offset + pos,
            2,
            INSTRUCTION_FAMILY_LOAD_TRANSFER,
            operand_class,
            normalized_operands,
            (STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
            DECODE_STATUS_DECODED,
        )

    bit_operation = _TIMER_COUNTER_BIT_OPERATION_NAMES.get(mnem)
    if bit_operation is not None:
        normalized_operands["operation"] = bit_operation
        return _make_decode_result(
            block_id,
            start_offset + pos,
            2,
            INSTRUCTION_FAMILY_BIT_LOGIC,
            operand_class,
            normalized_operands,
            (STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
            DECODE_STATUS_DECODED,
        )

    operation = _TIMER_COUNTER_OPERATION_NAMES.get((mnem, tc))
    if operation is None:
        return None

    normalized_operands["operation"] = operation
    return _make_decode_result(
        block_id,
        start_offset + pos,
        2,
        INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class,
        normalized_operands,
        (
            STATE_EFFECT_PC,
            STATE_EFFECT_STATUS_WORD,
            STATE_EFFECT_TIMER_COUNTER,
        ),
        DECODE_STATUS_DECODED,
    )


def _normalized_bf_timer_counter(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
) -> Optional[InstructionDecodeResult]:
    if pos + 1 >= length:
        return None

    b1 = data[pos + 1]

    if _is_bf00_parenthesis_guard(data, pos, length):
        return None

    lw_indexed = _BF_TIMER_COUNTER_LW_INDEXED_OPS.get(b1)
    if lw_indexed is not None:
        mnem, tc = lw_indexed
    else:
        tc = "T" if (b1 & 0x80) == 0 else "Z"
        mnem = _BF_TIMER_COUNTER_DIRECT_OPS.get(b1 & 0x7F)

    operand_class = OPERAND_CLASS_TIMER if tc == "T" else OPERAND_CLASS_COUNTER
    if pos + 3 >= length:
        return _load_transfer_diagnostic_result(
            block_id, start_offset + pos, length - pos,
            operand_class, DECODE_STATUS_MALFORMED_OPERAND)

    operand_word = struct.unpack_from(">H", data, pos + 2)[0]
    kind = "timer" if tc == "T" else "counter"
    normalized_operands = {
        "kind": kind,
        "addressing": "local-indirect" if lw_indexed is not None else "direct",
    }
    if lw_indexed is not None:
        normalized_operands["index_source"] = "LW"
        normalized_operands["local_word_offset"] = operand_word
    else:
        normalized_operands["index"] = operand_word

    if mnem is None:
        normalized_operands["subtype"] = b1
        return _make_decode_result(
            block_id,
            start_offset + pos,
            4,
            INSTRUCTION_FAMILY_BIT_LOGIC
            if 0x09 <= (b1 & 0x7F) <= 0x0E
            else INSTRUCTION_FAMILY_LOAD_TRANSFER,
            operand_class,
            normalized_operands,
            (STATE_EFFECT_DIAGNOSTIC,),
            DECODE_STATUS_UNSUPPORTED_ENCODING,
        )
    if lw_indexed is None and not _is_bf_direct_timer_counter_op_valid(mnem, tc):
        normalized_operands = {
            "kind": kind,
            "addressing": "direct",
            "subtype": b1,
        }
        return _make_decode_result(
            block_id,
            start_offset + pos,
            4,
            INSTRUCTION_FAMILY_LOAD_TRANSFER,
            operand_class,
            normalized_operands,
            (STATE_EFFECT_DIAGNOSTIC,),
            DECODE_STATUS_UNSUPPORTED_ENCODING,
        )

    if mnem in _TIMER_COUNTER_LOAD_MNEMONICS:
        normalized_operands["direction"] = "load"
        return _make_decode_result(
            block_id,
            start_offset + pos,
            4,
            INSTRUCTION_FAMILY_LOAD_TRANSFER,
            operand_class,
            normalized_operands,
            (STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
            DECODE_STATUS_DECODED,
        )

    bit_operation = _TIMER_COUNTER_BIT_OPERATION_NAMES.get(mnem)
    if bit_operation is not None:
        normalized_operands["operation"] = bit_operation
        return _make_decode_result(
            block_id,
            start_offset + pos,
            4,
            INSTRUCTION_FAMILY_BIT_LOGIC,
            operand_class,
            normalized_operands,
            (STATE_EFFECT_PC, STATE_EFFECT_STATUS_WORD),
            DECODE_STATUS_DECODED,
        )

    normalized_operands["operation"] = (
        _TIMER_COUNTER_OPERATION_NAMES.get((mnem, tc)) or mnem.lower()
    )
    return _make_decode_result(
        block_id,
        start_offset + pos,
        4,
        INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class,
        normalized_operands,
        (
            STATE_EFFECT_PC,
            STATE_EFFECT_STATUS_WORD,
            STATE_EFFECT_TIMER_COUNTER,
        ),
        DECODE_STATUS_DECODED,
    )


def _normalized_memory_load_transfer(
    data: bytes,
    pos: int,
    length: int,
    block_id,
    start_offset: int,
    b0: int,
    b1: int,
) -> Optional[InstructionDecodeResult]:
    if b0 in _MEM_BYTE_OPS:
        if pos + 1 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_MEMORY, DECODE_STATUS_MALFORMED_OPERAND)
        mnem, width = _MEM_BYTE_OPS[b0]
        return _memory_load_transfer_result(
            block_id, start_offset + pos, 2, mnem, "M", width, b1)

    if b0 in _LOCAL_BYTE_OPS:
        if pos + 1 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_MEMORY, DECODE_STATUS_MALFORMED_OPERAND)
        return _memory_load_transfer_result(
            block_id, start_offset + pos, 2, _LOCAL_BYTE_OPS[b0], "L", 1, b1)

    if b0 in _PERIPHERAL_BYTE_OPS:
        if pos + 1 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_MEMORY, DECODE_STATUS_MALFORMED_OPERAND)
        mnem, area, width = _PERIPHERAL_BYTE_OPS[b0]
        return _memory_load_transfer_result(
            block_id, start_offset + pos, 2, mnem, area, width, b1)

    if b0 in _IQ_BYTE_OPS or (b0 in (0x51, 0x59) and b1 != 0x00):
        if pos + 1 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_MEMORY, DECODE_STATUS_MALFORMED_OPERAND)
        if b0 in _IQ_BYTE_OPS:
            mnem, width = _IQ_BYTE_OPS[b0]
        elif b0 == 0x51:
            mnem, width = "T", 2
        else:
            mnem, width = "T", 4
        area = "Q" if b1 & 0x80 else "I"
        byte_addr = b1 & 0x7F if area == "Q" else b1
        return _memory_load_transfer_result(
            block_id, start_offset + pos, 2, mnem, area, width, byte_addr)

    if b0 == 0x41 and b1 in _EXTENDED_41_LOAD_TRANSFER:
        if pos + 3 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_MEMORY, DECODE_STATUS_MALFORMED_OPERAND)
        mnem, area, width = _EXTENDED_41_LOAD_TRANSFER[b1]
        byte_addr = struct.unpack_from(">H", data, pos + 2)[0]
        return _memory_load_transfer_result(
            block_id, start_offset + pos, 4, mnem, area, width, byte_addr)

    if b0 == 0x7E:
        if pos + 3 >= length:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, length - pos,
                OPERAND_CLASS_MEMORY, DECODE_STATUS_MALFORMED_OPERAND)
        entry = _BYTEOP_7E.get(b1)
        if entry is None:
            return _load_transfer_diagnostic_result(
                block_id, start_offset + pos, 4,
                OPERAND_CLASS_MEMORY, DECODE_STATUS_UNSUPPORTED_ENCODING)
        mnem, width = entry
        operand_word = struct.unpack_from(">H", data, pos + 2)[0]
        area_code = (operand_word >> 12) & 0x07
        byte_addr = operand_word & 0x0FFF
        area = _normalized_memory_area(area_code, mnem)
        return _memory_load_transfer_result(
            block_id, start_offset + pos, 4, mnem, area, width, byte_addr)

    return None


def _normalized_memory_area(area_code: int, mnem: str) -> str:
    read_area, write_area = _AREA_CODE_NORMALIZED.get(
        area_code, (f"?AREA{area_code}", f"?AREA{area_code}"))
    return write_area if mnem == "T" else read_area


def _memory_load_transfer_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    mnemonic: str,
    area: str,
    width: int,
    byte_addr: int,
) -> InstructionDecodeResult:
    direction = "transfer" if mnemonic == "T" else "load"
    state_effects = (
        (STATE_EFFECT_PC, STATE_EFFECT_MEMORY)
        if direction == "transfer"
        else (STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR)
    )
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_LOAD_TRANSFER,
        OPERAND_CLASS_MEMORY,
        {
            "area": area,
            "width": _WIDTH_NAMES[width],
            "byte_offset": byte_addr,
            "addressing": "direct",
            "direction": direction,
        },
        state_effects,
        DECODE_STATUS_DECODED,
    )


def _immediate_load_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    operands,
) -> InstructionDecodeResult:
    normalized_operands = dict(operands)
    normalized_operands["direction"] = "load"
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_LOAD_TRANSFER,
        OPERAND_CLASS_IMMEDIATE,
        normalized_operands,
        (STATE_EFFECT_PC, STATE_EFFECT_ACCUMULATOR),
        DECODE_STATUS_DECODED,
    )


def _load_transfer_diagnostic_result(
    block_id,
    byte_offset: int,
    instruction_length: int,
    operand_class: str,
    decode_status: str,
) -> InstructionDecodeResult:
    return _make_decode_result(
        block_id,
        byte_offset,
        instruction_length,
        INSTRUCTION_FAMILY_LOAD_TRANSFER,
        operand_class,
        {},
        (STATE_EFFECT_DIAGNOSTIC,),
        decode_status,
    )


def _decode_one(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """
    Decode one MC7 instruction at position `pos`.

    Returns (DisassembledInsn, byte_count) or None if unknown.
    """
    if pos >= length:
        return None

    b0 = data[pos]
    b1 = data[pos + 1] if pos + 1 < length else 0

    # -----------------------------------------------------------------------
    # 0x00 0x00: NOP 0; 0x00 0x01..0xFF: BLD n (display instructions)
    # -----------------------------------------------------------------------
    if b0 == 0x00:
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "NOP", "0"), 2
        return DisassembledInsn(0, b"", "BLD", str(b1)), 2

    # -----------------------------------------------------------------------
    # Bit logic on M area: 0x80..0xB7
    # -----------------------------------------------------------------------
    if 0x80 <= b0 <= 0xB7:
        base = b0 & 0xF8
        bit_n = b0 & 0x07
        mnem = _BITOP_M.get(base)
        if mnem:
            byte_addr = b1
            return DisassembledInsn(0, b"", mnem, f"M {byte_addr}.{bit_n}"), 2

    # -----------------------------------------------------------------------
    # Bit logic on I/Q area: 0xC0..0xF7
    # -----------------------------------------------------------------------
    if 0xC0 <= b0 <= 0xF7 and b0 not in _TIMER_COUNTER_OPS:
        base = b0 & 0xF8
        bit_n = b0 & 0x07
        mnem = _BITOP_EAQ.get(base)
        if mnem:
            # Bit 7 of b1: 0=E (input), 1=A (output)
            if b1 & 0x80:
                area = "A"
                byte_addr = b1 & 0x7F
            else:
                area = "E"
                byte_addr = b1
            return DisassembledInsn(0, b"", mnem, f"{area} {byte_addr}.{bit_n}"), 2

    # -----------------------------------------------------------------------
    # Timer / Counter operations
    # -----------------------------------------------------------------------
    if b0 in _TIMER_COUNTER_OPS:
        mnem, tc = _TIMER_COUNTER_OPS[b0]
        return DisassembledInsn(0, b"", mnem, f"{tc} {b1}"), 2

    # -----------------------------------------------------------------------
    # Memory byte/word/dword load/transfer: 0x0A/0B, 0x12/13, 0x1A/1B
    # -----------------------------------------------------------------------
    if b0 in _MEM_BYTE_OPS:
        mnem, width = _MEM_BYTE_OPS[b0]
        if width == 1:
            return DisassembledInsn(0, b"", mnem, f"MB {b1}"), 2
        elif width == 2:
            return DisassembledInsn(0, b"", mnem, f"MW {b1}"), 2
        else:
            return DisassembledInsn(0, b"", mnem, f"MD {b1}"), 2

    # -----------------------------------------------------------------------
    # Local-data byte load: 0x18 L LB n
    # -----------------------------------------------------------------------
    if b0 in _LOCAL_BYTE_OPS:
        return DisassembledInsn(0, b"", _LOCAL_BYTE_OPS[b0], f"LB {b1}"), 2

    if b0 == 0x15:
        return DisassembledInsn(0, b"", "UN", f"L {b1 >> 3}.{b1 & 0x07}"), 2

    # -----------------------------------------------------------------------
    # I/Q byte/word/dword short load/transfer: 0x4A-0x5B
    # -----------------------------------------------------------------------
    if b0 in _IQ_BYTE_OPS:
        mnem, width = _IQ_BYTE_OPS[b0]
        if b1 & 0x80:
            area = "A"
            addr = b1 & 0x7F
        else:
            area = "E"
            addr = b1
        if width == 1:
            return DisassembledInsn(0, b"", mnem, f"{area}B {addr}"), 2
        elif width == 2:
            return DisassembledInsn(0, b"", mnem, f"{area}W {addr}"), 2
        else:
            return DisassembledInsn(0, b"", mnem, f"{area}D {addr}"), 2

    if b0 == 0x51 and b1 != 0x00:
        area = "A" if b1 & 0x80 else "E"
        addr = b1 & 0x7F
        return DisassembledInsn(0, b"", "T", f"{area}W {addr}"), 2
    if b0 == 0x59 and b1 != 0x00:
        area = "A" if b1 & 0x80 else "E"
        addr = b1 & 0x7F
        return DisassembledInsn(0, b"", "T", f"{area}D {addr}"), 2

    # -----------------------------------------------------------------------
    # Peripheral I/O (2-byte, byte address in b1)
    # -----------------------------------------------------------------------
    if b0 == 0x06:
        return DisassembledInsn(0, b"", "L", f"PEB {b1}"), 2
    if b0 == 0x07:
        return DisassembledInsn(0, b"", "T", f"PAB {b1}"), 2
    if b0 == 0x0E:
        return DisassembledInsn(0, b"", "L", f"PEW {b1}"), 2
    if b0 == 0x0F:
        return DisassembledInsn(0, b"", "T", f"PAW {b1}"), 2
    if b0 == 0x16:
        return DisassembledInsn(0, b"", "L", f"PED {b1}"), 2
    if b0 == 0x17:
        return DisassembledInsn(0, b"", "T", f"PAD {b1}"), 2

    # -----------------------------------------------------------------------
    # BLD (program display) -- 0x10
    # -----------------------------------------------------------------------
    if b0 == 0x10:
        return DisassembledInsn(0, b"", "BLD", str(b1)), 2

    # -----------------------------------------------------------------------
    # INC / DEC -- 0x11, 0x19
    # -----------------------------------------------------------------------
    if b0 == 0x11:
        return DisassembledInsn(0, b"", "INC", str(b1)), 2
    if b0 == 0x19:
        return DisassembledInsn(0, b"", "DEC", str(b1)), 2

    # -----------------------------------------------------------------------
    # Zero-subtype accumulator/conversion operations
    # -----------------------------------------------------------------------
    if b1 == 0x00 and b0 in _ZERO_SUBTYPE_ACCUMULATOR_OPS:
        return DisassembledInsn(0, b"", _ZERO_SUBTYPE_ACCUMULATOR_OPS[b0], ""), 2

    # -----------------------------------------------------------------------
    # L B#16#xx -- 0x28 (8-bit literal load)
    # -----------------------------------------------------------------------
    if b0 == 0x28:
        return DisassembledInsn(0, b"", "L", f"B#16#{b1:02X}"), 2

    # -----------------------------------------------------------------------
    # Block open/call: AUF DB/DI, UC FC/FB/SFC/SFB, CC FC/FB
    # -----------------------------------------------------------------------
    if b0 == 0x20:
        # AUF DB n or AUF DI n
        if b1 == 0x00:
            # 4-byte: AUF DB nnnn
            if pos + 3 < length:
                block_num = struct.unpack_from(">H", data, pos + 2)[0]
                return DisassembledInsn(0, b"", "AUF", f"DB {block_num}"), 4
        elif b1 == 0x01:
            if pos + 3 < length:
                block_num = struct.unpack_from(">H", data, pos + 2)[0]
                return DisassembledInsn(0, b"", "AUF", f"DI {block_num}"), 4
        return DisassembledInsn(0, b"", "AUF", f"DB {b1}"), 2

    if b0 == 0x1D:
        # CC FC n  (conditional call)
        nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 2)
        return DisassembledInsn(0, b"", "CC", f"FC {b1}"), nbytes

    if b0 == 0x3D:
        # UC FC n (unconditional call)
        nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 2)
        return DisassembledInsn(0, b"", "UC", f"FC {b1}"), nbytes

    if b0 == 0x55:
        # CC FB n
        return DisassembledInsn(0, b"", "CC", f"FB {b1}"), 2

    if b0 == 0x75:
        # UC FB n
        return DisassembledInsn(0, b"", "UC", f"FB {b1}"), 2

    # -----------------------------------------------------------------------
    # BE / BEU / BEB -- 0x65
    # -----------------------------------------------------------------------
    if b0 == 0x65:
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "BE", ""), 2
        elif b1 == 0x01:
            return DisassembledInsn(0, b"", "BEA", ""), 2
        else:
            return DisassembledInsn(0, b"", "BE", ""), 2

    # -----------------------------------------------------------------------
    # BEB (conditional block end) -- 0x05
    # -----------------------------------------------------------------------
    if b0 == 0x05:
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "BEB", ""), 2
        return DisassembledInsn(0, b"", "BEB", ""), 2

    # -----------------------------------------------------------------------
    # 0x60 xx -- Math / accumulator operations (2-byte)
    # -----------------------------------------------------------------------
    if b0 == 0x60:
        if b1 == 0x05:
            # Special: 6-byte L DW#16# literal
            if pos + 5 < length:
                val = struct.unpack_from(">I", data, pos + 2)[0]
                return DisassembledInsn(0, b"", "L", f"DW#16#{val:08X}"), 6
        mnem = _MATH_60.get(b1)
        if mnem:
            return DisassembledInsn(0, b"", mnem, ""), 2

    # -----------------------------------------------------------------------
    # 0x68 xx -- Extended operations
    # -----------------------------------------------------------------------
    if b0 == 0x68:
        mnem = _EXTENDED_68_FULL.get(b1)
        if mnem:
            return DisassembledInsn(0, b"", mnem, ""), 2
        # BEB/BEA at 0x68 0x0D/0x1D
        if b1 == 0x0D:
            return DisassembledInsn(0, b"", "BEB", ""), 2
        if b1 == 0x1D:
            return DisassembledInsn(0, b"", "BEB", ""), 2
        if b1 == 0x2D:
            return DisassembledInsn(0, b"", "BEA", ""), 2
        # 0x68 0x00 and other unmapped subtypes: treat as NOP 0.
        # These appear as trailing padding in real OB/FC blocks (evidence:
        # cfad300a reject-log corpus block, 0x68 0x00 at offset 102/106).
        return DisassembledInsn(0, b"", "NOP", "0"), 2

    # -----------------------------------------------------------------------
    # Shift/rotate with count: SLW n, SRW n, etc.
    # -----------------------------------------------------------------------
    if b0 == 0x61:
        return DisassembledInsn(0, b"", "SLW", str(b1)), 2
    if b0 == 0x69:
        return DisassembledInsn(0, b"", "SRW", str(b1)), 2
    if b0 == 0x71:
        return DisassembledInsn(0, b"", "SSD", str(b1)), 2
    if b0 == 0x64:
        return DisassembledInsn(0, b"", "RLD", str(b1)), 2
    if b0 == 0x74:
        return DisassembledInsn(0, b"", "RRD", str(b1)), 2

    # -----------------------------------------------------------------------
    # SLD with count -- 0x29 short form
    # -----------------------------------------------------------------------
    if b0 == 0x29:
        if b1 <= 0x1F:
            return DisassembledInsn(0, b"", "SLD", str(b1)), 2

    # -----------------------------------------------------------------------
    # Comparison: 0x21, 0x31, 0x39
    # -----------------------------------------------------------------------
    if b0 == 0x21:
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "==I", ""), 2
        elif b1 == 0x01:
            return DisassembledInsn(0, b"", "<>I", ""), 2
        elif b1 == 0x02:
            return DisassembledInsn(0, b"", ">I", ""), 2
        elif b1 == 0x03:
            return DisassembledInsn(0, b"", "<I", ""), 2
        elif b1 == 0x04:
            return DisassembledInsn(0, b"", ">=I", ""), 2
        elif b1 == 0x05:
            return DisassembledInsn(0, b"", "<=I", ""), 2
        elif b1 == 0x20:
            return DisassembledInsn(0, b"", ">I", ""), 2
        elif b1 == 0x40:
            return DisassembledInsn(0, b"", ">=I", ""), 2
        elif b1 == 0x60:
            return DisassembledInsn(0, b"", "<>I", ""), 2
        # Extended comparisons (0x21 0x80+ = alternate encoding)
        elif b1 == 0x80:
            return DisassembledInsn(0, b"", "==I", ""), 2
        elif b1 in (0x83, 0xA0):
            return DisassembledInsn(0, b"", "<I", ""), 2
        elif b1 == 0xC0:
            return DisassembledInsn(0, b"", "<=I", ""), 2
        elif b1 == 0x81:
            return DisassembledInsn(0, b"", "<>I", ""), 2
        elif b1 == 0x82:
            return DisassembledInsn(0, b"", ">I", ""), 2
        elif b1 == 0x84:
            return DisassembledInsn(0, b"", ">=I", ""), 2
        elif b1 == 0x85:
            return DisassembledInsn(0, b"", "<=I", ""), 2

    if b0 == 0x31:
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "==R", ""), 2
        elif b1 == 0x01:
            return DisassembledInsn(0, b"", "<>R", ""), 2
        elif b1 == 0x02:
            return DisassembledInsn(0, b"", ">R", ""), 2
        elif b1 == 0x03:
            return DisassembledInsn(0, b"", "<R", ""), 2
        elif b1 == 0x04:
            return DisassembledInsn(0, b"", ">=R", ""), 2
        elif b1 == 0x05:
            return DisassembledInsn(0, b"", "<=R", ""), 2
        elif b1 == 0x5F:
            return DisassembledInsn(0, b"", "<=R", ""), 2
        elif b1 in _CMP_SHORT_FORMS:
            return DisassembledInsn(0, b"", f"{_CMP_SHORT_FORMS[b1]}R", ""), 2

    if b0 == 0x39:
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "==D", ""), 2
        elif b1 == 0x01:
            return DisassembledInsn(0, b"", "<>D", ""), 2
        elif b1 == 0x02:
            return DisassembledInsn(0, b"", ">D", ""), 2
        elif b1 == 0x03:
            return DisassembledInsn(0, b"", "<D", ""), 2
        elif b1 == 0x04:
            return DisassembledInsn(0, b"", ">=D", ""), 2
        elif b1 == 0x05:
            return DisassembledInsn(0, b"", "<=D", ""), 2
        elif b1 in _CMP_SHORT_FORMS:
            return DisassembledInsn(0, b"", f"{_CMP_SHORT_FORMS[b1]}D", ""), 2

    # -----------------------------------------------------------------------
    # Word logic with constant: 0x49, 0x51
    # (0x41 is handled by _decode_41_extended below)
    # -----------------------------------------------------------------------
    if b0 == 0x49 and b1 == 0x00:
        return DisassembledInsn(0, b"", "OW", ""), 2
    if b0 == 0x51 and b1 == 0x00:
        return DisassembledInsn(0, b"", "XOW", ""), 2

    # -----------------------------------------------------------------------
    # 0x30 xx -- 4-byte 16-bit literal load / constant add
    # -----------------------------------------------------------------------
    if b0 == 0x30:
        if pos + 3 < length:
            val16 = struct.unpack_from(">H", data, pos + 2)[0]
            if b1 == 0x01:
                return DisassembledInsn(0, b"", "L", f"W#16#{val16:04X}"), 4
            elif b1 == 0x02:
                # Counter constant — BCD encoded (3 digits, 0-999)
                d0 = val16 & 0x0F
                d1 = (val16 >> 4) & 0x0F
                d2 = (val16 >> 8) & 0x0F
                if d0 <= 9 and d1 <= 9 and d2 <= 9 and (val16 >> 12) == 0:
                    cval = d2 * 100 + d1 * 10 + d0
                    return DisassembledInsn(0, b"", "L", f"C#{cval}"), 4
                return DisassembledInsn(0, b"", "L", f"W#16#{val16:04X}"), 4
            elif b1 == 0x03:
                # Signed 16-bit integer
                signed_val = struct.unpack_from(">h", data, pos + 2)[0]
                return DisassembledInsn(0, b"", "L", str(signed_val)), 4
            elif b1 == 0x05:
                signed_val = struct.unpack_from(">h", data, pos + 2)[0]
                return DisassembledInsn(0, b"", "+", str(signed_val)), 4
            elif b1 == 0x06:
                return DisassembledInsn(0, b"", "L", f"B#({val16 >> 8}, {val16 & 0xFF})"), 4
            elif b1 == 0x07:
                return DisassembledInsn(0, b"", "UW", f"W#16#{val16:04X}"), 4
            elif b1 == 0x08:
                return DisassembledInsn(0, b"", "OW", f"W#16#{val16:04X}"), 4
            elif b1 == 0x09:
                return DisassembledInsn(0, b"", "XOW", f"W#16#{val16:04X}"), 4
            elif b1 == 0x0A:
                # L S5T# time value
                return _decode_s5time(val16), 4
            else:
                return DisassembledInsn(0, b"", "L", f"W#16#{val16:04X}"), 4

    # -----------------------------------------------------------------------
    # 0x38 xx -- 6-byte 32-bit literal load
    # -----------------------------------------------------------------------
    if b0 == 0x38:
        if pos + 5 < length:
            val32 = struct.unpack_from(">I", data, pos + 2)[0]
            if b1 == 0x00:
                return DisassembledInsn(0, b"", "L", f"DW#16#{val32:08X}"), 6
            elif b1 == 0x01:
                # L pointer
                return DisassembledInsn(0, b"", "L", _format_pointer(val32)), 6
            elif b1 == 0x02:
                # L# integer constant (32-bit signed)
                signed_val = struct.unpack_from(">i", data, pos + 2)[0]
                return DisassembledInsn(0, b"", "L", f"L#{signed_val}"), 6
            elif b1 == 0x03:
                # L REAL
                real_val = struct.unpack_from(">f", data, pos + 2)[0]
                return DisassembledInsn(0, b"", "L", f"{real_val:.6e}"), 6
            elif b1 == 0x04:
                # L TOD (time of day) — emit as raw dword to avoid parse errors
                return DisassembledInsn(0, b"", "L", f"DW#16#{val32:08X}"), 6
            elif b1 == 0x05:
                # L T# time duration
                return DisassembledInsn(0, b"", "L", _format_time_duration(val32)), 6
            elif b1 == 0x06:
                # L D# date — emit as raw dword to avoid parse errors
                return DisassembledInsn(0, b"", "L", f"DW#16#{val32:08X}"), 6
            elif b1 == 0x07:
                return DisassembledInsn(0, b"", "UD", f"DW#16#{val32:08X}"), 6
            elif b1 == 0x08:
                return DisassembledInsn(0, b"", "OD", f"DW#16#{val32:08X}"), 6
            elif b1 == 0x09:
                return DisassembledInsn(0, b"", "XOD", f"DW#16#{val32:08X}"), 6
            elif b1 == 0x0A:
                signed_val = struct.unpack_from(">i", data, pos + 2)[0]
                return DisassembledInsn(0, b"", "+", f"L#{signed_val}"), 6
            else:
                return DisassembledInsn(0, b"", "L", f"DW#16#{val32:08X}"), 6

    if b0 == 0x3A and b1 == 0x00:
        return DisassembledInsn(0, b"", "TAD", ""), 2

    # -----------------------------------------------------------------------
    # 0x70 xx xx xx -- Jump operations (4-byte)
    # -----------------------------------------------------------------------
    if b0 == 0x70:
        if b1 in _JUMP_OPS:
            if pos + 3 < length:
                offset = struct.unpack_from(">h", data, pos + 2)[0]
                mnem = _JUMP_OPS[b1]
                # offset is in words (2-byte units) from start of this instruction
                target = pos + offset * 2
                return DisassembledInsn(0, b"", mnem, f"${target:04X}"), 4
        # SSI n -- shift signed integer (word) right by n bits (2-byte)
        # 0x70 is shared: jump subtypes are in _JUMP_OPS above;
        # everything else is SSI with immediate shift count.
        if b1 < 0x10 and b1 not in _JUMP_OPS:
            return DisassembledInsn(0, b"", "SSI", str(b1)), 2
        # TAK, L STW, T STW etc
        if b1 == 0x40:
            return DisassembledInsn(0, b"", "TAK", ""), 2
        if b1 == 0x41:
            return DisassembledInsn(0, b"", "L STW", ""), 2  # awlsim does not have this
        if b1 == 0x42:
            return DisassembledInsn(0, b"", "T STW", ""), 2
        if b1 == 0x43:
            return DisassembledInsn(0, b"", "L DBNO", ""), 2
        if b1 == 0x44:
            return DisassembledInsn(0, b"", "L DBLG", ""), 2
        if b1 == 0x45:
            return DisassembledInsn(0, b"", "L DINO", ""), 2
        if b1 == 0x46:
            return DisassembledInsn(0, b"", "L DILG", ""), 2
        if b1 == 0x47:
            return DisassembledInsn(0, b"", "TDB", ""), 2

    # -----------------------------------------------------------------------
    # 0x79 xx xx xx -- Area-internal bit logic (4-byte)
    # -----------------------------------------------------------------------
    if b0 == 0x79:
        op_code = b1
        # BLD with 16-bit operand (awlsim treats BLD as signed 16-bit, max 32767)
        if op_code == 0x00 and pos + 3 < length:
            if (
                _starts_fb78_direct_bit_op(data, pos + 2, length)
                or _starts_be_indirect_op(data, pos + 2, length)
            ):
                return DisassembledInsn(0, b"", "BLD", "0"), 2
            operand_word = struct.unpack_from(">H", data, pos + 2)[0]
            if operand_word > 32767:
                return DisassembledInsn(0, b"", "NOP", "0"), 4
            return DisassembledInsn(0, b"", "BLD", str(operand_word)), 4
        if pos + 3 < length:
            operand_word = struct.unpack_from(">H", data, pos + 2)[0]
            ar_indirect = _decode_79_ar_indirect_bit(op_code, operand_word)
            if ar_indirect:
                mnem, operand = ar_indirect
                return DisassembledInsn(0, b"", mnem, operand), 4
            ar2_dix = _decode_79_ar2_dix_bit(op_code, operand_word)
            if ar2_dix:
                mnem, operand = ar2_dix
                return DisassembledInsn(0, b"", mnem, operand), 4
            mnem = _BITOP_79.get(op_code)
            if not mnem:
                return None
            area_code = (operand_word >> 12) & 0x07
            byte_addr = (operand_word >> 3) & 0x1FF
            bit_n = operand_word & 0x07
            return DisassembledInsn(0, b"", mnem, _area_bit(area_code, byte_addr, bit_n, mnem)), 4

    # -----------------------------------------------------------------------
    # 0x7E xx xx xx -- Area-internal byte/word/dword load/transfer (4-byte)
    # -----------------------------------------------------------------------
    if b0 == 0x7E:
        entry = _BYTEOP_7E.get(b1)
        if entry and pos + 3 < length:
            mnem, width = entry
            operand_word = struct.unpack_from(">H", data, pos + 2)[0]
            area_code = (operand_word >> 12) & 0x07
            byte_addr = operand_word & 0x0FFF
            if width == 1:
                return DisassembledInsn(0, b"", mnem, _area_byte(area_code, byte_addr, mnem)), 4
            elif width == 2:
                return DisassembledInsn(0, b"", mnem, _area_word(area_code, byte_addr, mnem)), 4
            else:
                return DisassembledInsn(0, b"", mnem, _area_dword(area_code, byte_addr, mnem)), 4

    # -----------------------------------------------------------------------
    # 0xBA / 0xBB -- Parenthetical bit operations: U( , O(, etc.
    # -----------------------------------------------------------------------
    ld_indexed = _decode_ld_indexed_load_transfer(data, pos, length)
    if ld_indexed:
        return ld_indexed

    if b0 == 0xBA:
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "U(", ""), 2
        elif b1 == 0x01:
            return DisassembledInsn(0, b"", "UN(", ""), 2
    if b0 == 0xBB:
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "O(", ""), 2
        elif b1 == 0x01:
            return DisassembledInsn(0, b"", "ON(", ""), 2
        elif b1 == 0x02:
            return DisassembledInsn(0, b"", "X(", ""), 2
        elif b1 == 0x03:
            return DisassembledInsn(0, b"", "XN(", ""), 2
        elif b1 == 0x04:
            return DisassembledInsn(0, b"", ")", ""), 2

    # -----------------------------------------------------------------------
    # 0xFB xx -- Extended bit/byte operations
    # -----------------------------------------------------------------------
    if b0 == 0xFB:
        return _decode_fb_extended(data, pos, length)

    # -----------------------------------------------------------------------
    # 0xBE xx -- Load/Transfer with AR1/AR2 indirect
    # -----------------------------------------------------------------------
    if b0 == 0xBE:
        return _decode_be_indirect(data, pos, length)

    # -----------------------------------------------------------------------
    # 0xBF xx -- Timer/Counter extended ops
    # -----------------------------------------------------------------------
    if b0 == 0xBF:
        return _decode_bf_timer_counter(data, pos, length)

    # -----------------------------------------------------------------------
    # 0xFE xx -- Address register operations (LAR1, TAR1, +AR1, etc)
    # -----------------------------------------------------------------------
    if b0 == 0xFE:
        return _decode_fe_ar_ops(data, pos, length)

    # -----------------------------------------------------------------------
    # 0xFF 0xFF -- 2-byte block-end filler / empty-block sentinel.
    #
    # STEP 7 emits FF FF as the entire MC7 body when a block contains no
    # user code (e.g. an FC or OB that has never been programmed).  It is
    # a padding/sentinel pattern, not a callable instruction.  Treat it as
    # NOP 0 so the AWL writer can emit a syntactically valid block.
    #
    # Evidence: local gap summaries showed repeated FF FF at byte_offset=0
    # with mc7_length=2 for real OB1/FC1 blocks; raw gap bytes remain local.
    # -----------------------------------------------------------------------
    if b0 == 0xFF and b1 == 0xFF:
        return DisassembledInsn(0, b"", "NOP", "0"), 2

    if b0 == 0xFF and b1 == 0xF8:
        jump = _decode_ff_f8_spb(data, pos, length)
        if jump:
            return jump

    if b0 == 0xFF and b1 == 0x00:
        return DisassembledInsn(0, b"", "U", "OS"), 2

    if b0 == 0xFF:
        call = _decode_ff_call(data, pos, length)
        if call:
            return call

    if b0 == 0xFF and b1 in _FF_REL_JUMP_OPS:
        jump = _decode_ff_relative_jump(data, pos, length, _FF_REL_JUMP_OPS[b1])
        if jump:
            return jump

    if b0 == 0xFF and b1 in _FF_STATUS_WORD_LOGIC:
        mnem, operand = _FF_STATUS_WORD_LOGIC[b1]
        return DisassembledInsn(0, b"", mnem, operand), 2

    if b0 == 0xFF and b1 in _FF_PAREN_OPS:
        return DisassembledInsn(0, b"", _FF_PAREN_OPS[b1], ""), 2

    # -----------------------------------------------------------------------
    # 0xFF xx -- CALL with parameters (variable-length)
    # -----------------------------------------------------------------------
    if b0 == 0xFF:
        return _decode_ff_call(data, pos, length)

    # -----------------------------------------------------------------------
    # 0x7F xx -- CALL FC/SFC with parameter area (variable-length)
    # -----------------------------------------------------------------------
    if b0 == 0x7F:
        return _decode_7f_call(data, pos, length)

    # -----------------------------------------------------------------------
    # 0x41 xx xx xx -- Extended area operations (4-byte)
    # Word/DWord operations with area+address
    # -----------------------------------------------------------------------
    if b0 == 0x41:
        return _decode_41_extended(data, pos, length)

    # -----------------------------------------------------------------------
    # 0x03 xx -- Miscellaneous 2-byte operations (nesting, logic, etc.)
    # -----------------------------------------------------------------------
    if b0 == 0x03:
        return _decode_03_misc(data, pos, length)

    # -----------------------------------------------------------------------
    # 0x01 xx -- Extended 2-byte / 4-byte operations
    # -----------------------------------------------------------------------
    if b0 == 0x01:
        misc_2byte = _decode_known_2byte_misc(data, pos, length, _decode_01_misc)
        if misc_2byte:
            return misc_2byte
        direct_bit = _decode_high_address_direct_bit(data, pos, length, b0)
        if direct_bit:
            return direct_bit
        return _decode_01_misc(data, pos, length)

    # -----------------------------------------------------------------------
    # 0x09 xx -- Extended 2-byte / 4-byte operations
    # -----------------------------------------------------------------------
    if b0 == 0x09:
        misc_2byte = _decode_known_2byte_misc(data, pos, length, _decode_09_misc)
        if misc_2byte:
            return misc_2byte
        direct_bit = _decode_high_address_direct_bit(data, pos, length, b0)
        if direct_bit:
            return direct_bit
        return _decode_09_misc(data, pos, length)

    # -----------------------------------------------------------------------
    # 0x08 xx -- Miscellaneous timer/parameter ops
    # -----------------------------------------------------------------------
    if b0 == 0x08:
        return _decode_08_misc(data, pos, length)

    # -----------------------------------------------------------------------
    # 0x58/0x59 xx -- +AR operations
    # -----------------------------------------------------------------------
    if b0 == 0x58:
        if b1 == 0x00 and pos + 3 < length:
            val16 = struct.unpack_from(">H", data, pos + 2)[0]
            if val16 >= 0xFF00 or val16 in (0x03E8, 0x03FD):
                return DisassembledInsn(0, b"", "+AR1", _format_16bit_pointer(val16)), 4
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "+AR1", ""), 2
    if b0 == 0x59:
        if b1 == 0x00:
            return DisassembledInsn(0, b"", "+AR2", ""), 2

    # -----------------------------------------------------------------------
    # Extended block calls: UC/CC for block number > 255
    # 4-byte: prefix + block_type_code + number_16bit
    # -----------------------------------------------------------------------
    if b0 == 0x7A:
        # 0x7A tt nn nn -- UC/CC with extended block number
        if pos + 3 < length:
            block_num = struct.unpack_from(">H", data, pos + 2)[0]
            btype = _BLOCK_TYPE_CODES.get(b1 & 0x0F)
            if btype:
                mnem = "CC" if (b1 & 0x40) else "UC"
                return DisassembledInsn(0, b"", mnem, f"{btype} {block_num}"), 4

    # -----------------------------------------------------------------------
    # MCR bracket operations
    # -----------------------------------------------------------------------
    if b0 == 0x66:
        if b1 == 0x41:
            return DisassembledInsn(0, b"", "MCR(", ""), 2
        elif b1 == 0x42:
            return DisassembledInsn(0, b"", ")MCR", ""), 2

    # -----------------------------------------------------------------------
    # 0x0D xx -- Extended BLD/NOP/diagnostic ops (2-byte)
    # -----------------------------------------------------------------------
    if b0 == 0x0D:
        return DisassembledInsn(0, b"", "BLD", str(b1)), 2

    # -----------------------------------------------------------------------
    # 0x39 xx (b1 >= 0x10) -- Extended comparison / accumulator ops
    # -----------------------------------------------------------------------
    if b0 == 0x39 and b1 >= 0x10:
        # These are shift/compare with extended operand
        if b1 == 0x80:
            # ==D (alternate 2-byte encoding)
            return DisassembledInsn(0, b"", "==D", ""), 2
        elif b1 == 0x60:
            return DisassembledInsn(0, b"", "<>D", ""), 2

    # -----------------------------------------------------------------------
    # Fallthrough: unknown opcode
    # -----------------------------------------------------------------------
    return None


# ---------------------------------------------------------------------------
# S5TIME decoding
# ---------------------------------------------------------------------------

def _decode_s5time(val16: int) -> DisassembledInsn:
    """Decode a 16-bit S5TIME value to AWL L S5T# format."""
    base = val16 & 0x0FFF
    timebase = (val16 >> 12) & 0x03
    multipliers = [10, 100, 1000, 10000]  # ms
    ms = base * multipliers[timebase]
    # Format as S5T#XhYmZs...
    s, ms = divmod(ms, 1000)
    m, s = divmod(s, 60)
    h, m = divmod(m, 60)
    parts = []
    if h:
        parts.append(f"{h}H")
    if m:
        parts.append(f"{m}M")
    if s:
        parts.append(f"{s}S")
    if ms:
        parts.append(f"{ms}MS")
    if not parts:
        parts.append("0MS")
    return DisassembledInsn(0, b"", "L", f"S5T#{'_'.join(parts)}")


def _format_pointer(val32: int) -> str:
    """Format a 32-bit pointer value as P#byte.bit or P#area byte.bit."""
    area_code = (val32 >> 24) & 0xFF
    byte_addr = (val32 >> 3) & 0xFFFF
    bit_n = val32 & 0x07

    area_names = {
        0x00: "",
        0x81: "E",
        0x82: "A",
        0x83: "M",
        0x84: "DBX",
        0x85: "DIX",
        0x86: "L",
        0x87: "V",
    }
    area = area_names.get(area_code, "")
    if area:
        return f"P#{area} {byte_addr}.{bit_n}"
    return f"P#{byte_addr}.{bit_n}"


def _format_time_duration(val32: int) -> str:
    """Format a 32-bit TIME value as T#xms."""
    # TIME is stored as signed 32-bit ms
    ms = struct.unpack(">i", struct.pack(">I", val32))[0]
    if ms < 0:
        return f"T#-{abs(ms)}MS"
    return f"T#{ms}MS"


# ---------------------------------------------------------------------------
# Complex sub-decoders
# ---------------------------------------------------------------------------

def _decode_known_2byte_misc(
    data: bytes,
    pos: int,
    length: int,
    decoder,
) -> Optional[Tuple[DisassembledInsn, int]]:
    """Return known 2-byte misc opcodes before overlapping 4-byte forms."""
    decoded = decoder(data, pos, length)
    if decoded and decoded[1] == 2:
        return decoded
    return None


def _decode_high_address_direct_bit(
    data: bytes,
    pos: int,
    length: int,
    prefix: int,
) -> Optional[Tuple[DisassembledInsn, int]]:
    """Decode 0x01/0x09 high-address direct bit operations."""
    if pos + 3 >= length:
        return None

    subtype = data[pos + 1]
    if 0x20 <= subtype <= 0x25:
        return None
    if subtype & 0x08:
        return None

    bit_n = subtype & 0x07
    area_selector = subtype & 0xF0
    byte_addr = struct.unpack_from(">H", data, pos + 2)[0]

    if prefix == 0x01:
        if 0x10 <= area_selector <= 0x70:
            mnem = "O"
            area_code = area_selector >> 4
        elif 0x90 <= area_selector <= 0xE0:
            mnem = "ON"
            area_code = (area_selector >> 4) - 8
        else:
            return None
    elif prefix == 0x09:
        if 0x10 <= area_selector <= 0x60:
            mnem = "S"
            area_code = area_selector >> 4
        elif 0x90 <= area_selector <= 0xE0:
            mnem = "R"
            area_code = (area_selector >> 4) - 8
        else:
            return None
    else:
        return None

    operand = _area_bit(area_code, byte_addr, bit_n, mnem)
    return DisassembledInsn(0, b"", mnem, operand), 4


def _starts_fb78_direct_bit_op(data: bytes, pos: int, length: int) -> bool:
    return pos + 3 < length and data[pos] == 0xFB and data[pos + 1] == 0x78


def _starts_79_ar2_dix_bit_op(data: bytes, pos: int, length: int) -> bool:
    return (
        pos + 3 < length
        and data[pos] == 0x79
        and data[pos + 1] in (0x58, 0x59)
    )


def _starts_79_bit_op(data: bytes, pos: int, length: int) -> bool:
    if pos + 3 >= length or data[pos] != 0x79:
        return False

    op_code = data[pos + 1]
    operand_word = struct.unpack_from(">H", data, pos + 2)[0]
    return (
        op_code in _BITOP_79
        or _decode_79_ar_indirect_bit(op_code, operand_word) is not None
        or _decode_79_ar2_dix_bit(op_code, operand_word) is not None
    )


def _starts_be_indirect_op(data: bytes, pos: int, length: int) -> bool:
    return data[pos:pos + 1] == b"\xBE" and _decode_be_indirect(data, pos, length) is not None


def _is_bf00_parenthesis_guard(data: bytes, pos: int, length: int) -> bool:
    return (
        pos + 1 < length
        and data[pos] == 0xBF
        and data[pos + 1] == 0x00
        and (
            pos + 3 >= length
            or _starts_79_bit_op(data, pos + 2, length)
        )
    )


def _decode_ld_indexed_load_transfer(
    data: bytes,
    pos: int,
    length: int,
) -> Optional[Tuple[DisassembledInsn, int]]:
    if pos + 3 >= length:
        return None
    entry = _LD_INDEXED_LOAD_TRANSFER.get((data[pos], data[pos + 1]))
    if not entry:
        return None
    mnem, area = entry
    val = struct.unpack_from(">H", data, pos + 2)[0]
    return DisassembledInsn(0, b"", mnem, f"{area} [LD {val}]"), 4


def _decode_fb_extended(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """Decode 0xFB xx family -- extended bit/byte/word operations."""
    if pos + 1 >= length:
        return None
    b1 = data[pos + 1]

    if b1 == 0x3C:
        return DisassembledInsn(0, b"", "L DBLG", ""), 2
    if b1 == 0x3D:
        return DisassembledInsn(0, b"", "L DILG", ""), 2

    if (
        b1 in (0x00, 0x7C)
        and _starts_fb78_direct_bit_op(data, pos + 2, length)
    ):
        return DisassembledInsn(0, b"", "BLD", str(b1)), 2
    if b1 == 0x00 and _starts_79_ar2_dix_bit_op(data, pos + 2, length):
        return DisassembledInsn(0, b"", "BLD", "0"), 2
    if b1 == 0xCB:
        if (
            pos + 3 < length
            and data[pos + 2] == 0x00
            and data[pos + 3] in _FB_CB_BLD_VALUES
        ):
            return DisassembledInsn(0, b"", "BLD", str(data[pos + 3])), 4
        return None

    if pos + 3 >= length:
        return None
    operand_word = struct.unpack_from(">H", data, pos + 2)[0]
    area_code = (operand_word >> 12) & 0x07
    byte_addr = (operand_word >> 3) & 0x1FF
    bit_n = operand_word & 0x07

    # BLD (program display, extended — clamp to signed 16-bit range)
    if b1 == 0x00:
        if operand_word > 32767:
            return DisassembledInsn(0, b"", "NOP", "0"), 4
        return DisassembledInsn(0, b"", "BLD", str(operand_word)), 4

    if b1 == 0x74:
        nbytes = _consume_fb_display_pointer_list(data, pos, length)
        return DisassembledInsn(0, b"", "UC", f"SFC {operand_word}"), nbytes

    # Bit operations
    bit_ops = {
        0x01: "U",   0x02: "UN",  0x03: "O",   0x04: "ON",
        0x05: "X",   0x06: "XN",  0x07: "S",   0x08: "R",
        0x09: "=",   0x0A: "FP",  0x0B: "FN",
    }
    if b1 in bit_ops:
        m = bit_ops[b1]
        return DisassembledInsn(0, b"", m, _area_bit(area_code, byte_addr, bit_n, m)), 4

    # AR-indirect load/transfer and bit operations.
    ar_bwd_ops = {
        0x0C: ("L", "D", "AR2"),  0x0D: ("T", "B", "AR2"),
        0x0E: ("T", "W", "AR2"),  0x0F: ("T", "D", "AR2"),
    }
    entry = ar_bwd_ops.get(b1)
    if entry:
        mnem, width, ar_reg = entry
        return DisassembledInsn(
            0, b"", mnem, f"{width} [{ar_reg}, {_format_16bit_pointer(operand_word)}]"), 4

    ar_bit_ops = {
        0x10: ("U", "AR1"),   0x11: ("UN", "AR1"),
        0x12: ("O", "AR1"),   0x13: ("ON", "AR1"),
        0x14: ("X", "AR1"),   0x15: ("XN", "AR1"),
        0x18: ("U", "AR1"),   0x19: ("UN", "AR1"),
        0x1A: ("O", "AR1"),   0x1B: ("ON", "AR1"),
        0x1C: ("X", "AR1"),   0x1D: ("XN", "AR1"),
        0x20: ("S", "AR1"),   0x21: ("R", "AR1"),
        0x22: ("=", "AR1"),   0x24: ("FP", "AR1"),
        0x25: ("FN", "AR1"),  0x28: ("S", "AR1"),
        0x29: ("R", "AR1"),   0x2A: ("=", "AR1"),
        0x2C: ("FP", "AR1"),  0x2D: ("FN", "AR1"),
    }
    entry = ar_bit_ops.get(b1)
    if entry:
        mnem, ar_reg = entry
        return DisassembledInsn(
            0, b"", mnem, f"[{ar_reg}, {_format_16bit_pointer(operand_word)}]"), 4

    indirect_block_ops = {
        0x68: ("OPN", "DB", "LW"),
        0x69: ("OPN", "DI", "LW"),
    }
    entry = indirect_block_ops.get(b1)
    if entry:
        mnem, block_area, word_area = entry
        return DisassembledInsn(
            0, b"", mnem, f"{block_area} [{word_area} {operand_word}]"), 4

    # Byte/Word/DWord load/transfer
    byte_addr_full = operand_word & 0x0FFF
    bwd_ops = {
        0x10: ("L", 1),  0x11: ("T", 1),
        0x12: ("L", 2),  0x13: ("T", 2),
        0x14: ("L", 4),  0x15: ("T", 4),
    }
    if b1 in bwd_ops:
        mnem, width = bwd_ops[b1]
        if width == 1:
            return DisassembledInsn(0, b"", mnem, _area_byte(area_code, byte_addr_full, mnem)), 4
        elif width == 2:
            return DisassembledInsn(0, b"", mnem, _area_word(area_code, byte_addr_full, mnem)), 4
        else:
            return DisassembledInsn(0, b"", mnem, _area_dword(area_code, byte_addr_full, mnem)), 4

    # Extended bit operations (0x40..0x4A, 0x58..0x62, 0x68..0x72, 0x78..0x82)
    ext_bit_ops = {
        0x40: "U",   0x41: "UN",  0x42: "O",   0x43: "ON",
        0x44: "X",   0x45: "XN",  0x46: "S",   0x47: "R",
        0x48: "=",   0x49: "FP",  0x4A: "FN",
        0x58: "U",   0x59: "UN",  0x5A: "O",   0x5B: "ON",
        0x5C: "X",   0x5D: "XN",  0x5E: "S",   0x5F: "R",
        0x60: "=",   0x61: "FP",  0x62: "FN",
        0x68: "U",   0x69: "UN",  0x6A: "O",   0x6B: "ON",
        0x6C: "X",   0x6D: "XN",  0x6E: "S",   0x6F: "R",
        0x70: "=",   0x71: "FP",  0x72: "FN",
        0x78: "U",   0x79: "UN",  0x7A: "O",   0x7B: "ON",
        0x7C: "X",   0x7D: "XN",  0x7E: "S",   0x7F: "R",
        0x80: "=",   0x81: "FP",  0x82: "FN",
    }
    if b1 in ext_bit_ops:
        m = ext_bit_ops[b1]
        nbytes = (
            _consume_fb_display_pointer_list(data, pos, length)
            if b1 == 0x70 else 4
        )
        return DisassembledInsn(0, b"", m, _area_bit(area_code, byte_addr, bit_n, m)), nbytes

    # Extended byte/word/dword operations
    ext_bwd_ops = {
        0x50: ("L", 1),  0x51: ("T", 1),
        0x52: ("L", 2),  0x53: ("T", 2),
        0x54: ("L", 4),  0x55: ("T", 4),
        0x90: ("L", 1),  0x91: ("T", 1),
        0x92: ("L", 2),  0x93: ("T", 2),
        0x94: ("L", 4),  0x95: ("T", 4),
        0x4C: ("L", 2),  0x4D: ("T", 2),
        0x4E: ("L", 4),  0x4F: ("T", 4),
    }
    if b1 in ext_bwd_ops:
        mnem, width = ext_bwd_ops[b1]
        if width == 1:
            return DisassembledInsn(0, b"", mnem, _area_byte(area_code, byte_addr_full, mnem)), 4
        elif width == 2:
            return DisassembledInsn(0, b"", mnem, _area_word(area_code, byte_addr_full, mnem)), 4
        else:
            return DisassembledInsn(0, b"", mnem, _area_dword(area_code, byte_addr_full, mnem)), 4

    # Extended bit ops (0xC0..0xCA range with AR-based area)
    ext_bit_ops2 = {
        0xC0: "U",   0xC1: "UN",  0xC2: "O",   0xC3: "ON",
        0xC4: "X",   0xC5: "XN",  0xC6: "S",   0xC7: "R",
        0xC8: "=",   0xC9: "FP",  0xCA: "FN",
    }
    if b1 in ext_bit_ops2:
        m = ext_bit_ops2[b1]
        return DisassembledInsn(0, b"", m, _area_bit(area_code, byte_addr, bit_n, m)), 4

    return None


def _decode_be_indirect(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """Decode 0xBE xx -- load/transfer/bit with address register indirect."""
    if pos + 3 >= length:
        return None
    b1 = data[pos + 1]
    operand_word = struct.unpack_from(">H", data, pos + 2)[0]

    # The address register indirect addressing uses P#offset
    ar_reg = "AR1" if (b1 & 0x80) == 0 else "AR2"
    offset_byte = (operand_word >> 3) & 0xFFFF
    offset_bit = operand_word & 0x07

    # Area-qualified byte/word/dword AR-indirect operands.
    # These overlap old bit-indirect subtype ranges, so they must be tried first.
    area_bwd_ops = {
        0x31: ("L", "MB", "AR1"),   0x32: ("L", "MW", "AR1"),
        0x33: ("L", "MD", "AR1"),   0x35: ("T", "MB", "AR1"),
        0x36: ("T", "MW", "AR1"),   0x37: ("T", "MD", "AR1"),
        0x39: ("L", "MB", "AR2"),   0x3A: ("L", "MW", "AR2"),
        0x3B: ("L", "MD", "AR2"),   0x3D: ("T", "MB", "AR2"),
        0x3E: ("T", "MW", "AR2"),   0x3F: ("T", "MD", "AR2"),
        0x41: ("L", "DBB", "AR1"),  0x42: ("L", "DBW", "AR1"),
        0x43: ("L", "DBD", "AR1"),  0x45: ("T", "DBB", "AR1"),
        0x46: ("T", "DBW", "AR1"),  0x47: ("T", "DBD", "AR1"),
        0x49: ("L", "DBB", "AR2"),  0x4A: ("L", "DBW", "AR2"),
        0x4B: ("L", "DBD", "AR2"),  0x4D: ("T", "DBB", "AR2"),
        0x4E: ("T", "DBW", "AR2"),  0x4F: ("T", "DBD", "AR2"),
        0x51: ("L", "DIB", "AR1"),  0x52: ("L", "DIW", "AR1"),
        0x53: ("L", "DID", "AR1"),  0x55: ("T", "DIB", "AR1"),
        0x56: ("T", "DIW", "AR1"),  0x57: ("T", "DID", "AR1"),
        0x59: ("L", "DIB", "AR2"),  0x5A: ("L", "DIW", "AR2"),
        0x5B: ("L", "DID", "AR2"),  0x5D: ("T", "DIB", "AR2"),
        0x5E: ("T", "DIW", "AR2"),  0x5F: ("T", "DID", "AR2"),
        0x61: ("L", "LB", "AR1"),   0x62: ("L", "LW", "AR1"),
        0x63: ("L", "LD", "AR1"),   0x65: ("T", "LB", "AR1"),
        0x66: ("T", "LW", "AR1"),   0x67: ("T", "LD", "AR1"),
        0x69: ("L", "LB", "AR2"),   0x6A: ("L", "LW", "AR2"),
        0x6B: ("L", "LD", "AR2"),   0x6D: ("T", "LB", "AR2"),
        0x6E: ("T", "LW", "AR2"),   0x6F: ("T", "LD", "AR2"),
    }
    entry = area_bwd_ops.get(b1)
    if entry:
        mnem, area_width, area_ar_reg = entry
        operand = f"{area_width} [{area_ar_reg}, P#{offset_byte}.{offset_bit}]"
        return DisassembledInsn(0, b"", mnem, operand), 4

    # Load/transfer byte/word/dword
    bwd_ops = {
        0x01: ("L", "B"),  0x02: ("T", "B"),
        0x03: ("L", "W"),  0x04: ("T", "W"),
        0x05: ("L", "D"),  0x06: ("T", "D"),
        0x81: ("L", "B"),  0x82: ("T", "B"),
        0x83: ("L", "W"),  0x84: ("T", "W"),
        0x85: ("L", "D"),  0x86: ("T", "D"),
    }
    entry = bwd_ops.get(b1)
    if entry:
        mnem, width = entry
        return DisassembledInsn(0, b"", mnem, f"{width} [{ar_reg}, P#{offset_byte}.{offset_bit}]"), 4

    # Bit operations with AR indirect
    # 0x40-0x4A: AR1 bit ops (U/UN/O/ON/X/XN/S/R/=/FP/FN)
    # 0x50-0x5F: AR1 extended bit ops
    # 0xC0-0xCA: AR2 bit ops
    # 0xD0-0xDF: AR2 extended bit ops
    bit_indirect = {
        0x40: "U",   0x41: "UN",  0x42: "O",   0x43: "ON",
        0x44: "X",   0x45: "XN",  0x46: "S",   0x47: "R",
        0x48: "=",   0x49: "FP",  0x4A: "FN",
        0x50: "U",   0x51: "UN",  0x52: "O",   0x53: "ON",
        0x54: "X",   0x55: "XN",  0x56: "S",   0x57: "R",
        0x58: "=",   0x59: "FP",  0x5A: "FN",  0x5B: "U",
        0x5C: "UN",  0x5D: "O",   0x5E: "ON",  0x5F: "R",
        0xC0: "U",   0xC1: "UN",  0xC2: "O",   0xC3: "ON",
        0xC4: "X",   0xC5: "XN",  0xC6: "S",   0xC7: "R",
        0xC8: "=",   0xC9: "FP",  0xCA: "FN",
        0xD0: "U",   0xD1: "UN",  0xD2: "O",   0xD3: "ON",
        0xD4: "X",   0xD5: "XN",  0xD6: "S",   0xD7: "R",
        0xD8: "=",   0xD9: "FP",  0xDA: "FN",  0xDB: "U",
        0xDC: "UN",  0xDD: "O",   0xDE: "ON",  0xDF: "R",
    }
    bit_mnem = bit_indirect.get(b1)
    if bit_mnem:
        return DisassembledInsn(0, b"", bit_mnem, f"[{ar_reg}, P#{offset_byte}.{offset_bit}]"), 4

    return None


def _decode_bf_timer_counter(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """Decode 0xBF xx xx xx -- Timer/Counter extended operations."""
    if pos + 1 >= length:
        return None
    b1 = data[pos + 1]

    if _is_bf00_parenthesis_guard(data, pos, length):
        return DisassembledInsn(0, b"", ")", ""), 2

    if pos + 3 >= length:
        return None
    val = struct.unpack_from(">H", data, pos + 2)[0]

    lw_indexed = _BF_TIMER_COUNTER_LW_INDEXED_OPS.get(b1)
    if lw_indexed:
        mnem, tc_type = lw_indexed
        return DisassembledInsn(0, b"", mnem, f"{tc_type} [LW {val}]"), 4

    tc_type = "T" if (b1 & 0x80) == 0 else "Z"
    op_code = b1 & 0x7F

    mnem = _BF_TIMER_COUNTER_DIRECT_OPS.get(op_code)
    if mnem:
        if not _is_bf_direct_timer_counter_op_valid(mnem, tc_type):
            return DisassembledInsn(
                0,
                b"",
                "NOP",
                "0",
                "unsupported_encoding: timer_counter_type_combination",
            ), 4
        return DisassembledInsn(0, b"", mnem, f"{tc_type} {val}"), 4
    return DisassembledInsn(
        0,
        b"",
        "NOP",
        "0",
        "unsupported_encoding: timer_counter_subtype",
    ), 4


def _decode_fe_ar_ops(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """Decode 0xFE xx -- address register operations."""
    b1 = data[pos + 1] if pos + 1 < length else 0

    # 2-byte forms
    simple_ops = {
        0x00: ("LAR1", ""),
        0x01: ("LAR1", "AR2"),
        0x02: ("LAR2", ""),
        0x04: ("TAR1", ""),
        0x05: ("TAR1", "AR2"),
        0x06: ("TAR2", ""),
        0x08: ("+AR1", ""),
        0x09: ("+AR2", ""),
        0x0C: ("TAR", ""),
        0xD0: ("CAW", ""),
    }
    if b1 in simple_ops:
        mnem, operand = simple_ops[b1]
        return DisassembledInsn(0, b"", mnem, operand), 2

    # 4-byte forms: LAR1/LAR2/TAR1/TAR2 with 16-bit pointer
    ar_4byte = {
        0x0A: "LAR1",  0x0B: "LAR2",
        0x0D: "TAR1",  0x0E: "TAR2",
    }
    if b1 == 0x0E and pos + 5 < length and data[pos + 2:pos + 4] == b"\xBE\x42":
        return DisassembledInsn(0, b"", "TAR2", ""), 2
    if b1 in ar_4byte and pos + 3 < length:
        val16 = struct.unpack_from(">H", data, pos + 2)[0]
        byte_off = val16 >> 3
        bit_off = val16 & 0x07
        return DisassembledInsn(0, b"", ar_4byte[b1], f"P#{byte_off}.{bit_off}"), 4

    # 4-byte forms: address register transfer with local dword operands.
    ar_dword_memory = {
        0x63: ("LAR1", "LD"),  0x67: ("LAR2", "LD"),
        0x6B: ("TAR1", "LD"),  0x6F: ("TAR2", "LD"),
    }
    entry = ar_dword_memory.get(b1)
    if entry and pos + 3 < length:
        val16 = struct.unpack_from(">H", data, pos + 2)[0]
        mnem, operand_area = entry
        return DisassembledInsn(0, b"", mnem, f"{operand_area} {val16}"), 4

    # 6-byte forms with 32-bit operand
    if b1 in (0x03, 0x10, 0x11, 0x12, 0x14, 0x15, 0x16, 0x18, 0x19, 0xC3):
        if pos + 5 < length:
            val32 = struct.unpack_from(">I", data, pos + 2)[0]
            fe_6byte = {
                0x03: "LAR1", 0x10: "LAR1", 0x12: "LAR2",
                0x14: "TAR1", 0x16: "TAR2",
                0x18: "+AR1", 0x19: "+AR2",
                0xC3: "LAR1",
            }
            mnem = fe_6byte.get(b1, "LAR1")
            return DisassembledInsn(0, b"", mnem, _format_pointer(val32)), 6

    # 4-byte forms: +AR1 P#x.y, +AR2 P#x.y
    if b1 in (0x20, 0x21):
        if pos + 3 < length:
            val16 = struct.unpack_from(">H", data, pos + 2)[0]
            ar_name = "+AR1" if b1 == 0x20 else "+AR2"
            byte_off = val16 >> 3
            bit_off = val16 & 0x07
            return DisassembledInsn(0, b"", ar_name, f"P#{byte_off}.{bit_off}"), 4

    return None


def _format_16bit_pointer(val16: int) -> str:
    byte_off = val16 >> 3
    bit_off = val16 & 0x07
    return f"P#{byte_off}.{bit_off}"


def _decode_79_ar2_dix_bit(op_code: int, operand_word: int) -> Optional[Tuple[str, str]]:
    mnem = _BITOP_79_AR2_DIX.get(op_code)
    if mnem is None:
        return None

    byte_addr = operand_word >> 3
    bit_n = operand_word & 0x07
    return mnem, f"DIX [AR2, P#{byte_addr}.{bit_n}]"


def _decode_79_ar_indirect_bit(op_code: int, operand_word: int) -> Optional[Tuple[str, str]]:
    entry = _BITOP_79_AR_INDIRECT.get(op_code)
    if entry is None:
        return None

    mnem, area, ar_reg = entry
    byte_addr = operand_word >> 3
    bit_n = operand_word & 0x07
    return mnem, f"{area} [{ar_reg}, P#{byte_addr}.{bit_n}]"


def _decode_ff_f8_spb(
    data: bytes,
    pos: int,
    length: int,
) -> Optional[Tuple[DisassembledInsn, int]]:
    return _decode_ff_relative_jump(data, pos, length, "SPB")


def _decode_ff_relative_jump(
    data: bytes,
    pos: int,
    length: int,
    mnemonic: str,
) -> Optional[Tuple[DisassembledInsn, int]]:
    if pos + 3 >= length:
        return None

    offset = struct.unpack_from(">h", data, pos + 2)[0]
    target = pos + offset * 2
    return DisassembledInsn(0, b"", mnemonic, f"${target:04X}"), 4


def _decode_ff_call(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """
    Decode 0xFF xx -- CALL FB/SFB with instance data block.

    Format:
        0xFF 0xFF nn nn mm mm  -- CALL SFB nn, DB mm  (6 bytes)
        0xFF 0xB8 nn nn        -- CALL FB nn (no DB)  (4 bytes)
        0xFF 0x78 nn nn        -- UC FB nn extended   (4 bytes)

    After the CALL header, there may be a parameter area that encodes
    the input/output/inout mappings, but we skip that for now and just
    emit the CALL instruction itself.
    """
    if pos + 1 >= length:
        return None
    b1 = data[pos + 1]

    # 6-byte CALL SFB nn, DB mm
    if b1 == 0xFF:
        if pos + 5 < length:
            sfb_num = struct.unpack_from(">H", data, pos + 2)[0]
            db_num = struct.unpack_from(">H", data, pos + 4)[0]
            return DisassembledInsn(0, b"", "CALL", f"SFB {sfb_num}, DB {db_num}"), 6
    # 4-byte CALL FB nn (no instance DB -- multi-instance)
    elif b1 == 0xB8:
        if pos + 3 < length:
            fb_num = struct.unpack_from(">H", data, pos + 2)[0]
            return DisassembledInsn(0, b"", "CALL", f"FB {fb_num}"), 4
    # 4-byte UC FB nn (extended unconditional call)
    elif b1 == 0x78:
        if pos + 3 < length:
            fb_num = struct.unpack_from(">H", data, pos + 2)[0]
            return DisassembledInsn(0, b"", "UC", f"FB {fb_num}"), 4
    # 4-byte CALL SFB nn (no instance DB)
    elif b1 == 0xBF:
        if pos + 3 < length:
            sfb_num = struct.unpack_from(">H", data, pos + 2)[0]
            return DisassembledInsn(0, b"", "CALL", f"SFB {sfb_num}"), 4
    # 4-byte UC SFB nn
    elif b1 == 0x7F:
        if pos + 3 < length:
            sfb_num = struct.unpack_from(">H", data, pos + 2)[0]
            return DisassembledInsn(0, b"", "UC", f"SFB {sfb_num}"), 4
    # 6-byte CALL FB nn, DB mm (alternate encoding)
    elif b1 == 0xF1:
        if pos + 5 < length:
            fb_num = struct.unpack_from(">H", data, pos + 2)[0]
            db_num = struct.unpack_from(">H", data, pos + 4)[0]
            return DisassembledInsn(0, b"", "CALL", f"FB {fb_num}, DB {db_num}"), 6

    return None


def _consume_fc_sfc_call_parameter_area(
    data: bytes,
    pos: int,
    length: int,
    call_len: int,
) -> int:
    """Return FC/SFC call length including the compiler pointer-list envelope."""
    jump_pos = pos + call_len
    if jump_pos + 3 >= length:
        return call_len
    if data[jump_pos] != 0x70 or data[jump_pos + 1] != 0x0B:
        return call_len

    jump_words = struct.unpack_from(">H", data, jump_pos + 2)[0]
    if jump_words < 2 or jump_words % 2:
        return call_len

    bld_pos = jump_pos + jump_words * 2
    if bld_pos > length:
        return call_len

    pointer_bytes = bld_pos - (jump_pos + 4)
    if pointer_bytes < 0 or pointer_bytes % 4:
        return call_len

    if bld_pos + 1 >= length or data[bld_pos] != 0x10:
        return call_len

    pointer_start = jump_pos + 4
    pointer_end = bld_pos
    allowed_pointer_kinds = {0x83, 0x87}
    for entry_pos in range(pointer_start, pointer_end, 4):
        if data[entry_pos] not in allowed_pointer_kinds:
            return call_len

    return bld_pos + 2 - pos


def _consume_fb_display_pointer_list(
    data: bytes,
    pos: int,
    length: int,
) -> int:
    """Return FB length including a bounded compiler display pointer list."""
    parent_len = 4
    jump_pos = pos + parent_len
    if jump_pos + 3 >= length:
        return parent_len
    if data[jump_pos] != 0x70 or data[jump_pos + 1] != 0x0B:
        return parent_len

    jump_words = struct.unpack_from(">H", data, jump_pos + 2)[0]
    if jump_words < 4 or jump_words % 2:
        return parent_len

    target_pos = jump_pos + jump_words * 2
    if target_pos + 1 >= length:
        return parent_len

    pointer_start = jump_pos + 4
    pointer_end = target_pos
    pointer_bytes = pointer_end - pointer_start
    if pointer_bytes < 4 or pointer_bytes % 4:
        return parent_len

    for entry_pos in range(pointer_start, pointer_end, 4):
        if data[entry_pos] != 0x87 or data[entry_pos + 1] != 0x00:
            return parent_len

    if data[target_pos] == 0x10:
        return target_pos + 2 - pos
    return target_pos - pos


def _decode_7f_call(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """
    Decode 0x7F xx -- CALL FC/SFC.

    Format:
        0x7F 0xF8 nn nn  -- CALL FC nn   (4 bytes)
        0x7F 0xFF nn nn  -- CALL SFC nn  (4 bytes)
        0x7F 0x78 nn nn  -- UC FC nn     (4 bytes)
        0x7F 0x7F nn nn  -- UC SFC nn    (4 bytes)
        0x7F 0xB8 nn nn  -- CC FC nn     (4 bytes)
        0x7F 0xBF nn nn  -- CC SFC nn    (4 bytes)
    """
    if pos + 3 >= length:
        return None
    b1 = data[pos + 1]
    block_num = struct.unpack_from(">H", data, pos + 2)[0]

    if b1 == 0xF8:
        nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 4)
        return DisassembledInsn(0, b"", "CALL", f"FC {block_num}"), nbytes
    elif b1 == 0xFF:
        nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 4)
        return DisassembledInsn(0, b"", "CALL", f"SFC {block_num}"), nbytes
    elif b1 == 0x78:
        nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 4)
        return DisassembledInsn(0, b"", "UC", f"FC {block_num}"), nbytes
    elif b1 == 0x7F:
        nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 4)
        return DisassembledInsn(0, b"", "UC", f"SFC {block_num}"), nbytes
    elif b1 == 0xB8:
        nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 4)
        return DisassembledInsn(0, b"", "CC", f"FC {block_num}"), nbytes
    elif b1 == 0xBF:
        nbytes = _consume_fc_sfc_call_parameter_area(data, pos, length, 4)
        return DisassembledInsn(0, b"", "CC", f"SFC {block_num}"), nbytes
    # Extended block open
    elif b1 == 0x00:
        return DisassembledInsn(0, b"", "AUF", f"DB {block_num}"), 4
    elif b1 == 0x01:
        return DisassembledInsn(0, b"", "AUF", f"DI {block_num}"), 4
    # UC/CC FB extended
    elif b1 == 0xD0:
        return DisassembledInsn(0, b"", "UC", f"FB {block_num}"), 4
    elif b1 == 0xD8:
        return DisassembledInsn(0, b"", "CC", f"FB {block_num}"), 4

    return None


def _decode_41_extended(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """
    Decode 0x41 xx -- extended 4-byte operations.

    Handles:
     - Word/DWord logic with immediate: UW, OW, XOW (b1=0x00 is UW, 2-byte)
     - Comparisons with larger operand encoding
     - 4-byte extended area bit/byte operations
     - +AR1, +AR2 with immediate offsets
    """
    if pos + 1 >= length:
        return None
    b1 = data[pos + 1]

    # 2-byte forms
    if b1 == 0x00:
        return DisassembledInsn(0, b"", "UW", ""), 2

    # 4-byte forms: 0x41 sub val16
    if pos + 3 >= length:
        return None
    val16 = struct.unpack_from(">H", data, pos + 2)[0]

    # Extended word/dword logic with 16-bit constant
    if b1 == 0x60:
        return DisassembledInsn(0, b"", "UW", f"W#16#{val16:04X}"), 4
    elif b1 == 0x61:
        return DisassembledInsn(0, b"", "OW", f"W#16#{val16:04X}"), 4
    elif b1 == 0x62:
        return DisassembledInsn(0, b"", "XOW", f"W#16#{val16:04X}"), 4
    elif b1 == 0x63:
        return DisassembledInsn(0, b"", "UD", f"W#16#{val16:04X}"), 4
    elif b1 == 0x64:
        return DisassembledInsn(0, b"", "OD", f"W#16#{val16:04X}"), 4
    elif b1 == 0x65:
        return DisassembledInsn(0, b"", "XOD", f"W#16#{val16:04X}"), 4
    elif b1 == 0x66:
        return DisassembledInsn(0, b"", "+", str(struct.unpack_from(">h", data, pos + 2)[0])), 4
    elif b1 == 0x67:
        return DisassembledInsn(0, b"", "+", str(struct.unpack_from(">h", data, pos + 2)[0])), 4

    # Extended load/transfer of peripheral words
    elif b1 == 0x30:
        return DisassembledInsn(0, b"", "L", f"PEW {val16}"), 4
    elif b1 == 0x31:
        return DisassembledInsn(0, b"", "T", f"PAW {val16}"), 4
    elif b1 == 0x38:
        return DisassembledInsn(0, b"", "L", f"PED {val16}"), 4
    elif b1 == 0x39:
        return DisassembledInsn(0, b"", "T", f"PAD {val16}"), 4

    # Extended memory byte/word/dword load/transfer
    elif b1 == 0x10:
        return DisassembledInsn(0, b"", "L", f"MB {val16}"), 4
    elif b1 == 0x11:
        return DisassembledInsn(0, b"", "T", f"MB {val16}"), 4
    elif b1 == 0x18:
        return DisassembledInsn(0, b"", "L", f"MW {val16}"), 4
    elif b1 == 0x19:
        return DisassembledInsn(0, b"", "T", f"MW {val16}"), 4
    elif b1 == 0x20:
        return DisassembledInsn(0, b"", "L", f"MD {val16}"), 4
    elif b1 == 0x21:
        return DisassembledInsn(0, b"", "T", f"MD {val16}"), 4

    # Extended I/O byte/word/dword load/transfer
    elif b1 == 0x12:
        return DisassembledInsn(0, b"", "L", f"EB {val16}"), 4
    elif b1 == 0x13:
        return DisassembledInsn(0, b"", "T", f"EB {val16}"), 4
    elif b1 == 0x14:
        return DisassembledInsn(0, b"", "L", f"AB {val16}"), 4
    elif b1 == 0x15:
        return DisassembledInsn(0, b"", "T", f"AB {val16}"), 4
    elif b1 == 0x1A:
        return DisassembledInsn(0, b"", "L", f"EW {val16}"), 4
    elif b1 == 0x1B:
        return DisassembledInsn(0, b"", "T", f"EW {val16}"), 4
    elif b1 == 0x1C:
        return DisassembledInsn(0, b"", "L", f"AW {val16}"), 4
    elif b1 == 0x1D:
        return DisassembledInsn(0, b"", "T", f"AW {val16}"), 4
    elif b1 == 0x22:
        return DisassembledInsn(0, b"", "L", f"ED {val16}"), 4
    elif b1 == 0x23:
        return DisassembledInsn(0, b"", "T", f"ED {val16}"), 4
    elif b1 == 0x24:
        return DisassembledInsn(0, b"", "L", f"AD {val16}"), 4
    elif b1 == 0x25:
        return DisassembledInsn(0, b"", "T", f"AD {val16}"), 4

    # Extended DB/DI byte/word/dword load/transfer
    elif b1 == 0x40:
        return DisassembledInsn(0, b"", "L", f"DBB {val16}"), 4
    elif b1 == 0x41:
        return DisassembledInsn(0, b"", "T", f"DBB {val16}"), 4
    elif b1 == 0x42:
        return DisassembledInsn(0, b"", "L", f"DIB {val16}"), 4
    elif b1 == 0x43:
        return DisassembledInsn(0, b"", "T", f"DIB {val16}"), 4
    elif b1 == 0x48:
        return DisassembledInsn(0, b"", "L", f"DBW {val16}"), 4
    elif b1 == 0x49:
        return DisassembledInsn(0, b"", "T", f"DBW {val16}"), 4
    elif b1 == 0x4A:
        return DisassembledInsn(0, b"", "L", f"DIW {val16}"), 4
    elif b1 == 0x4B:
        return DisassembledInsn(0, b"", "T", f"DIW {val16}"), 4
    elif b1 == 0x50:
        return DisassembledInsn(0, b"", "L", f"DBD {val16}"), 4
    elif b1 == 0x51:
        return DisassembledInsn(0, b"", "T", f"DBD {val16}"), 4
    elif b1 == 0x52:
        return DisassembledInsn(0, b"", "L", f"DID {val16}"), 4
    elif b1 == 0x53:
        return DisassembledInsn(0, b"", "T", f"DID {val16}"), 4
    elif b1 in (0x46, 0x47):
        return DisassembledInsn(0, b"", "=", f"DBX {val16}.{b1 & 0x07}"), 4
    elif b1 in (0x56, 0x57):
        return DisassembledInsn(0, b"", "=", f"DIX {val16}.{b1 & 0x07}"), 4

    # Extended L/T local data
    elif b1 == 0x44:
        return DisassembledInsn(0, b"", "L", f"LB {val16}"), 4
    elif b1 == 0x45:
        return DisassembledInsn(0, b"", "T", f"LB {val16}"), 4
    elif b1 == 0x4C:
        return DisassembledInsn(0, b"", "L", f"LW {val16}"), 4
    elif b1 == 0x4D:
        return DisassembledInsn(0, b"", "T", f"LW {val16}"), 4
    elif b1 == 0x54:
        return DisassembledInsn(0, b"", "L", f"LD {val16}"), 4
    elif b1 == 0x55:
        return DisassembledInsn(0, b"", "T", f"LD {val16}"), 4

    # Extended peripheral byte/word/dword I/O
    elif b1 == 0x32:
        return DisassembledInsn(0, b"", "L", f"PEB {val16}"), 4
    elif b1 == 0x33:
        return DisassembledInsn(0, b"", "T", f"PAB {val16}"), 4
    elif b1 == 0x34:
        return DisassembledInsn(0, b"", "L", f"PEB {val16}"), 4
    elif b1 == 0x35:
        return DisassembledInsn(0, b"", "T", f"PAB {val16}"), 4
    elif b1 == 0x36:
        return DisassembledInsn(0, b"", "L", f"PEW {val16}"), 4
    elif b1 == 0x37:
        return DisassembledInsn(0, b"", "T", f"PAW {val16}"), 4
    elif b1 == 0x3A:
        return DisassembledInsn(0, b"", "L", f"PED {val16}"), 4
    elif b1 == 0x3B:
        return DisassembledInsn(0, b"", "T", f"PAD {val16}"), 4

    return None


def _decode_03_misc(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """
    Decode 0x03 xx -- miscellaneous 2-byte/4-byte operations.

    This opcode class covers:
     - Parenthetical operations (nesting)
     - Accumulator operations
     - BLD (program display) variants
     - Block end variants
    """
    if pos + 1 >= length:
        return None
    b1 = data[pos + 1]

    # Miscellaneous DB-register operation
    if b1 == 0x47:
        return DisassembledInsn(0, b"", "TDB", ""), 2

    # Nesting/parenthetical operations
    elif b1 == 0xA6:
        return DisassembledInsn(0, b"", "U(", ""), 2
    elif b1 == 0xA7:
        return DisassembledInsn(0, b"", "UN(", ""), 2
    elif b1 == 0xA8:
        return DisassembledInsn(0, b"", "O", ""), 2
    elif b1 == 0xAE:
        return DisassembledInsn(0, b"", "O(", ""), 2
    elif b1 == 0xAF:
        return DisassembledInsn(0, b"", "ON(", ""), 2
    elif b1 == 0xB6:
        return DisassembledInsn(0, b"", "X(", ""), 2
    elif b1 == 0xB7:
        return DisassembledInsn(0, b"", "XN(", ""), 2
    elif b1 in (0xBC, 0xBD, 0xBE):
        return DisassembledInsn(0, b"", ")", ""), 2
    elif b1 == 0xFC:
        return DisassembledInsn(0, b"", "O", ""), 2
    elif b1 == 0xC1:
        return DisassembledInsn(0, b"", "NOT", ""), 2
    elif b1 == 0xC3:
        return DisassembledInsn(0, b"", "CLR", ""), 2
    elif b1 == 0xC5:
        return DisassembledInsn(0, b"", "SET", ""), 2
    elif b1 == 0xC7:
        return DisassembledInsn(0, b"", "SAVE", ""), 2
    elif b1 == 0xC9:
        return DisassembledInsn(0, b"", "TAK", ""), 2
    elif b1 == 0xCB:
        return DisassembledInsn(0, b"", "PUSH", ""), 2
    elif b1 == 0xCD:
        return DisassembledInsn(0, b"", "POP", ""), 2
    elif b1 == 0xCF:
        return DisassembledInsn(0, b"", "ENT", ""), 2
    elif b1 == 0xD1:
        return DisassembledInsn(0, b"", "LEAVE", ""), 2
    elif b1 == 0xD3:
        return DisassembledInsn(0, b"", "MCRA", ""), 2
    elif b1 == 0xD5:
        return DisassembledInsn(0, b"", "MCRD", ""), 2

    # BLD (program display) extended
    elif b1 == 0x00:
        return DisassembledInsn(0, b"", "BLD", "0"), 2

    # Block end variants
    elif b1 == 0xD7:
        return DisassembledInsn(0, b"", "BE", ""), 2
    elif b1 == 0xD9:
        return DisassembledInsn(0, b"", "BEA", ""), 2
    elif b1 == 0xDB:
        return DisassembledInsn(0, b"", "BEB", ""), 2

    # L STW, T STW
    elif b1 == 0xDD:
        return DisassembledInsn(0, b"", "L", "STW"), 2
    elif b1 == 0xDF:
        return DisassembledInsn(0, b"", "T", "STW"), 2

    # NOP 0 / NOP 1 extended
    elif b1 == 0xE1:
        return DisassembledInsn(0, b"", "NOP", "0"), 2
    elif b1 == 0xE3:
        return DisassembledInsn(0, b"", "NOP", "1"), 2

    # +I, -I, *I, /I (alternate encoding)
    elif b1 == 0x80:
        return DisassembledInsn(0, b"", "+I", ""), 2
    elif b1 == 0x82:
        return DisassembledInsn(0, b"", "-I", ""), 2
    elif b1 == 0x84:
        return DisassembledInsn(0, b"", "*I", ""), 2
    elif b1 == 0x86:
        return DisassembledInsn(0, b"", "/I", ""), 2
    elif b1 == 0x88:
        return DisassembledInsn(0, b"", "+D", ""), 2
    elif b1 == 0x8A:
        return DisassembledInsn(0, b"", "-D", ""), 2
    elif b1 == 0x8C:
        return DisassembledInsn(0, b"", "*D", ""), 2
    elif b1 == 0x8E:
        return DisassembledInsn(0, b"", "/D", ""), 2
    elif b1 == 0x90:
        return DisassembledInsn(0, b"", "MOD", ""), 2
    elif b1 == 0x92:
        return DisassembledInsn(0, b"", "+R", ""), 2
    elif b1 == 0x94:
        return DisassembledInsn(0, b"", "-R", ""), 2
    elif b1 == 0x96:
        return DisassembledInsn(0, b"", "*R", ""), 2
    elif b1 == 0x98:
        return DisassembledInsn(0, b"", "/R", ""), 2

    # Comparison operations (alternate encoding)
    # Integer comparisons (even offsets)
    elif b1 == 0x9A:
        return DisassembledInsn(0, b"", "==I", ""), 2
    elif b1 == 0x9C:
        return DisassembledInsn(0, b"", "<>I", ""), 2
    elif b1 == 0x9E:
        return DisassembledInsn(0, b"", ">I", ""), 2
    elif b1 == 0xA0:
        return DisassembledInsn(0, b"", "<I", ""), 2
    elif b1 == 0xA2:
        return DisassembledInsn(0, b"", ">=I", ""), 2
    elif b1 == 0xA4:
        return DisassembledInsn(0, b"", "<=I", ""), 2
    # Real comparisons (odd offsets)
    elif b1 == 0x9B:
        return DisassembledInsn(0, b"", "==R", ""), 2
    elif b1 == 0x9D:
        return DisassembledInsn(0, b"", "<>R", ""), 2
    elif b1 == 0x9F:
        return DisassembledInsn(0, b"", ">R", ""), 2
    elif b1 == 0xA1:
        return DisassembledInsn(0, b"", "<R", ""), 2
    elif b1 == 0xA3:
        return DisassembledInsn(0, b"", ">=R", ""), 2
    elif b1 == 0xA5:
        return DisassembledInsn(0, b"", "<=R", ""), 2
    # DWord comparisons (even offsets)
    elif b1 == 0xAC:
        return DisassembledInsn(0, b"", "==D", ""), 2
    elif b1 == 0xAE:
        return DisassembledInsn(0, b"", "<>D", ""), 2
    elif b1 == 0xB0:
        return DisassembledInsn(0, b"", ">D", ""), 2
    elif b1 == 0xB2:
        return DisassembledInsn(0, b"", "<D", ""), 2
    elif b1 == 0xB4:
        return DisassembledInsn(0, b"", ">=D", ""), 2
    elif b1 == 0xB6:
        return DisassembledInsn(0, b"", "<=D", ""), 2
    # DWord comparisons (odd offsets -- alternate encoding)
    elif b1 == 0xAD:
        return DisassembledInsn(0, b"", "==D", ""), 2
    elif b1 == 0xAF:
        return DisassembledInsn(0, b"", "<>D", ""), 2
    elif b1 == 0xB1:
        return DisassembledInsn(0, b"", ">D", ""), 2
    elif b1 == 0xB3:
        return DisassembledInsn(0, b"", "<D", ""), 2
    elif b1 == 0xB5:
        return DisassembledInsn(0, b"", ">=D", ""), 2
    elif b1 == 0xB7:
        return DisassembledInsn(0, b"", "<=D", ""), 2

    # Additional nesting/logic ops
    elif b1 == 0xB8:
        return DisassembledInsn(0, b"", "MCR(", ""), 2
    elif b1 == 0xB9:
        return DisassembledInsn(0, b"", ")MCR", ""), 2
    elif b1 == 0xBA:
        return DisassembledInsn(0, b"", "MCRA", ""), 2
    elif b1 == 0xBB:
        return DisassembledInsn(0, b"", "MCRD", ""), 2

    # L STW / T STW (alternate encoding)
    elif b1 == 0xE0:
        return DisassembledInsn(0, b"", "L", "STW"), 2
    elif b1 == 0xE2:
        return DisassembledInsn(0, b"", "T", "STW"), 2

    return None


def _decode_01_misc(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """
    Decode 0x01 xx -- INVI, conversion, and extended operations.
    """
    if pos + 1 >= length:
        return None
    b1 = data[pos + 1]

    if b1 == 0x00:
        return DisassembledInsn(0, b"", "INVI", ""), 2
    elif b1 == 0x01:
        return DisassembledInsn(0, b"", "INVD", ""), 2
    elif b1 == 0x02:
        return DisassembledInsn(0, b"", "NEGI", ""), 2
    elif b1 == 0x03:
        return DisassembledInsn(0, b"", "NEGD", ""), 2
    elif b1 == 0x04:
        return DisassembledInsn(0, b"", "NEGR", ""), 2
    elif b1 == 0x05:
        return DisassembledInsn(0, b"", "TAW", ""), 2
    elif b1 == 0x06:
        return DisassembledInsn(0, b"", "TAD", ""), 2
    elif b1 == 0x08:
        return DisassembledInsn(0, b"", "ITD", ""), 2
    elif b1 == 0x09:
        return DisassembledInsn(0, b"", "DTR", ""), 2
    elif b1 == 0x0A:
        return DisassembledInsn(0, b"", "ITB", ""), 2
    elif b1 == 0x0B:
        return DisassembledInsn(0, b"", "BTI", ""), 2
    elif b1 == 0x0C:
        return DisassembledInsn(0, b"", "DTB", ""), 2
    elif b1 == 0x0D:
        return DisassembledInsn(0, b"", "BTD", ""), 2
    elif b1 == 0x0E:
        return DisassembledInsn(0, b"", "RND", ""), 2
    elif b1 == 0x0F:
        return DisassembledInsn(0, b"", "TRUNC", ""), 2
    elif b1 == 0x10:
        return DisassembledInsn(0, b"", "RND+", ""), 2
    elif b1 == 0x11:
        return DisassembledInsn(0, b"", "RND-", ""), 2
    elif b1 == 0x12:
        return DisassembledInsn(0, b"", "ABS", ""), 2
    elif b1 == 0x14:
        return DisassembledInsn(0, b"", "SQR", ""), 2
    elif b1 == 0x15:
        return DisassembledInsn(0, b"", "SQRT", ""), 2
    elif b1 == 0x16:
        return DisassembledInsn(0, b"", "EXP", ""), 2
    elif b1 == 0x17:
        return DisassembledInsn(0, b"", "LN", ""), 2
    elif b1 == 0x18:
        return DisassembledInsn(0, b"", "SIN", ""), 2
    elif b1 == 0x19:
        return DisassembledInsn(0, b"", "COS", ""), 2
    elif b1 == 0x1A:
        return DisassembledInsn(0, b"", "TAN", ""), 2
    elif b1 == 0x1B:
        return DisassembledInsn(0, b"", "ASIN", ""), 2
    elif b1 == 0x1C:
        return DisassembledInsn(0, b"", "ACOS", ""), 2
    elif b1 == 0x1D:
        return DisassembledInsn(0, b"", "ATAN", ""), 2

    # CAW/CAD (complement accumulator word/dword -- alternate encoding)
    elif b1 == 0x1E:
        return DisassembledInsn(0, b"", "CAW", ""), 2
    elif b1 == 0x1F:
        return DisassembledInsn(0, b"", "CAD", ""), 2

    # Word logic (alternate encoding)
    elif b1 == 0x20:
        return DisassembledInsn(0, b"", "UW", ""), 2
    elif b1 == 0x21:
        return DisassembledInsn(0, b"", "OW", ""), 2
    elif b1 == 0x22:
        return DisassembledInsn(0, b"", "XOW", ""), 2
    elif b1 == 0x23:
        return DisassembledInsn(0, b"", "UD", ""), 2
    elif b1 == 0x24:
        return DisassembledInsn(0, b"", "OD", ""), 2
    elif b1 == 0x25:
        return DisassembledInsn(0, b"", "XOD", ""), 2

    # Math operations (alternate encoding)
    elif b1 == 0x80:
        return DisassembledInsn(0, b"", "+I", ""), 2
    elif b1 == 0x81:
        return DisassembledInsn(0, b"", "-I", ""), 2
    elif b1 == 0x82:
        return DisassembledInsn(0, b"", "*I", ""), 2
    elif b1 == 0x83:
        return DisassembledInsn(0, b"", "/I", ""), 2
    elif b1 == 0x84:
        return DisassembledInsn(0, b"", "+R", ""), 2
    elif b1 == 0x85:
        return DisassembledInsn(0, b"", "-R", ""), 2
    elif b1 == 0x86:
        return DisassembledInsn(0, b"", "*R", ""), 2
    elif b1 == 0x87:
        return DisassembledInsn(0, b"", "/R", ""), 2
    elif b1 == 0x88:
        return DisassembledInsn(0, b"", "+D", ""), 2
    elif b1 == 0x89:
        return DisassembledInsn(0, b"", "-D", ""), 2
    elif b1 == 0x8A:
        return DisassembledInsn(0, b"", "*D", ""), 2
    elif b1 == 0x8B:
        return DisassembledInsn(0, b"", "/D", ""), 2
    elif b1 == 0x8C:
        return DisassembledInsn(0, b"", "MOD", ""), 2
    elif b1 == 0x8D:
        return DisassembledInsn(0, b"", "NEGR", ""), 2

    # Comparisons (alternate encoding)
    elif b1 == 0x90:
        return DisassembledInsn(0, b"", "==I", ""), 2
    elif b1 == 0x91:
        return DisassembledInsn(0, b"", "<>I", ""), 2
    elif b1 == 0x92:
        return DisassembledInsn(0, b"", ">I", ""), 2
    elif b1 == 0x93:
        return DisassembledInsn(0, b"", "<I", ""), 2
    elif b1 == 0x94:
        return DisassembledInsn(0, b"", ">=I", ""), 2
    elif b1 == 0x95:
        return DisassembledInsn(0, b"", "<=I", ""), 2
    elif b1 == 0x96:
        return DisassembledInsn(0, b"", "==D", ""), 2
    elif b1 == 0x97:
        return DisassembledInsn(0, b"", "<>D", ""), 2
    elif b1 == 0x98:
        return DisassembledInsn(0, b"", ">D", ""), 2
    elif b1 == 0x99:
        return DisassembledInsn(0, b"", "<D", ""), 2
    elif b1 == 0x9A:
        return DisassembledInsn(0, b"", ">=D", ""), 2
    elif b1 == 0x9B:
        return DisassembledInsn(0, b"", "<=D", ""), 2
    elif b1 == 0x9C:
        return DisassembledInsn(0, b"", "==R", ""), 2
    elif b1 == 0x9D:
        return DisassembledInsn(0, b"", "<>R", ""), 2
    elif b1 == 0x9E:
        return DisassembledInsn(0, b"", ">R", ""), 2
    elif b1 == 0x9F:
        return DisassembledInsn(0, b"", "<R", ""), 2
    elif b1 == 0xA0:
        return DisassembledInsn(0, b"", ">=R", ""), 2
    elif b1 == 0xA1:
        return DisassembledInsn(0, b"", "<=R", ""), 2

    # Extended nesting/logic
    elif b1 == 0xB0:
        return DisassembledInsn(0, b"", "U(", ""), 2
    elif b1 == 0xB1:
        return DisassembledInsn(0, b"", "UN(", ""), 2
    elif b1 == 0xB2:
        return DisassembledInsn(0, b"", "O(", ""), 2
    elif b1 == 0xB3:
        return DisassembledInsn(0, b"", "ON(", ""), 2
    elif b1 == 0xB4:
        return DisassembledInsn(0, b"", "X(", ""), 2
    elif b1 == 0xB5:
        return DisassembledInsn(0, b"", "XN(", ""), 2
    elif b1 == 0xB6:
        return DisassembledInsn(0, b"", ")", ""), 2
    elif b1 == 0xB7:
        return DisassembledInsn(0, b"", "O", ""), 2
    elif b1 == 0xB8:
        return DisassembledInsn(0, b"", "MCR(", ""), 2

    # Extended 4-byte forms: shift/rotate with count operand.
    # Sanity check: word ops max 15, dword ops max 31, INC/DEC max 255.
    # Values outside these ranges indicate the bytes are not actually
    # shift/rotate instructions (misidentification — likely a 2-byte
    # 0x01 xx instruction followed by unrelated bytes).
    if pos + 3 < length:
        val16 = struct.unpack_from(">H", data, pos + 2)[0]
        if b1 == 0x30 and val16 <= 15:
            return DisassembledInsn(0, b"", "SLW", str(val16)), 4
        elif b1 == 0x31 and val16 <= 15:
            return DisassembledInsn(0, b"", "SRW", str(val16)), 4
        elif b1 == 0x32 and val16 <= 31:
            return DisassembledInsn(0, b"", "SLD", str(val16)), 4
        elif b1 == 0x33 and val16 <= 31:
            return DisassembledInsn(0, b"", "SRD", str(val16)), 4
        elif b1 == 0x34 and val16 <= 15:
            return DisassembledInsn(0, b"", "SSI", str(val16)), 4
        elif b1 == 0x35 and val16 <= 31:
            return DisassembledInsn(0, b"", "SSD", str(val16)), 4
        elif b1 == 0x36 and val16 <= 31:
            return DisassembledInsn(0, b"", "RLD", str(val16)), 4
        elif b1 == 0x37 and val16 <= 31:
            return DisassembledInsn(0, b"", "RRD", str(val16)), 4
        # INC/DEC extended
        elif b1 == 0x40 and val16 <= 255:
            return DisassembledInsn(0, b"", "INC", str(val16)), 4
        elif b1 == 0x41 and val16 <= 255:
            return DisassembledInsn(0, b"", "DEC", str(val16)), 4
        # + (add constant to ACCU1)
        elif b1 == 0x44:
            signed_val = struct.unpack_from(">h", data, pos + 2)[0]
            return DisassembledInsn(0, b"", "+", str(signed_val)), 4
        elif b1 == 0x45:
            signed_val = struct.unpack_from(">h", data, pos + 2)[0]
            return DisassembledInsn(0, b"", "+", str(signed_val)), 4
        elif b1 == 0x47:
            if val16 > 32767:
                return DisassembledInsn(0, b"", "NOP", "0"), 4
            return DisassembledInsn(0, b"", "BLD", str(val16)), 4

    return None


def _decode_09_misc(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """
    Decode 0x09 xx -- NEGI, shift/rotate, and extended operations.
    """
    if pos + 1 >= length:
        return None
    b1 = data[pos + 1]

    if b1 == 0x00:
        return DisassembledInsn(0, b"", "NEGI", ""), 2
    elif b1 == 0x01:
        return DisassembledInsn(0, b"", "NEGD", ""), 2
    elif b1 == 0x02:
        return DisassembledInsn(0, b"", "NEGR", ""), 2
    elif b1 == 0x03:
        return DisassembledInsn(0, b"", "ABS", ""), 2

    # Shift/rotate operations (alternate encoding)
    elif b1 == 0x10:
        return DisassembledInsn(0, b"", "SSI", ""), 2
    elif b1 == 0x11:
        return DisassembledInsn(0, b"", "SSD", ""), 2
    elif b1 == 0x12:
        return DisassembledInsn(0, b"", "SLW", ""), 2
    elif b1 == 0x13:
        return DisassembledInsn(0, b"", "SRW", ""), 2
    elif b1 == 0x14:
        return DisassembledInsn(0, b"", "SLD", ""), 2
    elif b1 == 0x15:
        return DisassembledInsn(0, b"", "SRD", ""), 2
    elif b1 == 0x16:
        return DisassembledInsn(0, b"", "RLD", ""), 2
    elif b1 == 0x17:
        return DisassembledInsn(0, b"", "RRD", ""), 2
    elif b1 == 0x18:
        return DisassembledInsn(0, b"", "RLDA", ""), 2
    elif b1 == 0x19:
        return DisassembledInsn(0, b"", "RRDA", ""), 2

    # Word logic (alternate encoding)
    elif b1 == 0x20:
        return DisassembledInsn(0, b"", "UW", ""), 2
    elif b1 == 0x21:
        return DisassembledInsn(0, b"", "OW", ""), 2
    elif b1 == 0x22:
        return DisassembledInsn(0, b"", "XOW", ""), 2
    elif b1 == 0x23:
        return DisassembledInsn(0, b"", "UD", ""), 2
    elif b1 == 0x24:
        return DisassembledInsn(0, b"", "OD", ""), 2
    elif b1 == 0x25:
        return DisassembledInsn(0, b"", "XOD", ""), 2

    return None


def _decode_08_misc(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """
    Decode 0x08 xx -- miscellaneous timer/parameter/conversion operations.
    """
    if pos + 1 >= length:
        return None
    b1 = data[pos + 1]

    # Conversion / type operations (alternate encoding)
    if b1 == 0x00:
        return DisassembledInsn(0, b"", "ITD", ""), 2
    elif b1 == 0x01:
        return DisassembledInsn(0, b"", "DTR", ""), 2
    elif b1 == 0x02:
        return DisassembledInsn(0, b"", "ITB", ""), 2
    elif b1 == 0x03:
        return DisassembledInsn(0, b"", "BTI", ""), 2
    elif b1 == 0x04:
        return DisassembledInsn(0, b"", "DTB", ""), 2
    elif b1 == 0x05:
        return DisassembledInsn(0, b"", "BTD", ""), 2
    elif b1 == 0x06:
        return DisassembledInsn(0, b"", "RND", ""), 2
    elif b1 == 0x07:
        return DisassembledInsn(0, b"", "TRUNC", ""), 2
    elif b1 == 0x08:
        return DisassembledInsn(0, b"", "RND+", ""), 2
    elif b1 == 0x09:
        return DisassembledInsn(0, b"", "RND-", ""), 2

    # INC/DEC with larger operand
    elif b1 == 0x0A:
        return DisassembledInsn(0, b"", "INC", "1"), 2
    elif b1 == 0x0B:
        return DisassembledInsn(0, b"", "DEC", "1"), 2

    # Accumulator operations
    elif b1 == 0x10:
        return DisassembledInsn(0, b"", "TAK", ""), 2
    elif b1 == 0x12:
        return DisassembledInsn(0, b"", "PUSH", ""), 2
    elif b1 == 0x14:
        return DisassembledInsn(0, b"", "POP", ""), 2

    # BLD variants
    elif b1 == 0x20:
        return DisassembledInsn(0, b"", "BLD", "0"), 2

    # Extended shift/rotate
    elif b1 == 0x30:
        return DisassembledInsn(0, b"", "SSI", ""), 2
    elif b1 == 0x31:
        return DisassembledInsn(0, b"", "SSD", ""), 2
    elif b1 == 0x32:
        return DisassembledInsn(0, b"", "SLW", ""), 2
    elif b1 == 0x33:
        return DisassembledInsn(0, b"", "SRW", ""), 2
    elif b1 == 0x34:
        return DisassembledInsn(0, b"", "SLD", ""), 2
    elif b1 == 0x35:
        return DisassembledInsn(0, b"", "SRD", ""), 2
    elif b1 == 0x36:
        return DisassembledInsn(0, b"", "RLD", ""), 2
    elif b1 == 0x37:
        return DisassembledInsn(0, b"", "RRD", ""), 2
    elif b1 == 0x38:
        return DisassembledInsn(0, b"", "RLDA", ""), 2
    elif b1 == 0x39:
        return DisassembledInsn(0, b"", "RRDA", ""), 2
    elif b1 == 0x8E:
        return DisassembledInsn(0, b"", "/D", ""), 2
    elif b1 == 0xA8:
        return DisassembledInsn(0, b"", "O", ""), 2

    return None


# ---------------------------------------------------------------------------
# Jump label generation
# ---------------------------------------------------------------------------

def assign_labels(insns: List[DisassembledInsn]) -> dict:
    """
    Scan for jump targets and assign symbolic labels.
    Returns a dict mapping byte offset -> label string.

    Only assigns labels for targets that land on actual instruction
    boundaries.  Jumps to non-boundary offsets keep their raw $XXXX
    operand and are emitted as NOP 0 with a comment by the AWL writer.
    """
    label_map = {}
    label_count = 0

    # Build set of instruction offsets for boundary check
    insn_offsets = {insn.offset for insn in insns}

    # Collect all jump targets
    jump_mnemonics = {
        "SPA", "SPL", "LOOP", "SPB", "SPBN", "SPBB", "SPBNB",
        "SPBI", "SPBIN", "SPO", "SPS", "SPZ", "SPN", "SPP",
        "SPM", "SPPZ", "SPMZ", "SPU",
    }

    for insn in insns:
        if insn.mnemonic in jump_mnemonics and insn.operand.startswith("$"):
            try:
                target = insns[0].offset + int(insn.operand[1:], 16)
                # Only assign a label if target is a valid instruction boundary
                if target in insn_offsets and target not in label_map:
                    label_map[target] = f"M{label_count:03d}"
                    label_count += 1
            except ValueError:
                pass

    # Update jump operands to use labels (only for valid targets)
    for insn in insns:
        if insn.mnemonic in jump_mnemonics and insn.operand.startswith("$"):
            try:
                target = insns[0].offset + int(insn.operand[1:], 16)
                if target in label_map:
                    insn.operand = label_map[target]
                else:
                    # Target doesn't land on instruction boundary —
                    # convert to NOP to avoid parse errors
                    insn.comment = f"jump to non-boundary 0x{target:04X}"
                    insn.mnemonic = "NOP"
                    insn.operand = "0"
            except ValueError:
                pass

    return label_map
