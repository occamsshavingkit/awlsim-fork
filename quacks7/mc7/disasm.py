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
    0xD8: "U",     0xD9: "UN",    0xDA: "O",     0xDB: "ON",
    0xDC: "=",     0xDD: "FP",    0xDE: "FN",
}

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
    0x52: ("L", 2),   # L IW/QW
    0x53: ("T", 2),   # T IW/QW
    0x5A: ("L", 4),   # L ID/QD
    0x5B: ("T", 4),   # T ID/QD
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


# ---------------------------------------------------------------------------
# Comparison opcodes (2-byte, no operand)
# ---------------------------------------------------------------------------
_CMP_OPS = {
    0x21: ">I",
    0x29: ">R",      # Also: SLD if byte[1] < 0x10
    0x31: ">R",
    0x39: ">D",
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
            nbytes = min(2, length - pos)
            raw = data[pos:pos + nbytes]
            hex_str = " ".join(f"0x{b:02X}" for b in raw)
            insns.append(DisassembledInsn(
                offset=start_offset + pos,
                raw=raw,
                mnemonic="NOP",
                operand="0",
                comment=f"UNKNOWN OPCODE: {hex_str}",
            ))
            pos += nbytes
        else:
            insn, nbytes = result
            insn.offset = start_offset + pos
            insn.raw = data[pos:pos + nbytes]
            insns.append(insn)
            pos += nbytes

    return insns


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
        return DisassembledInsn(0, b"", "CC", f"FC {b1}"), 2

    if b0 == 0x3D:
        # UC FC n (unconditional call)
        return DisassembledInsn(0, b"", "UC", f"FC {b1}"), 2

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
    # SSI with count -- 0x29 when b1 < 0x10
    # -----------------------------------------------------------------------
    if b0 == 0x29:
        if b1 < 0x10:
            return DisassembledInsn(0, b"", "SLD", str(b1)), 2

    # -----------------------------------------------------------------------
    # Comparison: 0x21, 0x31, 0x39, 0x41, 0x49, 0x51, 0x58, 0x59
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
        # Extended comparisons (0x21 0x80+ = alternate encoding)
        elif b1 == 0x80:
            return DisassembledInsn(0, b"", "==I", ""), 2
        elif b1 == 0x81:
            return DisassembledInsn(0, b"", "<>I", ""), 2
        elif b1 == 0x82:
            return DisassembledInsn(0, b"", ">I", ""), 2
        elif b1 == 0x83:
            return DisassembledInsn(0, b"", "<I", ""), 2
        elif b1 == 0x84:
            return DisassembledInsn(0, b"", ">=I", ""), 2
        elif b1 == 0x85:
            return DisassembledInsn(0, b"", "<=I", ""), 2
        elif b1 == 0xC0:
            return DisassembledInsn(0, b"", "==I", ""), 2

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
            operand_word = struct.unpack_from(">H", data, pos + 2)[0]
            if operand_word > 32767:
                return DisassembledInsn(0, b"", "NOP", "0"), 4
            return DisassembledInsn(0, b"", "BLD", str(operand_word)), 4
        mnem = _BITOP_79.get(op_code)
        if mnem and pos + 3 < length:
            operand_word = struct.unpack_from(">H", data, pos + 2)[0]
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
    # Evidence: /var/lib/quacks7/mc7-gaps/gaps.jsonl — repeated FF FF at
    # byte_offset=0 with mc7_length=2 for real OB1/FC1 blocks;
    # /var/lib/quacks7/mc7-gaps/ca2fd00f...mc7 confirms the full mc7=FF FF.
    # -----------------------------------------------------------------------
    if b0 == 0xFF and b1 == 0xFF:
        return DisassembledInsn(0, b"", "NOP", "0"), 2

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
        return _decode_01_misc(data, pos, length)

    # -----------------------------------------------------------------------
    # 0x09 xx -- Extended 2-byte / 4-byte operations
    # -----------------------------------------------------------------------
    if b0 == 0x09:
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

def _decode_fb_extended(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """Decode 0xFB xx family -- extended bit/byte/word operations."""
    if pos + 3 >= length:
        return None
    b1 = data[pos + 1]
    operand_word = struct.unpack_from(">H", data, pos + 2)[0]
    area_code = (operand_word >> 12) & 0x07
    byte_addr = (operand_word >> 3) & 0x1FF
    bit_n = operand_word & 0x07

    # BLD (program display, extended — clamp to signed 16-bit range)
    if b1 == 0x00:
        if operand_word > 32767:
            return DisassembledInsn(0, b"", "NOP", "0"), 4
        return DisassembledInsn(0, b"", "BLD", str(operand_word)), 4

    # Bit operations
    bit_ops = {
        0x01: "U",   0x02: "UN",  0x03: "O",   0x04: "ON",
        0x05: "X",   0x06: "XN",  0x07: "S",   0x08: "R",
        0x09: "=",   0x0A: "FP",  0x0B: "FN",
    }
    if b1 in bit_ops:
        m = bit_ops[b1]
        return DisassembledInsn(0, b"", m, _area_bit(area_code, byte_addr, bit_n, m)), 4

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
        return DisassembledInsn(0, b"", m, _area_bit(area_code, byte_addr, bit_n, m)), 4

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
    if pos + 3 >= length:
        return None
    b1 = data[pos + 1]
    val = struct.unpack_from(">H", data, pos + 2)[0]

    tc_type = "T" if (b1 & 0x80) == 0 else "Z"
    op_code = b1 & 0x7F

    tc_ops = {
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

    mnem = tc_ops.get(op_code)
    if mnem:
        return DisassembledInsn(0, b"", mnem, f"{tc_type} {val}"), 4
    return None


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
    }
    if b1 in simple_ops:
        mnem, operand = simple_ops[b1]
        return DisassembledInsn(0, b"", mnem, operand), 2

    # 4-byte forms: LAR1/LAR2/TAR1/TAR2 with 16-bit pointer
    ar_4byte = {
        0x0A: "LAR1",  0x0B: "LAR2",
        0x0D: "TAR1",  0x0E: "TAR2",
    }
    if b1 in ar_4byte and pos + 3 < length:
        val16 = struct.unpack_from(">H", data, pos + 2)[0]
        byte_off = val16 >> 3
        bit_off = val16 & 0x07
        return DisassembledInsn(0, b"", ar_4byte[b1], f"P#{byte_off}.{bit_off}"), 4

    # 6-byte forms with 32-bit operand
    if b1 in (0x03, 0x10, 0x11, 0x12, 0x14, 0x15, 0x16, 0x18, 0x19, 0x63, 0x67, 0x6B, 0x6F, 0xC3):
        if pos + 5 < length:
            val32 = struct.unpack_from(">I", data, pos + 2)[0]
            fe_6byte = {
                0x03: "LAR1", 0x10: "LAR1", 0x12: "LAR2",
                0x14: "TAR1", 0x16: "TAR2",
                0x18: "+AR1", 0x19: "+AR2",
                0x63: "LAR1", 0x67: "LAR2",
                0x6B: "TAR1", 0x6F: "TAR2",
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


def _decode_ff_call(data: bytes, pos: int, length: int) -> Optional[Tuple[DisassembledInsn, int]]:
    """
    Decode 0xFF xx -- CALL FB/SFB with instance data block.

    Format:
        0xFF 0xF8 nn nn mm mm  -- CALL FB nn, DB mm  (6 bytes)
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

    # 6-byte CALL FB nn, DB mm
    if b1 == 0xF8:
        if pos + 5 < length:
            fb_num = struct.unpack_from(">H", data, pos + 2)[0]
            db_num = struct.unpack_from(">H", data, pos + 4)[0]
            return DisassembledInsn(0, b"", "CALL", f"FB {fb_num}, DB {db_num}"), 6
    # 6-byte CALL SFB nn, DB mm
    elif b1 == 0xFF:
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
        return DisassembledInsn(0, b"", "CALL", f"FC {block_num}"), 4
    elif b1 == 0xFF:
        return DisassembledInsn(0, b"", "CALL", f"SFC {block_num}"), 4
    elif b1 == 0x78:
        return DisassembledInsn(0, b"", "UC", f"FC {block_num}"), 4
    elif b1 == 0x7F:
        return DisassembledInsn(0, b"", "UC", f"SFC {block_num}"), 4
    elif b1 == 0xB8:
        return DisassembledInsn(0, b"", "CC", f"FC {block_num}"), 4
    elif b1 == 0xBF:
        return DisassembledInsn(0, b"", "CC", f"SFC {block_num}"), 4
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

    # Nesting/parenthetical operations
    if b1 == 0xA6:
        return DisassembledInsn(0, b"", "U(", ""), 2
    elif b1 == 0xA7:
        return DisassembledInsn(0, b"", "UN(", ""), 2
    elif b1 == 0xAE:
        return DisassembledInsn(0, b"", "O(", ""), 2
    elif b1 == 0xAF:
        return DisassembledInsn(0, b"", "ON(", ""), 2
    elif b1 == 0xB6:
        return DisassembledInsn(0, b"", "X(", ""), 2
    elif b1 == 0xB7:
        return DisassembledInsn(0, b"", "XN(", ""), 2
    elif b1 == 0xBE:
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
                target = int(insn.operand[1:], 16)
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
                target = int(insn.operand[1:], 16)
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
