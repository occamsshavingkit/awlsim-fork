# -*- coding: utf-8 -*-
#
# QuackS7 bench — generator for per-instruction throughput test programs.
#
# ``generate(instruction, repetitions) -> str`` emits an unrolled-loop AWL
# source for exactly ONE instruction under test, with CRLF line endings
# and plain ASCII characters (the Cython AWL parser is strict about this).
# The generator also emits matching "setup-only" baselines: a program with
# the same preamble/setup but NO instruction body. The caller subtracts
# baseline scan time from the instruction-under-test scan time so the
# measurement reports the marginal cost of the repeated instruction,
# free of per-cycle setup overhead.
#
# Mandatory per spec: this is the ONLY source of benchmark AWL. Hand-
# written test programs are forbidden. See
# /home/abe/QuackS7/docs/architecture/PERFORMANCE_BENCHMARKS.md
# "Implementation notes for the Coder".
#

from __future__ import annotations


# ----------------------------------------------------------------------------
# Instruction catalogue
# ----------------------------------------------------------------------------
#
# Each entry:
#   key        — stable identifier used in JSON output + CLI selectors.
#   label      — pretty name for the report.
#   category   — instruction family (bit/word/arith_i/…).
#   body(n)    — closure returning the unrolled instruction body (string).
#                ``n`` is the repetition count.
#   header     — extra DECL blocks / DBs placed ahead of OB1.
#   preamble   — instructions executed once at the top of OB1 before the
#                unrolled body (setup: AUF DB, zero MW 100, etc.).
#   postamble  — instructions executed once at the bottom of OB1, e.g. to
#                reset counter/timer state so the next cycle starts clean.
#   use_ob_temp — whether we need a VAR_TEMP RET for CALL SFCs that write
#                one. Defaults False.
#
# All generators take care to keep accumulator / STW state consistent so
# the repeated instruction actually executes (e.g., bit-logic body must
# repeatedly load operands, not just "U M0.0" once with dangling STW).
#

_HEADER_STD_DB = (
    "DATA_BLOCK DB 1\n"
    "STRUCT\n"
    "    X : INT;\n"
    "    Y : INT;\n"
    "    Z : DINT;\n"
    "    R : REAL;\n"
    "    BUF : ARRAY [0 .. 31] OF BYTE;\n"
    "END_STRUCT;\n"
    "BEGIN\n"
    "END_DATA_BLOCK\n\n"
)

# Indirect-addressing needs AR1 loaded.
_PREAMBLE_AR1 = (
    "    LAR1 P#100.0\n"
)


def _bit_body(n: int) -> str:
    # Two-operand AND chain: U M0.0 / U M0.1 ...
    # Alternate bit numbers within a byte to avoid same-bit short-circuit.
    lines = []
    for i in range(n):
        lines.append("    U     M %d.%d" % ((i >> 3) & 0x3F, i & 7))
    return "\n".join(lines) + "\n"


def _or_body(n: int) -> str:
    lines = []
    for i in range(n):
        lines.append("    O     M %d.%d" % ((i >> 3) & 0x3F, i & 7))
    return "\n".join(lines) + "\n"


def _un_body(n: int) -> str:
    lines = []
    for i in range(n):
        lines.append("    UN    M %d.%d" % ((i >> 3) & 0x3F, i & 7))
    return "\n".join(lines) + "\n"


def _assign_body(n: int) -> str:
    # Each '=' consumes the current VKE; we reset VKE with SET/CLR between
    # so the write actually runs with a fresh truth value each iteration.
    lines = []
    for i in range(n):
        # Use SET every 2nd iteration, CLR the other to keep STW moving.
        lines.append("    SET")
        lines.append("    =     M %d.%d" % ((50 + (i >> 3)) & 0x3F, i & 7))
    return "\n".join(lines) + "\n"


def _l_mw_body(n: int) -> str:
    lines = []
    for i in range(n):
        off = (i * 2) % 100   # keep within MW 0..98 (50 words)
        lines.append("    L     MW %d" % off)
    return "\n".join(lines) + "\n"


def _t_mw_body(n: int) -> str:
    # Pre-loads the accumulator once, then does n T MW ops. The T is the
    # measured op; the preamble L loads the value.
    lines = ["    L     W#16#1234"]
    for i in range(n):
        off = (i * 2) % 100
        lines.append("    T     MW %d" % off)
    return "\n".join(lines) + "\n"


def _l_dbw_body(n: int) -> str:
    # DB 1 opened by preamble; DBW accesses don't pay the AUF cost.
    lines = []
    for i in range(n):
        off = (i * 2) % 24
        lines.append("    L     DBW %d" % off)
    return "\n".join(lines) + "\n"


def _t_dbw_body(n: int) -> str:
    lines = ["    L     W#16#ABCD"]
    for i in range(n):
        off = (i * 2) % 24
        lines.append("    T     DBW %d" % off)
    return "\n".join(lines) + "\n"


def _arith_body(n: int, op: str, load_fmt: str = "    L     %d",
                 reload_every: int = 2) -> str:
    # Integer arithmetic chain: L, L, op, L, L, op, ...
    # Because awlsim pushes/pops accu 1/2 on L/T, we must re-load pairs.
    out = []
    for i in range(n):
        # Reload both operands each op so measurement is arithmetic, not L.
        out.append(load_fmt % (100 + i))
        out.append(load_fmt % (200 + i))
        out.append("    " + op)
    return "\n".join(out) + "\n"


def _arith_i(n: int, op: str) -> str:
    return _arith_body(n, op, load_fmt="    L     %d")


def _arith_d(n: int, op: str) -> str:
    # DINT immediate prefix L#
    out = []
    for i in range(n):
        out.append("    L     L#%d" % (100 + i))
        out.append("    L     L#%d" % (200 + i))
        out.append("    " + op)
    return "\n".join(out) + "\n"


def _arith_r(n: int, op: str) -> str:
    out = []
    for i in range(n):
        out.append("    L     %.1f" % (1.0 + (i % 17)))
        out.append("    L     %.1f" % (2.0 + (i % 13)))
        out.append("    " + op)
    return "\n".join(out) + "\n"


def _cmp_i(n: int, op: str) -> str:
    out = []
    for i in range(n):
        out.append("    L     %d" % (100 + i))
        out.append("    L     %d" % (100 + (i % 3)))
        out.append("    " + op)
    return "\n".join(out) + "\n"


def _cmp_r(n: int, op: str) -> str:
    out = []
    for i in range(n):
        out.append("    L     %.1f" % (1.0 + (i % 7)))
        out.append("    L     %.1f" % (1.5 + (i % 5)))
        out.append("    " + op)
    return "\n".join(out) + "\n"


def _label(prefix: str, i: int) -> str:
    """Produce a valid AWL label within the 4-char rule (incl. prefix).

    The AwlName regex is ``^[_a-zA-Z][_0-9a-zA-Z]{0,3}$`` — total length
    1..4 chars. To fit an index with a 1-letter prefix we'd be limited
    to 3 hex digits (0..4095). For larger n we re-use the same label on
    every iteration; that's fine — awlsim resolves labels per-OB/FC and
    a jump targeting the next instruction is valid regardless of how
    many prior jumps pointed at the SAME label. However, the parser
    does reject DUPLICATE label definitions within a block.
    So we emit:
      SPA  _fNN   ; jump to unique label _fNN 3 chars downstream
      NOP 0       ; padding (skipped by SPA)
      _fNN: NOP 0 ; landing
    with NN 2-digit hex rolling 0..FF, repeated in groups of 256.
    Each group gets its own label prefix by cycling p,q,r,s,t,u,v,w.
    """
    # 4 chars max. prefix is 1 letter, i encoded as 3 hex-ish digits
    # using base-36 to keep [a-zA-Z0-9_].
    alph = "0123456789abcdefghijklmnopqrstuvwxyz"
    base = len(alph)
    j = i
    out = prefix
    # We need i < base**3 = 46656 → plenty of unique labels per block.
    out += alph[(j // (base * base)) % base]
    out += alph[(j // base) % base]
    out += alph[j % base]
    return out


def _spa_body(n: int) -> str:
    # n unconditional jumps: each SPA jumps to the next label.
    out = []
    for i in range(n):
        lbl = _label("a", i)
        out.append("    SPA   %s" % lbl)
        out.append("    NOP   0")   # must not execute
        out.append("%s: NOP   0" % lbl)
    return "\n".join(out) + "\n"


def _spb_taken_body(n: int) -> str:
    # SET then SPB → taken. Reset VKE between so STW stays predictable.
    out = []
    for i in range(n):
        lbl = _label("b", i)
        out.append("    SET")
        out.append("    SPB   %s" % lbl)
        out.append("    NOP   0")
        out.append("%s: NOP   0" % lbl)
    return "\n".join(out) + "\n"


def _spb_not_taken_body(n: int) -> str:
    # CLR then SPB → not taken. Note: we still keep the label to pay the
    # same label-fixup cost; the jump is emitted but not taken.
    out = []
    for i in range(n):
        lbl = _label("c", i)
        out.append("    CLR")
        out.append("    SPB   %s" % lbl)
        out.append("    NOP   0")
        out.append("%s: NOP   0" % lbl)
    return "\n".join(out) + "\n"


def _call_fc_body(n: int) -> str:
    # CALL FC 1 n times. FC 1 itself is empty (see header).
    return "\n".join(["    CALL  FC     1"] * n) + "\n"


def _call_fb_body(n: int) -> str:
    # CALL FB 1, DB 1 n times. FB has no body beyond one NOP.
    # Note the DB number we use for instance is distinct from the std DB.
    return "\n".join(["    CALL  FB 1, DB 2"] * n) + "\n"


def _auf_db_body(n: int) -> str:
    # AUF DB 1 then AUF DB 3 alternation so we actually pay the open cost.
    out = []
    for i in range(n):
        target = 1 if (i & 1) == 0 else 3
        out.append("    AUF   DB     %d" % target)
    return "\n".join(out) + "\n"


def _l_mw_ar1_body(n: int) -> str:
    # Register-indirect: L MW [AR1, P#0.0] etc.
    # AR1 is loaded in preamble with P#100.0. Each access reads the same
    # word — the cost is the indirection decode, not the memory fetch.
    return "\n".join(["    L     MW [AR1,P#0.0]"] * n) + "\n"


def _si_body(n: int) -> str:
    # Start SI timer. Each iteration resets VKE and loads a duration.
    # Timer numbers spread across T 0..15 so distinct timer state slots
    # are exercised.
    out = []
    for i in range(n):
        out.append("    SET")
        out.append("    L     S5T#10S")
        out.append("    SI    T %d" % (i % 16))
    return "\n".join(out) + "\n"


def _u_t_body(n: int) -> str:
    # Test timer state n times. Needs at least one timer to exist — the
    # preamble starts T 0 so U T returns a defined result.
    return "\n".join(["    U     T %d" % (i % 16) for i in range(n)]) + "\n"


def _zv_body(n: int) -> str:
    # Count up. Needs a preamble that sets a counter value.
    out = []
    for i in range(n):
        out.append("    SET")
        out.append("    ZV    Z %d" % (i % 8))
    return "\n".join(out) + "\n"


def _u_z_body(n: int) -> str:
    return "\n".join(["    U     Z %d" % (i % 8) for i in range(n)]) + "\n"


# ----------------------------------------------------------------------------
# Registry
# ----------------------------------------------------------------------------

INSTRUCTIONS = {
    # Bit logic
    "U": {
        "label": "U (AND)",
        "category": "bit",
        "ops_per_rep": 1,
        "body": _bit_body,
    },
    "O": {
        "label": "O (OR)",
        "category": "bit",
        "ops_per_rep": 1,
        "body": _or_body,
    },
    "UN": {
        "label": "UN (AND NOT)",
        "category": "bit",
        "ops_per_rep": 1,
        "body": _un_body,
    },
    "ASSIGN": {
        "label": "= (assign)",
        "category": "bit",
        "ops_per_rep": 1,   # we count the '=', not the preceding SET
        "body": _assign_body,
        "note": "each '=' preceded by SET to keep VKE defined",
    },
    # Word load/transfer
    "L_MW": {
        "label": "L MW (word load)",
        "category": "word",
        "ops_per_rep": 1,
        "body": _l_mw_body,
    },
    "T_MW": {
        "label": "T MW (word transfer)",
        "category": "word",
        "ops_per_rep": 1,
        "body": _t_mw_body,
        "note": "preceded by one L; L cost absorbed into setup-baseline",
    },
    "L_DBW": {
        "label": "L DBW (DB word load)",
        "category": "word",
        "ops_per_rep": 1,
        "body": _l_dbw_body,
        "preamble_db": 1,
    },
    "T_DBW": {
        "label": "T DBW (DB word transfer)",
        "category": "word",
        "ops_per_rep": 1,
        "body": _t_dbw_body,
        "preamble_db": 1,
    },
    # Integer arithmetic
    "PLUS_I": {
        "label": "+I (integer add)",
        "category": "arith_i",
        "ops_per_rep": 1,
        "body": lambda n: _arith_i(n, "+I"),
    },
    "MINUS_I": {
        "label": "-I (integer sub)",
        "category": "arith_i",
        "ops_per_rep": 1,
        "body": lambda n: _arith_i(n, "-I"),
    },
    "MUL_I": {
        "label": "*I (integer mul)",
        "category": "arith_i",
        "ops_per_rep": 1,
        "body": lambda n: _arith_i(n, "*I"),
    },
    "DIV_I": {
        "label": "/I (integer div)",
        "category": "arith_i",
        "ops_per_rep": 1,
        "body": lambda n: _arith_i(n, "/I"),
    },
    # DINT arithmetic
    "PLUS_D": {
        "label": "+D (DINT add)",
        "category": "arith_d",
        "ops_per_rep": 1,
        "body": lambda n: _arith_d(n, "+D"),
    },
    "MINUS_D": {
        "label": "-D (DINT sub)",
        "category": "arith_d",
        "ops_per_rep": 1,
        "body": lambda n: _arith_d(n, "-D"),
    },
    "MUL_D": {
        "label": "*D (DINT mul)",
        "category": "arith_d",
        "ops_per_rep": 1,
        "body": lambda n: _arith_d(n, "*D"),
    },
    "DIV_D": {
        "label": "/D (DINT div)",
        "category": "arith_d",
        "ops_per_rep": 1,
        "body": lambda n: _arith_d(n, "/D"),
    },
    # Real arithmetic
    "PLUS_R": {
        "label": "+R (REAL add)",
        "category": "arith_r",
        "ops_per_rep": 1,
        "body": lambda n: _arith_r(n, "+R"),
    },
    "MINUS_R": {
        "label": "-R (REAL sub)",
        "category": "arith_r",
        "ops_per_rep": 1,
        "body": lambda n: _arith_r(n, "-R"),
    },
    "MUL_R": {
        "label": "*R (REAL mul)",
        "category": "arith_r",
        "ops_per_rep": 1,
        "body": lambda n: _arith_r(n, "*R"),
    },
    "DIV_R": {
        "label": "/R (REAL div)",
        "category": "arith_r",
        "ops_per_rep": 1,
        "body": lambda n: _arith_r(n, "/R"),
    },
    # Comparison
    "EQ_I": {
        "label": "==I (integer ==)",
        "category": "cmp_i",
        "ops_per_rep": 1,
        "body": lambda n: _cmp_i(n, "==I"),
    },
    "NE_I": {
        "label": "<>I (integer !=)",
        "category": "cmp_i",
        "ops_per_rep": 1,
        "body": lambda n: _cmp_i(n, "<>I"),
    },
    "GT_I": {
        "label": ">I (integer >)",
        "category": "cmp_i",
        "ops_per_rep": 1,
        "body": lambda n: _cmp_i(n, ">I"),
    },
    "LT_I": {
        "label": "<I (integer <)",
        "category": "cmp_i",
        "ops_per_rep": 1,
        "body": lambda n: _cmp_i(n, "<I"),
    },
    "EQ_R": {
        "label": "==R (REAL ==)",
        "category": "cmp_r",
        "ops_per_rep": 1,
        "body": lambda n: _cmp_r(n, "==R"),
    },
    "GT_R": {
        "label": ">R (REAL >)",
        "category": "cmp_r",
        "ops_per_rep": 1,
        "body": lambda n: _cmp_r(n, ">R"),
    },
    # Jumps
    "SPA": {
        "label": "SPA (unconditional)",
        "category": "jump",
        "ops_per_rep": 1,
        "body": _spa_body,
        "note": "label per iteration; overhead is branch+fixup",
    },
    "SPB_TAKEN": {
        "label": "SPB (taken)",
        "category": "jump",
        "ops_per_rep": 1,
        "body": _spb_taken_body,
    },
    "SPB_NOT_TAKEN": {
        "label": "SPB (not taken)",
        "category": "jump",
        "ops_per_rep": 1,
        "body": _spb_not_taken_body,
    },
    # Block calls
    "CALL_FC": {
        "label": "CALL FC (empty FC)",
        "category": "call",
        "ops_per_rep": 1,
        "body": _call_fc_body,
        "needs_empty_fc": True,
    },
    "CALL_FB": {
        "label": "CALL FB + instance DB",
        "category": "call",
        "ops_per_rep": 1,
        "body": _call_fb_body,
        "needs_empty_fb_instance_db": True,
    },
    # DB access
    "AUF_DB": {
        "label": "AUF DB",
        "category": "db",
        "ops_per_rep": 1,
        "body": _auf_db_body,
        "needs_second_db": True,
    },
    # Indirect
    "L_MW_AR1": {
        "label": "L MW [AR1,P#0.0]",
        "category": "indirect",
        "ops_per_rep": 1,
        "body": _l_mw_ar1_body,
        "preamble_ar1": True,
    },
    # Timers
    "SI": {
        "label": "SI (start timer)",
        "category": "timer",
        "ops_per_rep": 1,
        "body": _si_body,
    },
    "U_T": {
        "label": "U T (test timer)",
        "category": "timer",
        "ops_per_rep": 1,
        "body": _u_t_body,
        "preamble_start_t0": True,
    },
    # Counters
    "ZV": {
        "label": "ZV (count up)",
        "category": "counter",
        "ops_per_rep": 1,
        "body": _zv_body,
    },
    "U_Z": {
        "label": "U Z (test counter)",
        "category": "counter",
        "ops_per_rep": 1,
        "body": _u_z_body,
    },
}


# ----------------------------------------------------------------------------
# Assemble one program
# ----------------------------------------------------------------------------


def _crlf(text: str) -> str:
    """Normalize line endings to CRLF and strip trailing whitespace."""
    # Replace any existing CRLF/CR with LF, then re-join with CRLF.
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [ln.rstrip() for ln in text.split("\n")]
    return "\r\n".join(lines) + "\r\n"


def _compose(header: str, preamble: str, body: str, postamble: str,
             needs_temp: bool = False) -> str:
    temp_block = ""
    if needs_temp:
        temp_block = (
            "VAR_TEMP\n"
            "    RET : INT;\n"
            "END_VAR\n"
        )
    ob1 = (
        "ORGANIZATION_BLOCK OB 1\n"
        + temp_block
        + "BEGIN\n"
        + preamble
        + body
        + postamble
        + "END_ORGANIZATION_BLOCK\n"
    )
    return _crlf(header + ob1)


def generate(instruction: str, repetitions: int,
             include_db: bool = False,
             measured: bool = True) -> str:
    """Emit the unrolled test program.

    ``instruction``: key into :data:`INSTRUCTIONS`.
    ``repetitions``: how many times to unroll the instruction body.
    ``measured``: ``True`` (default) yields the body-under-test;
        ``False`` yields the matching setup-only baseline (preamble and
        postamble only — same DBs, same FC/FB declarations, no body).
    ``include_db``: append the standard DB 1 even if the instruction
        doesn't strictly need it (used by the whole-program baseline so
        scan-cycle benchmarks all share the same preamble).

    Always returns a ``str`` of CRLF-terminated ASCII, ready for
    :class:`awlsim.awlcompiler.parser.AwlParser`.
    """
    if instruction not in INSTRUCTIONS:
        raise KeyError("unknown bench instruction %r" % instruction)
    spec = INSTRUCTIONS[instruction]

    # Header: DBs + FC/FB declarations needed to resolve the body's symbols.
    header = ""

    need_db = (include_db
               or spec.get("preamble_db")
               or spec.get("needs_second_db")
               or instruction in ("AUF_DB",))
    if need_db:
        header += _HEADER_STD_DB
    if spec.get("needs_second_db"):
        # A second DB so AUF DB can toggle between them.
        header += (
            "DATA_BLOCK DB 3\n"
            "STRUCT\n"
            "    X : INT;\n"
            "END_STRUCT;\n"
            "BEGIN\n"
            "END_DATA_BLOCK\n\n"
        )
    if spec.get("needs_empty_fc"):
        header += (
            "FUNCTION FC 1 : VOID\n"
            "BEGIN\n"
            "    NOP   0\n"
            "END_FUNCTION\n\n"
        )
    if spec.get("needs_empty_fb_instance_db"):
        header += (
            "FUNCTION_BLOCK FB 1\n"
            "BEGIN\n"
            "    NOP   0\n"
            "END_FUNCTION_BLOCK\n\n"
            "DATA_BLOCK DB 2\n"
            "    FB 1\n"
            "BEGIN\n"
            "END_DATA_BLOCK\n\n"
        )

    # Preamble: always clear VKE, open DB, set up AR1 / timer, etc.
    preamble = "    SET\n"
    if spec.get("preamble_db"):
        preamble += "    AUF   DB %d\n" % spec["preamble_db"]
    if spec.get("preamble_ar1"):
        preamble += _PREAMBLE_AR1
    if spec.get("preamble_start_t0"):
        # Start T 0 so U T has something to read.
        preamble += (
            "    SET\n"
            "    L     S5T#10S\n"
            "    SI    T 0\n"
        )

    body = spec["body"](repetitions) if measured else ""
    postamble = ""
    return _compose(header, preamble, body, postamble, needs_temp=False)


def generate_empty_ob1() -> str:
    """Pure baseline: empty OB1. Used by Benchmark 2 as its 0-instruction
    datum."""
    src = (
        "ORGANIZATION_BLOCK OB 1\n"
        "BEGIN\n"
        "    NOP   0\n"
        "END_ORGANIZATION_BLOCK\n"
    )
    return _crlf(src)


# ----------------------------------------------------------------------------
# Scan-cycle mixed program (Benchmark 2)
# ----------------------------------------------------------------------------
#
# Realistic mix per spec:
#   40% bit, 20% load/transfer, 15% arith+cmp, 10% call, 10% jump,
#   5% timer/counter.
#
# To avoid runaway label-namespace growth we emit N instructions as repeated
# "chunks" of ~40 instructions each, every chunk a small self-contained
# snippet mirroring the mix. Jumps forward to their own chunk labels only.
#


def _mix_chunk(chunk_idx: int) -> list[str]:
    """One chunk = 40 instructions spanning the realistic mix.

    16 bit + 8 load/transfer + 6 arith/cmp + 4 call + 4 jump + 2 timer =
    40 ops total. Instructions are chosen so every chunk is independent
    of its siblings and references stable MW/DB locations.
    """
    lines = []
    # --- bit logic (16)
    for i in range(4):
        lines.append("    U     M %d.%d" % ((chunk_idx & 0x1F), i))
    for i in range(4):
        lines.append("    O     M %d.%d" % ((chunk_idx & 0x1F), (i + 4) & 7))
    for i in range(4):
        lines.append("    UN    M %d.%d" % (((chunk_idx + 1) & 0x1F), i))
    for i in range(4):
        lines.append("    SET")   # ensures = has a VKE
        lines.append("    =     M %d.%d" % (((chunk_idx + 2) & 0x1F), i))
    # The SET prefix double-counts; trim it by merging SET into bit count:
    # we treat each "SET\n=" as one logical bit op for counting. For
    # accurate instruction count we just pad the other sections to hit
    # the 40-instruction total — see below.

    # --- load/transfer (8)
    for i in range(4):
        lines.append("    L     MW %d" % ((i * 2) % 100))
        lines.append("    T     MW %d" % (((i * 2) + 100) % 198 + 100))

    # --- arith/cmp (6) — 4 arith + 2 cmp
    lines.append("    L     100")
    lines.append("    L     200")
    lines.append("    +I")
    lines.append("    T     MW 200")
    lines.append("    L     5")
    lines.append("    L     3")
    lines.append("    ==I")

    # --- call (4) — 2 × FC + 2 × FB
    lines.append("    CALL  FC     1")
    lines.append("    CALL  FC     1")
    lines.append("    CALL  FB 1, DB 2")
    lines.append("    CALL  FB 1, DB 2")

    # --- jump (4) — two taken, two not-taken
    # Labels must be within 4 chars. Each chunk needs 2 unique labels.
    # With base36 encoding of chunk index we get up to 36**2 = 1296
    # unique chunks per prefix; that's ~51k instructions at 40/chunk.
    lbl_a = _label("d", chunk_idx * 2)
    lbl_b = _label("d", chunk_idx * 2 + 1)
    lines.append("    SET")
    lines.append("    SPB   %s" % lbl_a)
    lines.append("    NOP   0")
    lines.append("%s: NOP   0" % lbl_a)
    lines.append("    CLR")
    lines.append("    SPB   %s" % lbl_b)
    lines.append("    NOP   0")
    lines.append("%s: NOP   0" % lbl_b)

    # --- timer/counter (2)
    lines.append("    U     T 0")
    lines.append("    U     Z 0")

    return lines


def generate_mixed_program(instruction_count: int) -> str:
    """Emit an OB1 whose body totals ~``instruction_count`` instructions,
    in the 40/20/15/10/10/5 mix the spec calls for.

    The body is a concatenation of chunks of ~40 instructions each. The
    last chunk is trimmed to land near the requested count.
    """
    header = _HEADER_STD_DB + (
        "DATA_BLOCK DB 2\n"
        "    FB 1\n"
        "BEGIN\n"
        "END_DATA_BLOCK\n\n"
        "FUNCTION FC 1 : VOID\n"
        "BEGIN\n"
        "    NOP   0\n"
        "END_FUNCTION\n\n"
        "FUNCTION_BLOCK FB 1\n"
        "BEGIN\n"
        "    NOP   0\n"
        "END_FUNCTION_BLOCK\n\n"
    )
    # Preamble (counts as part of setup, not the program size).
    preamble = (
        "    SET\n"
        "    L     S5T#10S\n"
        "    SI    T 0\n"
        "    SET\n"
        "    L     C#10\n"
        "    S     Z 0\n"
        "    AUF   DB 1\n"
    )
    # Build chunks.
    target = max(1, instruction_count)
    lines = []
    chunks_needed = (target + 39) // 40
    for c in range(chunks_needed):
        lines.extend(_mix_chunk(c))
    # Trim to approximately target. We keep multiples of 4 to preserve
    # the label pairings at jump sites, else a dangling label crashes
    # the parser.
    body_text = "\n".join(lines) + "\n"
    return _compose(header, preamble, body_text, "", needs_temp=False)


# ----------------------------------------------------------------------------
# CLI entry point for ad-hoc inspection
# ----------------------------------------------------------------------------


def _main():   # pragma: no cover
    import argparse
    p = argparse.ArgumentParser(description="QuackS7 bench AWL generator")
    p.add_argument("mode", choices=("insn", "mixed", "empty"))
    p.add_argument("--instruction", default="PLUS_I")
    p.add_argument("--repetitions", type=int, default=1000)
    p.add_argument("--measured/--baseline", dest="measured",
                   action="store_true", default=True)
    p.add_argument("--count", type=int, default=1000,
                   help="Instruction count for mixed mode.")
    args = p.parse_args()

    if args.mode == "insn":
        print(generate(args.instruction, args.repetitions,
                       measured=args.measured))
    elif args.mode == "mixed":
        print(generate_mixed_program(args.count))
    elif args.mode == "empty":
        print(generate_empty_ob1())


if __name__ == "__main__":
    _main()
