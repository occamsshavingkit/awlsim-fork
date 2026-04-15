# -*- coding: utf-8 -*-
#
# QuackS7 — SavedCpuContext
#
# Copyright 2026 QuackS7 contributors
# Licensed under GPLv2+
#
# Snapshot of CPU state taken when a higher-priority OB preempts a
# lower-priority OB. Restored after the preempting OB returns.
#
# The parenStack field is the load-bearing piece — see the design note in
# docs/architecture/04_INTERRUPT_DISPATCHER.md §"Modifications to cpu.py".
# Missing it causes silently wrong boolean logic after interrupts.
#

from __future__ import division, absolute_import, print_function, unicode_literals

from awlsim.common.compat import *


__all__ = [
    "SavedCpuContext",
    "snapshot_cpu",
    "restore_cpu",
]


class SavedCpuContext(object):
    """Snapshot of the CPU state that must be preserved across preemption.

    Fields are plain Python attributes. Register objects (accu1..accu4, ar1,
    ar2, statusWord) are captured by value, not by reference, so that subsequent
    mutation of the live register does not bleed into the saved copy.
    """

    __slots__ = (
        "accu1_value",
        "accu2_value",
        "accu3_value",
        "accu4_value",
        "status_word_word",
        "ar1_value",
        "ar2_value",
        "db_register",
        "di_register",
        "paren_stacks",
        "call_stack_top",
        "call_stack_depth",
        "active_lstack",
        "mcr_stack",
        "mcr_active",
        "relative_jump",
        "suspended_priority",
        "suspended_ob_number",
    )

    def __init__(self,
                 accu1_value=0, accu2_value=0, accu3_value=0, accu4_value=0,
                 status_word_word=0, ar1_value=0, ar2_value=0,
                 db_register=None, di_register=None,
                 paren_stacks=None, call_stack_top=None, call_stack_depth=0,
                 active_lstack=None,
                 mcr_stack=None, mcr_active=False,
                 relative_jump=1,
                 suspended_priority=1, suspended_ob_number=1):
        self.accu1_value = accu1_value
        self.accu2_value = accu2_value
        self.accu3_value = accu3_value
        self.accu4_value = accu4_value
        self.status_word_word = status_word_word
        self.ar1_value = ar1_value
        self.ar2_value = ar2_value
        self.db_register = db_register
        self.di_register = di_register
        self.paren_stacks = paren_stacks if paren_stacks is not None else []
        self.call_stack_top = call_stack_top
        self.call_stack_depth = call_stack_depth
        self.active_lstack = active_lstack
        self.mcr_stack = mcr_stack if mcr_stack is not None else []
        self.mcr_active = mcr_active
        self.relative_jump = relative_jump
        self.suspended_priority = suspended_priority
        self.suspended_ob_number = suspended_ob_number


def snapshot_cpu(cpu, suspended_priority, suspended_ob_number):
    """Return a SavedCpuContext capturing everything that must be preserved
    while a higher-priority OB runs.

    The parenStack copy walks the call stack and copies the list on every
    frame. Stacks are typically one or two frames deep during an interrupt
    preemption point, so this is cheap.
    """
    paren_stacks = []
    cse = cpu.callStackTop
    while cse is not None:
        ps = cse.parenStack
        paren_stacks.append(list(ps) if ps is not None else None)
        cse = cse.prevCse

    mcr_stack = getattr(cpu, "mcrStack", None)
    mcr_active = False
    get_mcr_active = getattr(cpu, "mcrIsActive", None)
    if callable(get_mcr_active):
        mcr_active = bool(get_mcr_active())
    elif hasattr(cpu, "mcrActive"):
        mcr_active = bool(cpu.mcrActive)

    # Registers: S7CPU exposes snapshotRegisters() so this works under both
    # pure-Python and Cython-compiled CPU. The direct ``cpu.accu1.get()``
    # form fails in Cython mode because Accu.get() and S7StatusWord.getWord()
    # are cdef-only. Test doubles (FakeCpu) don't implement the helper, so
    # fall back to direct accessors when it's absent.
    _snap_fn = getattr(cpu, "snapshotRegisters", None)
    if callable(_snap_fn):
        snap = _snap_fn()
    else:
        snap = (cpu.accu1.get(), cpu.accu2.get(),
                cpu.accu3.get(), cpu.accu4.get(),
                cpu.ar1.get(), cpu.ar2.get(),
                cpu.statusWord.getWord())
    return SavedCpuContext(
        accu1_value=snap[0],
        accu2_value=snap[1],
        accu3_value=snap[2],
        accu4_value=snap[3],
        status_word_word=snap[6],
        ar1_value=snap[4],
        ar2_value=snap[5],
        db_register=cpu.dbRegister,
        di_register=cpu.diRegister,
        paren_stacks=paren_stacks,
        call_stack_top=cpu.callStackTop,
        call_stack_depth=cpu.callStackDepth,
        active_lstack=getattr(cpu, "activeLStack", None),
        mcr_stack=list(mcr_stack) if mcr_stack is not None else [],
        mcr_active=mcr_active,
        relative_jump=cpu.relativeJump,
        suspended_priority=suspended_priority,
        suspended_ob_number=suspended_ob_number,
    )


def restore_cpu(cpu, ctx):
    """Restore the CPU state from a SavedCpuContext."""
    _restore_fn = getattr(cpu, "restoreRegisters", None)
    if callable(_restore_fn):
        _restore_fn((
            ctx.accu1_value, ctx.accu2_value,
            ctx.accu3_value, ctx.accu4_value,
            ctx.ar1_value, ctx.ar2_value,
            ctx.status_word_word,
        ))
    else:
        cpu.accu1.set(ctx.accu1_value)
        cpu.accu2.set(ctx.accu2_value)
        cpu.accu3.set(ctx.accu3_value)
        cpu.accu4.set(ctx.accu4_value)
        cpu.statusWord.setWord(ctx.status_word_word)
        cpu.ar1.set(ctx.ar1_value)
        cpu.ar2.set(ctx.ar2_value)
    cpu.dbRegister = ctx.db_register
    cpu.diRegister = ctx.di_register

    cse = ctx.call_stack_top
    idx = 0
    while cse is not None and idx < len(ctx.paren_stacks):
        saved = ctx.paren_stacks[idx]
        cse.parenStack = list(saved) if saved is not None else None
        cse = cse.prevCse
        idx += 1

    cpu.callStackTop = ctx.call_stack_top
    cpu.callStackDepth = ctx.call_stack_depth
    if ctx.active_lstack is not None:
        cpu.activeLStack = ctx.active_lstack
    if hasattr(cpu, "mcrStack"):
        cpu.mcrStack[:] = ctx.mcr_stack
    set_mcr_active = getattr(cpu, "setMcrActive", None)
    if callable(set_mcr_active):
        set_mcr_active(ctx.mcr_active)
    cpu.relativeJump = ctx.relative_jump
