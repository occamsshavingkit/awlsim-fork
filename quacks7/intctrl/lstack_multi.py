# -*- coding: utf-8 -*-
#
# QuackS7 — Multi-slot L-stack tracker
#
# Copyright 2026 QuackS7 contributors
# Licensed under GPLv2+
#
# Wraps (does not modify) awlsim.core.lstack.LStackAllocator. Holds one
# allocator instance per active priority class and tracks which slot is
# currently in use via push_slot(priority) / pop_slot().
#
# Design reference: docs/architecture/04_INTERRUPT_DISPATCHER.md
# §"Modifications to lstack.py". We deliberately wrap rather than modify
# LStackAllocator so the upstream awlsim file stays diff-free and tracks
# cleanly against upstream — fork hygiene rule INV-0005.
#
# The awlsim block model already gives each block its own LStackAllocator
# (`block.lstack`). This wrapper operates at a different level: it sits on
# the CPU and tracks which *active* allocator is in play, so the dispatcher
# can restore the suspended OB's allocator after a preempting OB returns.
#

from __future__ import division, absolute_import, print_function, unicode_literals

from awlsim.common.compat import *


__all__ = [
    "MultiSlotLStackAllocator",
]


class MultiSlotLStackAllocator(object):
    """Stack-of-slots wrapper around a single LStackAllocator at a time.

    The wrapper does not own the underlying allocators — it owns the *active
    slot pointer* and the slot-nesting stack. Callers register an allocator
    for a priority class, then push that priority onto the slot stack when
    an OB of that priority begins executing. On return, pop_slot() restores
    the previous slot.

    Typical use from cpu.py:

        cpu.lstackMulti = MultiSlotLStackAllocator()
        cpu.lstackMulti.register(priority=1, allocator=ob1.lstack)
        cpu.lstackMulti.register(priority=12, allocator=ob35.lstack)
        ...
        cpu.lstackMulti.push_slot(12)
        cpu.activeLStack = cpu.lstackMulti.current  # OB 35's allocator
        __runOB(ob35)
        cpu.lstackMulti.pop_slot()
        cpu.activeLStack = cpu.lstackMulti.current  # back to OB 1's

    The wrapper intentionally stays out of the hot path — once the caller
    has `cpu.activeLStack` set, all alloc/reset calls go directly to the
    underlying cdef class without passing through this wrapper.
    """

    def __init__(self):
        self._slots = {}     # priority -> LStackAllocator
        self._slot_stack = []  # stack of priorities currently active
        self.current = None  # the allocator at the top of the stack

    def register(self, priority, allocator):
        """Register (or replace) the allocator for a priority class."""
        self._slots[priority] = allocator

    def unregister(self, priority):
        """Remove the allocator for a priority class. The caller must
        ensure the slot is not active.
        """
        if priority in self._slot_stack:
            raise ValueError(
                "Cannot unregister slot for priority %d: slot is active" % priority)
        self._slots.pop(priority, None)

    def has_slot(self, priority):
        return priority in self._slots

    def get(self, priority):
        """Return the allocator for a priority class, or None if not registered."""
        return self._slots.get(priority)

    def push_slot(self, priority):
        """Activate the slot for this priority class. Returns the allocator
        now at the top of the slot stack (same object as self.current).
        """
        allocator = self._slots.get(priority)
        if allocator is None:
            raise KeyError(
                "No L-stack slot registered for priority %d" % priority)
        self._slot_stack.append(priority)
        self.current = allocator
        return allocator

    def pop_slot(self):
        """Deactivate the top slot. Returns the allocator that is now
        current after the pop (None if the stack is empty).
        """
        if not self._slot_stack:
            raise IndexError("MultiSlotLStackAllocator: slot stack is empty")
        self._slot_stack.pop()
        if self._slot_stack:
            self.current = self._slots[self._slot_stack[-1]]
        else:
            self.current = None
        return self.current

    def depth(self):
        """Number of active slots on the stack (0 when nothing is running)."""
        return len(self._slot_stack)

    def active_priority(self):
        """The priority of the slot currently on top of the stack, or None."""
        if not self._slot_stack:
            return None
        return self._slot_stack[-1]

    def active_priorities(self):
        """Snapshot of the slot-stack priorities, outer-most first.
        Useful for assertions and diagnostics.
        """
        return list(self._slot_stack)

    def reset_all(self):
        """Clear every registered slot's allocation state. Used on CPU reset
        / warm-start. Assumes no slot is currently active.
        """
        if self._slot_stack:
            raise RuntimeError(
                "reset_all called while slots are active: %r" % self._slot_stack)
        for allocator in self._slots.values():
            allocator.reset()
        self.current = None
