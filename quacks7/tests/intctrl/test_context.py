# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for SavedCpuContext snapshot/restore
#

import unittest

from quacks7.intctrl.context import (
    SavedCpuContext,
    snapshot_cpu,
    restore_cpu,
)


class FakeRegister(object):
    """Minimal stand-in for Accumulator/Addressregister/S7StatusWord.

    The real classes all expose get() / set() for the backing word and
    getWord() / setWord() on the status word. This stand-in fakes both.
    """
    def __init__(self, value=0):
        self._value = value

    def get(self):
        return self._value

    def set(self, value):
        self._value = value

    def getWord(self):
        return self._value

    def setWord(self, value):
        self._value = value

    def reset(self):
        self._value = 0


class FakeCallStackElem(object):
    __slots__ = ("prevCse", "parenStack")

    def __init__(self, parenStack=None, prevCse=None):
        self.parenStack = parenStack
        self.prevCse = prevCse


class FakeCpu(object):
    """Stand-in for S7CPU with just the fields snapshot_cpu/restore_cpu
    touch."""
    def __init__(self):
        self.accu1 = FakeRegister()
        self.accu2 = FakeRegister()
        self.accu3 = FakeRegister()
        self.accu4 = FakeRegister()
        self.statusWord = FakeRegister()
        self.ar1 = FakeRegister()
        self.ar2 = FakeRegister()
        self.dbRegister = None
        self.diRegister = None
        self.callStackTop = None
        self.callStackDepth = 0
        self.relativeJump = 1


class SavedCpuContextTest(unittest.TestCase):

    def test_roundtrip_registers(self):
        cpu = FakeCpu()
        cpu.accu1.set(0xAAAA)
        cpu.accu2.set(0xBBBB)
        cpu.accu3.set(0xCCCC)
        cpu.accu4.set(0xDDDD)
        cpu.statusWord.setWord(0x1234)
        cpu.ar1.set(0xEEEE)
        cpu.ar2.set(0xFFFF)

        ctx = snapshot_cpu(cpu, suspended_priority=1, suspended_ob_number=1)

        # Perturb live CPU.
        cpu.accu1.set(0x1111)
        cpu.accu2.set(0x2222)
        cpu.statusWord.setWord(0xDEAD)
        cpu.ar1.set(0)

        restore_cpu(cpu, ctx)
        self.assertEqual(cpu.accu1.get(), 0xAAAA)
        self.assertEqual(cpu.accu2.get(), 0xBBBB)
        self.assertEqual(cpu.accu3.get(), 0xCCCC)
        self.assertEqual(cpu.accu4.get(), 0xDDDD)
        self.assertEqual(cpu.statusWord.getWord(), 0x1234)
        self.assertEqual(cpu.ar1.get(), 0xEEEE)
        self.assertEqual(cpu.ar2.get(), 0xFFFF)

    def test_db_di_register_roundtrip(self):
        cpu = FakeCpu()
        sentinel_db = object()
        sentinel_di = object()
        cpu.dbRegister = sentinel_db
        cpu.diRegister = sentinel_di

        ctx = snapshot_cpu(cpu, suspended_priority=1, suspended_ob_number=1)

        cpu.dbRegister = None
        cpu.diRegister = None
        restore_cpu(cpu, ctx)
        self.assertIs(cpu.dbRegister, sentinel_db)
        self.assertIs(cpu.diRegister, sentinel_di)

    def test_parenstack_is_copied_by_value(self):
        # THE critical correctness test — see
        # 04_INTERRUPT_DISPATCHER.md §"Modifications to cpu.py" callstack note.
        cpu = FakeCpu()
        top = FakeCallStackElem(parenStack=["A", "B", "C"])
        cpu.callStackTop = top
        cpu.callStackDepth = 1

        ctx = snapshot_cpu(cpu, suspended_priority=1, suspended_ob_number=1)

        # Mutate the live parenStack in place — as an OB with parenthesized
        # boolean logic would do.
        top.parenStack.append("D")
        top.parenStack[0] = "X"

        restore_cpu(cpu, ctx)
        self.assertEqual(top.parenStack, ["A", "B", "C"])

    def test_nested_callstack_parens_roundtrip(self):
        cpu = FakeCpu()
        inner = FakeCallStackElem(parenStack=["inner-1"])
        outer = FakeCallStackElem(parenStack=["outer-1", "outer-2"],
                                  prevCse=inner)
        cpu.callStackTop = outer
        cpu.callStackDepth = 2

        ctx = snapshot_cpu(cpu, suspended_priority=1, suspended_ob_number=1)

        outer.parenStack.append("outer-3")
        inner.parenStack.append("inner-2")

        restore_cpu(cpu, ctx)
        self.assertEqual(outer.parenStack, ["outer-1", "outer-2"])
        self.assertEqual(inner.parenStack, ["inner-1"])

    def test_parenstack_none_handled(self):
        cpu = FakeCpu()
        top = FakeCallStackElem(parenStack=None)
        cpu.callStackTop = top
        cpu.callStackDepth = 1

        ctx = snapshot_cpu(cpu, suspended_priority=1, suspended_ob_number=1)
        restore_cpu(cpu, ctx)
        self.assertIsNone(top.parenStack)

    def test_relative_jump_roundtrip(self):
        cpu = FakeCpu()
        cpu.relativeJump = 42
        ctx = snapshot_cpu(cpu, suspended_priority=1, suspended_ob_number=1)
        cpu.relativeJump = 1
        restore_cpu(cpu, ctx)
        self.assertEqual(cpu.relativeJump, 42)

    def test_suspended_metadata_recorded(self):
        cpu = FakeCpu()
        ctx = snapshot_cpu(cpu, suspended_priority=9, suspended_ob_number=32)
        self.assertEqual(ctx.suspended_priority, 9)
        self.assertEqual(ctx.suspended_ob_number, 32)


if __name__ == "__main__":
    unittest.main()
