# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for MultiSlotLStackAllocator
#

import unittest

from quacks7.intctrl.lstack_multi import MultiSlotLStackAllocator


class FakeLStackAllocator(object):
    """Test double for awlsim.core.lstack.LStackAllocator.

    The real class is a cdef class with C-level bookkeeping. For unit tests
    we only need push/pop slot semantics to be correct, not the inner
    frame-stack machinery.
    """
    def __init__(self, name, maxBits=1024):
        self.name = name
        self.maxAllocBits = maxBits
        self.globAllocBits = 0
        self.reset_count = 0

    def reset(self):
        self.globAllocBits = 0
        self.reset_count += 1


class MultiSlotLStackAllocatorTest(unittest.TestCase):

    def test_push_pop_single_slot(self):
        multi = MultiSlotLStackAllocator()
        a = FakeLStackAllocator("ob1")
        multi.register(priority=1, allocator=a)
        self.assertIsNone(multi.current)

        multi.push_slot(1)
        self.assertIs(multi.current, a)
        self.assertEqual(multi.active_priority(), 1)
        self.assertEqual(multi.depth(), 1)

        multi.pop_slot()
        self.assertIsNone(multi.current)
        self.assertIsNone(multi.active_priority())
        self.assertEqual(multi.depth(), 0)

    def test_preemption_restores_previous_slot(self):
        multi = MultiSlotLStackAllocator()
        ob1 = FakeLStackAllocator("ob1")
        ob35 = FakeLStackAllocator("ob35")
        multi.register(priority=1, allocator=ob1)
        multi.register(priority=12, allocator=ob35)

        multi.push_slot(1)
        self.assertIs(multi.current, ob1)
        multi.push_slot(12)  # preempt
        self.assertIs(multi.current, ob35)
        self.assertEqual(multi.active_priorities(), [1, 12])
        multi.pop_slot()
        self.assertIs(multi.current, ob1)
        self.assertEqual(multi.active_priorities(), [1])

    def test_triple_nested_preemption(self):
        multi = MultiSlotLStackAllocator()
        ob1 = FakeLStackAllocator("ob1")
        ob35 = FakeLStackAllocator("ob35")
        ob82 = FakeLStackAllocator("ob82")
        multi.register(priority=1, allocator=ob1)
        multi.register(priority=12, allocator=ob35)
        multi.register(priority=26, allocator=ob82)

        multi.push_slot(1)
        multi.push_slot(12)
        multi.push_slot(26)
        self.assertIs(multi.current, ob82)
        self.assertEqual(multi.depth(), 3)
        multi.pop_slot()
        self.assertIs(multi.current, ob35)
        multi.pop_slot()
        self.assertIs(multi.current, ob1)
        multi.pop_slot()
        self.assertIsNone(multi.current)

    def test_push_unregistered_raises(self):
        multi = MultiSlotLStackAllocator()
        with self.assertRaises(KeyError):
            multi.push_slot(35)

    def test_pop_empty_raises(self):
        multi = MultiSlotLStackAllocator()
        with self.assertRaises(IndexError):
            multi.pop_slot()

    def test_unregister_active_slot_raises(self):
        multi = MultiSlotLStackAllocator()
        a = FakeLStackAllocator("ob1")
        multi.register(priority=1, allocator=a)
        multi.push_slot(1)
        with self.assertRaises(ValueError):
            multi.unregister(1)

    def test_unregister_inactive_slot(self):
        multi = MultiSlotLStackAllocator()
        a = FakeLStackAllocator("ob1")
        multi.register(priority=1, allocator=a)
        multi.unregister(1)
        self.assertFalse(multi.has_slot(1))

    def test_same_priority_pushed_twice_nests(self):
        # Same-priority reentry: OBs at the same priority class are NOT
        # reentered in Siemens semantics — they queue. But the allocator
        # doesn't enforce that; the controller does. The allocator just
        # tracks slot stack depth faithfully.
        multi = MultiSlotLStackAllocator()
        a = FakeLStackAllocator("ob35")
        multi.register(priority=12, allocator=a)
        multi.push_slot(12)
        multi.push_slot(12)
        self.assertEqual(multi.depth(), 2)
        self.assertIs(multi.current, a)
        multi.pop_slot()
        self.assertEqual(multi.depth(), 1)
        self.assertIs(multi.current, a)

    def test_reset_all_resets_every_slot(self):
        multi = MultiSlotLStackAllocator()
        ob1 = FakeLStackAllocator("ob1")
        ob35 = FakeLStackAllocator("ob35")
        multi.register(priority=1, allocator=ob1)
        multi.register(priority=12, allocator=ob35)
        ob1.globAllocBits = 100
        ob35.globAllocBits = 50

        multi.reset_all()
        self.assertEqual(ob1.globAllocBits, 0)
        self.assertEqual(ob35.globAllocBits, 0)
        self.assertEqual(ob1.reset_count, 1)
        self.assertEqual(ob35.reset_count, 1)

    def test_reset_all_raises_if_active(self):
        multi = MultiSlotLStackAllocator()
        ob1 = FakeLStackAllocator("ob1")
        multi.register(priority=1, allocator=ob1)
        multi.push_slot(1)
        with self.assertRaises(RuntimeError):
            multi.reset_all()


if __name__ == "__main__":
    unittest.main()
