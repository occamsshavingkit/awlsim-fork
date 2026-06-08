from __future__ import division, absolute_import, print_function, unicode_literals
from awlsim_tstlib import *
initTest(__file__)

from awlsim.core.systemblocks.system_diag_buffer import (
	DIAG_BUFFER_CAPACITY,
	DIAG_BUFFER_ENTRY_SIZE,
	appendDiagBufferEntry,
	getDiagBuffer,
	resetDiagBuffer,
)


def _eventIdOf(entry):
	"""Decode the big-endian WORD event ID from a 20-byte entry."""
	return (entry[0] << 8) | entry[1]


class Test_DiagBufferRing(TestCase):
	def setUp(self):
		resetDiagBuffer()

	def tearDown(self):
		resetDiagBuffer()

	def test_diag_buffer_capacity_under_100(self):
		"""Below capacity: every appended entry survives, FIFO order."""
		for i in range(50):
			appendDiagBufferEntry(eventId=0xB000 + i,
					      priorityClass=1,
					      obNumber=100,
					      info1Word=0x0000,
					      info2DWord=0x00000000)
		buf = getDiagBuffer()
		self.assertEqual(len(buf), 50)
		self.assertEqual(_eventIdOf(buf[0]), 0xB000)
		self.assertEqual(_eventIdOf(buf[-1]), 0xB031)

	def test_diag_buffer_capacity_at_100_writes(self):
		"""At capacity: 100 appends fill the ring exactly, no eviction yet."""
		for i in range(DIAG_BUFFER_CAPACITY):
			appendDiagBufferEntry(eventId=0xB000 + i,
					      priorityClass=1,
					      obNumber=100,
					      info1Word=0x0000,
					      info2DWord=0x00000000)
		buf = getDiagBuffer()
		self.assertEqual(len(buf), DIAG_BUFFER_CAPACITY)
		self.assertEqual(_eventIdOf(buf[0]), 0xB000)
		self.assertEqual(_eventIdOf(buf[-1]), 0xB000 + DIAG_BUFFER_CAPACITY - 1)

	def test_diag_buffer_ring_eviction(self):
		"""Past capacity: oldest entries are evicted FIFO; newest survive."""
		# 101 appends -> first one (0xB000) should be evicted.
		for i in range(DIAG_BUFFER_CAPACITY + 1):
			appendDiagBufferEntry(eventId=0xB000 + i,
					      priorityClass=1,
					      obNumber=100,
					      info1Word=0x0000,
					      info2DWord=0x00000000)
		buf = getDiagBuffer()
		self.assertEqual(len(buf), DIAG_BUFFER_CAPACITY)
		self.assertEqual(_eventIdOf(buf[0]), 0xB001)
		self.assertEqual(_eventIdOf(buf[-1]),
				 0xB000 + DIAG_BUFFER_CAPACITY)

	def test_diag_buffer_entry_size(self):
		"""Each entry is exactly 20 bytes."""
		appendDiagBufferEntry(eventId=0xB000,
				      priorityClass=1,
				      obNumber=100,
				      info1Word=0x0000,
				      info2DWord=0x00000000)
		buf = getDiagBuffer()
		self.assertEqual(len(buf[0]), DIAG_BUFFER_ENTRY_SIZE)
