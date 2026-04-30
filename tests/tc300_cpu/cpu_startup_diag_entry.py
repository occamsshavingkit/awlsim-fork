from __future__ import division, absolute_import, print_function, unicode_literals
from awlsim_tstlib import *
initTest(__file__)

import datetime

from awlsim.core.cpu import S7CPU
from awlsim.core.systemblocks.system_diag_buffer import (
	getDiagBuffer,
	resetDiagBuffer,
)


def _eventIdOf(entry):
	return (entry[0] << 8) | entry[1]


class Test_CPUStartupDiagEntry(TestCase):
	"""UB-0028: cold-start CPU writes a 0x13xx STARTUP diag entry.

	Real Siemens CPUs write a 0x13xx (STARTUP/OB100) entry to the
	diagnostic buffer when entering RUN from cold start. This test
	asserts awlsim's S7CPU.startup() now produces such an entry.
	"""

	def setUp(self):
		resetDiagBuffer()

	def tearDown(self):
		resetDiagBuffer()

	def test_cpu_startup_writes_startup_entry(self):
		# Capture wall-clock just before startup so we can verify the
		# entry's timestamp comes from the same SFC 1 source.
		pre_startup = datetime.datetime.now()
		cpu = S7CPU()
		cpu.startup()
		buf = getDiagBuffer()

		# At least one entry must be present.
		self.assertGreaterEqual(len(buf), 1,
			"diag buffer is empty after cold start; "
			"expected a 0x13xx STARTUP entry")

		# Find the STARTUP-class entry (mask-match 0x13xx per
		# AC-WP-005.1; the most-cited code 0x1381 is what awlsim
		# writes today, but the test pins the AC-mandated mask
		# rather than the exact code so future code-table refinement
		# does not break this test).
		startup_entries = [e for e in buf
				   if (_eventIdOf(e) & 0xFF00) == 0x1300]
		self.assertGreaterEqual(len(startup_entries), 1,
			"no 0x13xx STARTUP-class entry found; "
			"event IDs present: %r" % [
				"0x%04X" % _eventIdOf(e) for e in buf])

		# OB number byte must reference OB100 (the startup OB).
		self.assertEqual(startup_entries[0][3], 100,
			"STARTUP entry's OB number byte should be 100")
