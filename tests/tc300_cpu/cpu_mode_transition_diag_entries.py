from __future__ import division, absolute_import, print_function, unicode_literals
from awlsim_tstlib import *
initTest(__file__)

from awlsim.common.exceptions import MaintenanceRequest

from awlsim.core.cpu import S7CPU
from awlsim.core.systemblocks.system_diag_buffer import (
	getDiagBuffer,
	resetDiagBuffer,
)
from awlsim.core.systemblocks.system_sfc_46 import SFC46


def _eventIdOf(entry):
	return (entry[0] << 8) | entry[1]


def _eventIds(buf):
	return [_eventIdOf(e) for e in buf]


class Test_CPUModeTransitionDiagEntries(TestCase):
	"""UB-0029: CPU writes mode-transition diag entries.

	Real Siemens CPUs write event-class-4 mode-transition entries to
	the diagnostic buffer at STOP->STARTUP, STARTUP->RUN, and
	operator-induced RUN->STOP boundaries. Codes from SFC_e Vol 2/2
	§35.5 (p. 773):
	  0x4301 - Mode transition from STOP to STARTUP
	  0x4302 - Mode transition from STARTUP to RUN
	  0x4304 - STOP caused by PG STOP operation or by SFB 20 'STOP'
	"""

	def setUp(self):
		resetDiagBuffer()

	def tearDown(self):
		resetDiagBuffer()

	def test_cpu_stop_to_startup_writes_4301(self):
		cpu = S7CPU()
		cpu.startup()
		buf = list(getDiagBuffer())
		ids = _eventIds(buf)

		self.assertIn(0x4301, ids,
			"no STOP->STARTUP (0x4301) entry found; "
			"event IDs present: %r" % [
				"0x%04X" % i for i in ids])

		# The 0x4301 entry references the startup OB that dispatched.
		# On a default S7CPU (not 4xx, no OB102), that's OB100.
		entry_4301 = next(e for e in buf if _eventIdOf(e) == 0x4301)
		self.assertEqual(entry_4301[3], 100,
			"0x4301 entry should reference OB100 (warm-restart "
			"default on a non-4xx CPU)")
		# Priority class 27 per Vol 1 ToC §1 (warm/hot/cold restart
		# OB priority class).
		self.assertEqual(entry_4301[2], 27,
			"0x4301 entry should report priority class 27 "
			"(restart OB priority class)")

	def test_cpu_startup_to_run_writes_4302(self):
		cpu = S7CPU()
		cpu.startup()
		buf = list(getDiagBuffer())
		ids = _eventIds(buf)

		self.assertIn(0x4302, ids,
			"no STARTUP->RUN (0x4302) entry found; "
			"event IDs present: %r" % [
				"0x%04X" % i for i in ids])

		entry_4302 = next(e for e in buf if _eventIdOf(e) == 0x4302)
		# Priority class 1 / OB1 — the RUN context.
		self.assertEqual(entry_4302[2], 1,
			"0x4302 entry should report priority class 1 (RUN)")
		self.assertEqual(entry_4302[3], 1,
			"0x4302 entry should reference OB1 (RUN context)")

		# The 0x4302 entry must come after the 0x4301 entry in the
		# buffer (mode transitions arrive in temporal order).
		idx_4301 = next(i for i, e in enumerate(buf)
				if _eventIdOf(e) == 0x4301)
		idx_4302 = next(i for i, e in enumerate(buf)
				if _eventIdOf(e) == 0x4302)
		self.assertLess(idx_4301, idx_4302,
			"0x4301 must precede 0x4302 in the diag buffer")

	def test_cpu_run_to_stop_writes_4304(self):
		cpu = S7CPU()
		cpu.startup()
		# Drop the startup-side entries (0x4301, 0x1381, 0x4302) so
		# the assertion below isolates the RUN->STOP write.
		resetDiagBuffer()

		# Drive the operator-induced STOP path: SFC 46 ("STP") raises
		# MaintenanceRequest.TYPE_STOP. UB-0029 hooks the write before
		# the raise, so the entry is present even though the request
		# bubbles up.
		sfc46 = SFC46(cpu)
		try:
			sfc46.run()
			self.fail("SFC 46 must raise MaintenanceRequest")
		except MaintenanceRequest as e:
			self.assertEqual(e.requestType,
					 MaintenanceRequest.TYPE_STOP)

		buf = list(getDiagBuffer())
		ids = _eventIds(buf)

		self.assertIn(0x4304, ids,
			"no RUN->STOP (0x4304) entry found after SFC 46; "
			"event IDs present: %r" % [
				"0x%04X" % i for i in ids])

		entry_4304 = next(e for e in buf if _eventIdOf(e) == 0x4304)
		# Priority class 1 (transitioning out of RUN), obNumber 0
		# (no OB associated with the STOP transition itself).
		self.assertEqual(entry_4304[2], 1,
			"0x4304 entry should report priority class 1")
		self.assertEqual(entry_4304[3], 0,
			"0x4304 entry should report OB number 0 "
			"(no OB associated with STOP transition)")
