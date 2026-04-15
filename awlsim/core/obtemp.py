# -*- coding: utf-8 -*-
#
# AWL simulator - Organization Block temp variable presets
#
# Copyright 2012-2018 Michael Buesch <m@bues.ch>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along
# with this program; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
#

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.cpu import * #+cimport

import math


class OBTempPresets(object): #+cdef
	"""Abstract Organization Block temporary-variable presets handler."""

	def __init__(self, obNumber, cpu):
		self.obNumber = obNumber
		self.cpu = cpu

	def tempUnderflow(self):
		raise AwlSimError("Localdata (TEMP) area in "
			"OB %d is too small." % self.obNumber)

	# Write the TempPresets.
	# localdata is the TEMP-data array.
	# This method is to be overloaded in the subclass.
	def generate(self, localdata): #@nocy
#@cy	cdef generate(self, uint8_t *localdata):
		raise NotImplementedError

class OBTempPresets_dummy(OBTempPresets): #+cdef
	"""Dummy-presets handler. This handler does nothing."""

	def __init__(self, cpu):
		OBTempPresets.__init__(self, -1, cpu)

	def generate(self, localdata): #@nocy
#@cy	cdef generate(self, uint8_t *localdata):
		pass

class OB1TempPresets(OBTempPresets): #+cdef
	"""OB 1 temp-presets handler."""

	def __init__(self, cpu):
		OBTempPresets.__init__(self, 1, cpu)

	def generate(self, localdata): #@nocy
#@cy	cdef generate(self, uint8_t *localdata):
#@cy		cdef S7CPU cpu

		cpu, ceil = self.cpu, math.ceil
		try:
			avgMs = min(0x7FFF, int(ceil(cpu.avgCycleTime * 1000)))
			minMs = min(0x7FFF, int(ceil(cpu.minCycleTime * 1000)))
			maxMs = min(0x7FFF, int(ceil(cpu.maxCycleTime * 1000)))
			# Sanitize times
			minMs = min(minMs, maxMs)
			avgMs = min(max(avgMs, minMs), maxMs)

			# Byte 0: OB1_EV_CLASS
			localdata[0] = 0x11
			# Byte 1: OB1_SCAN_1
			localdata[1] = 0x03
			# Byte 2: OB1_PRIORITY
			localdata[2] = 0x01
			# Byte 3: OB1_OB_NUMBR
			localdata[3] = 0x01
			# Byte 4: OB1_RESERVED_1
			localdata[4] = 0x00
			# Byte 5: OB1_RESERVED_2
			localdata[5] = 0x00
			# Byte 6-7: OB1_PREV_CYCLE
			#           We write the average cycle time instead
			#           of the previous cycle time,
			#           because we don't measure each cycle.
			localdata[6] = (avgMs >> 8) & 0xFF
			localdata[7] = avgMs & 0xFF
			# Byte 8-9: OB1_MIN_CYCLE
			localdata[8] = (minMs >> 8) & 0xFF
			localdata[9] = minMs & 0xFF
			# Byte 10-11: OB1_MAX_CYCLE
			localdata[10] = (maxMs >> 8) & 0xFF
			localdata[11] = maxMs & 0xFF
			# Byte 12-19: OB1_DATE_TIME
			cpu.makeCurrentDateAndTime(localdata, 12)
		except IndexError:
			self.tempUnderflow()

class _InterruptOBTempPresets(OBTempPresets): #+cdef
	"""Generic 20-byte OB start-info preset for non-OB1 OBs.

	Produces the start-info layout used by every interrupt OB per
	references/siemens/SFC_e__1_.pdf chapter 1. Byte semantics per OB
	class are not all identical, but every interrupt OB shares the same
	20-byte slot shape. This handler zeros the slot, writes the event
	class, priority, OB number, and current date/time — matching the
	behavior SFC 6 RD_SINFO's TOP_SI reader expects.

	Subclasses set OB_NUMBER, EV_CLASS, and PRIORITY_DEFAULT. Precise
	per-OB error fields (OB80_FLT_ID, OB122_MEM_AREA, etc.) are left as
	zeros until those dispatch paths are wired.
	"""
	OB_NUMBER = 0
	EV_CLASS = 0x11
	PRIORITY_DEFAULT = 0

	def generate(self, localdata): #@nocy
#@cy	cdef generate(self, uint8_t *localdata):
#@cy		cdef S7CPU cpu
		cpu = self.cpu
		try:
			# Bytes 0-11: common start-info header.
			localdata[0] = self.EV_CLASS & 0xFF
			localdata[1] = 0x00           # OB_SCAN_1 — not used for IRQ OBs
			localdata[2] = self.PRIORITY_DEFAULT & 0xFF
			localdata[3] = self.OB_NUMBER & 0xFF
			localdata[4] = 0x00           # OB_RESERVED_1
			localdata[5] = 0x00           # OB_RESERVED_2
			for i in range(6, 12):
				localdata[i] = 0x00       # OB-class-specific fields
			# Bytes 12-19: OB_DATE_TIME.
			cpu.makeCurrentDateAndTime(localdata, 12)
		except IndexError:
			self.tempUnderflow()


def _makeIrqOBTempPresetsClass(obNumber, evClass, priority): #@nocy
	"""Factory: produce a concrete subclass of _InterruptOBTempPresets
	with the OB-specific constants baked in."""
	class _ConcreteIrqOBPresets(_InterruptOBTempPresets):
		OB_NUMBER = obNumber
		EV_CLASS = evClass
		PRIORITY_DEFAULT = priority
		def __init__(self, cpu):
			OBTempPresets.__init__(self, obNumber, cpu)
	_ConcreteIrqOBPresets.__name__ = "OB%dTempPresets" % obNumber
	return _ConcreteIrqOBPresets


OBTempPresets_table = { #+cdef-dict
	1	: OB1TempPresets,
	# Time-of-day OBs — all share priority 2 in default config.
	10	: _makeIrqOBTempPresetsClass(10, 0x11, 2),
	11	: _makeIrqOBTempPresetsClass(11, 0x11, 2),
	12	: _makeIrqOBTempPresetsClass(12, 0x11, 2),
	13	: _makeIrqOBTempPresetsClass(13, 0x11, 2),
	14	: _makeIrqOBTempPresetsClass(14, 0x11, 2),
	15	: _makeIrqOBTempPresetsClass(15, 0x11, 2),
	16	: _makeIrqOBTempPresetsClass(16, 0x11, 2),
	17	: _makeIrqOBTempPresetsClass(17, 0x11, 2),
	# Time-delay OBs.
	20	: _makeIrqOBTempPresetsClass(20, 0x11, 3),
	21	: _makeIrqOBTempPresetsClass(21, 0x11, 4),
	22	: _makeIrqOBTempPresetsClass(22, 0x11, 5),
	23	: _makeIrqOBTempPresetsClass(23, 0x11, 6),
	# Cyclic interrupts.
	30	: _makeIrqOBTempPresetsClass(30, 0x11, 7),
	31	: _makeIrqOBTempPresetsClass(31, 0x11, 8),
	32	: _makeIrqOBTempPresetsClass(32, 0x11, 9),
	33	: _makeIrqOBTempPresetsClass(33, 0x11, 10),
	34	: _makeIrqOBTempPresetsClass(34, 0x11, 11),
	35	: _makeIrqOBTempPresetsClass(35, 0x11, 12),
	36	: _makeIrqOBTempPresetsClass(36, 0x11, 13),
	37	: _makeIrqOBTempPresetsClass(37, 0x11, 14),
	38	: _makeIrqOBTempPresetsClass(38, 0x11, 15),
	# Hardware interrupts.
	40	: _makeIrqOBTempPresetsClass(40, 0x11, 16),
	41	: _makeIrqOBTempPresetsClass(41, 0x11, 17),
	42	: _makeIrqOBTempPresetsClass(42, 0x11, 18),
	43	: _makeIrqOBTempPresetsClass(43, 0x11, 19),
	44	: _makeIrqOBTempPresetsClass(44, 0x11, 20),
	45	: _makeIrqOBTempPresetsClass(45, 0x11, 21),
	46	: _makeIrqOBTempPresetsClass(46, 0x11, 22),
	47	: _makeIrqOBTempPresetsClass(47, 0x11, 23),
	# DPV1.
	55	: _makeIrqOBTempPresetsClass(55, 0x11, 2),
	56	: _makeIrqOBTempPresetsClass(56, 0x11, 2),
	57	: _makeIrqOBTempPresetsClass(57, 0x11, 2),
	# Async error OBs.
	80	: _makeIrqOBTempPresetsClass(80, 0x35, 26),
	81	: _makeIrqOBTempPresetsClass(81, 0x39, 25),
	82	: _makeIrqOBTempPresetsClass(82, 0x39, 25),
	83	: _makeIrqOBTempPresetsClass(83, 0x39, 25),
	84	: _makeIrqOBTempPresetsClass(84, 0x39, 25),
	85	: _makeIrqOBTempPresetsClass(85, 0x39, 25),
	86	: _makeIrqOBTempPresetsClass(86, 0x39, 25),
	87	: _makeIrqOBTempPresetsClass(87, 0x39, 25),
	# Sync error OBs — run at the priority of the offending block.
	121	: _makeIrqOBTempPresetsClass(121, 0x25, 0),
	122	: _makeIrqOBTempPresetsClass(122, 0x29, 0),
}
