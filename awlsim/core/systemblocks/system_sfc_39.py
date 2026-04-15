# -*- coding: utf-8 -*-
#
# AWL simulator - SFCs
#
# Copyright 2026 QuackS7 contributors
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

# SFC 39 DIS_IRT — disable new interrupts and async errors.
# Per SFC_e ch 12.2:
#   MODE = 0x00: disable all (OB_NR must be 0)
#   MODE = 0x01: disable one class, OB_NR identifies class (10/20/30/40/
#                50/60/70/80)
#   MODE = 0x02: disable a single OB, OB_NR is that OB's number
#   MODE = 0x80/0x81/0x82: same as 0x00/0x01/0x02 but diag-buffer entries
#                for blocked events are suppressed (we log an event 0x5380
#                once).
# Events that occur while disabled are LOST, not queued.

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.blockinterface import *
from awlsim.core.memory import * #+cimport


_ENSURE_CTRL = [None]
_CLASS_BUCKETS = frozenset((10, 20, 30, 40, 50, 60, 70, 80))


def _get_ensure_ctrl():
	if _ENSURE_CTRL[0] is None:
		from quacks7.intctrl.sfc_state import ensure_controller
		_ENSURE_CTRL[0] = ensure_controller
	return _ENSURE_CTRL[0]


class SFC39(SFC): #+cdef
	name = (39, "DIS_IRT", "disable new interrupts and async errors")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="MODE", dataType="BYTE"),
			BlockInterfaceField(name="OB_NR", dataType="INT"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
		),
	}

	def run(self): #+cpdef
		cpu = self.cpu
		s = cpu.statusWord

		mode = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("MODE")) & 0xFF
		ob_nr = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("OB_NR")) & 0xFFFF

		# Validate MODE.
		base_mode = mode & 0x7F  # strip the 0x80 diag-suppress bit
		if base_mode not in (0x00, 0x01, 0x02):
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8091, 16))
			s.BIE = 0
			return

		ensure = _get_ensure_ctrl()
		ic = ensure(cpu)

		if base_mode == 0x00:
			# Disable all. OB_NR must be 0.
			if ob_nr != 0:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8090, 16))
				s.BIE = 0
				return
			ic.global_irt_disabled = True
		elif base_mode == 0x01:
			# Disable a class.
			if ob_nr not in _CLASS_BUCKETS:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8090, 16))
				s.BIE = 0
				return
			ic.irt_class_disabled.add(ob_nr)
		else:
			# base_mode == 0x02: disable a single OB.
			# OB_NR must refer to an interrupt OB in a class we support.
			# We validate by checking the default priority map — an OB
			# without a priority entry is rejected with 0x8090.
			if ob_nr not in ic.ob_priority:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8090, 16))
				s.BIE = 0
				return
			ic.irt_ob_disabled.add(ob_nr)

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
