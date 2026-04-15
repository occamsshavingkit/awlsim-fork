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

# SFC 32 SRT_DINT — start a time-delay interrupt.
# Per SFC_e ch 10.2: arm OB 20..23 to fire after DTIME ms (1..60000).
# Uses the monotonic clock so a wall-clock shift does not affect the
# timer. Calling again while already armed overwrites the pending target.

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.blockinterface import *
from awlsim.core.memory import * #+cimport


_ENSURE_CTRL = [None]


def _get_ensure_ctrl():
	if _ENSURE_CTRL[0] is None:
		from quacks7.intctrl.sfc_state import ensure_controller
		_ENSURE_CTRL[0] = ensure_controller
	return _ENSURE_CTRL[0]


class SFC32(SFC): #+cdef
	name = (32, "SRT_DINT", "start time-delay interrupt")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="OB_NR", dataType="INT"),
			BlockInterfaceField(name="DTIME", dataType="TIME"),
			BlockInterfaceField(name="SIGN", dataType="WORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
		),
	}

	def run(self): #+cpdef
		cpu = self.cpu
		s = cpu.statusWord

		ob_nr = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("OB_NR")) & 0xFFFF
		dtime_ms = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("DTIME")) & 0xFFFFFFFF
		sign = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("SIGN")) & 0xFFFF

		ensure = _get_ensure_ctrl()
		ic = ensure(cpu)
		if ob_nr not in ic.delay_entries:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8090, 16))
			s.BIE = 0
			return

		# DTIME valid range: 1..60000 ms per SFC_e ch 10.2.
		if dtime_ms < 1 or dtime_ms > 60000:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8091, 16))
			s.BIE = 0
			return

		delay_s = dtime_ms / 1000.0
		now_mono = cpu.now
		ic.delay_entries[ob_nr].start(delay_s, sign, now_mono)

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
