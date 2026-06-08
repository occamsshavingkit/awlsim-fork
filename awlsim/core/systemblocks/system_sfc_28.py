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

# SFC 28 SET_TINT — set time-of-day interrupt for OB 10..17.
# Per SFC_e ch 9.1: arms a TOD entry with start datetime + period code.

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.systemblocks.system_clock_state import dt_bytes_to_datetime
from awlsim.core.blockinterface import *
from awlsim.core.memory import * #+cimport


_TOD_PERIODS = [None]
_ENSURE_CTRL = [None]


def _get_tod_periods():
	if _TOD_PERIODS[0] is None:
		from quacks7.intctrl.sfc_state import (
			validate_tod_period,
			TOD_PERIOD_ONCE,
		)
		_TOD_PERIODS[0] = (validate_tod_period, TOD_PERIOD_ONCE)
	return _TOD_PERIODS[0]


def _get_ensure_ctrl():
	if _ENSURE_CTRL[0] is None:
		from quacks7.intctrl.sfc_state import ensure_controller
		_ENSURE_CTRL[0] = ensure_controller
	return _ENSURE_CTRL[0]


class SFC28(SFC): #+cdef
	name = (28, "SET_TINT", "set time-of-day interrupt")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="OB_NR", dataType="INT"),
			BlockInterfaceField(name="SDT", dataType="DATE_AND_TIME"),
			BlockInterfaceField(name="PERIOD", dataType="WORD"),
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
		period = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("PERIOD")) & 0xFFFF
		sdt_bytes = AwlMemoryObject_asBytes(
			self.fetchInterfaceFieldByName("SDT"))

		ensure = _get_ensure_ctrl()
		ic = ensure(cpu)
		if ob_nr not in ic.tod_entries:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8090, 16))
			s.BIE = 0
			return

		dt, dt_err = dt_bytes_to_datetime(sdt_bytes)
		if dt_err != 0:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8091, 16))
			s.BIE = 0
			return

		validate_tod_period, _ = _get_tod_periods()
		period_err = validate_tod_period(period, dt)
		if period_err != 0:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(period_err, 16))
			s.BIE = 0
			return

		ic.tod_entries[ob_nr].set_tint(dt, period)

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
