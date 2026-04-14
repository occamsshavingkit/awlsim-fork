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

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.blockinterface import *
from awlsim.core.memory import * #+cimport

import datetime


# Siemens DT weekday encoding: 1=Sunday .. 7=Saturday.
# Python datetime.weekday(): 0=Monday .. 6=Sunday.
_PY_TO_DT_WEEKDAY = (2, 3, 4, 5, 6, 7, 1)


def _datetime_to_dt_bytes(dt):
	"""Encode a Python datetime as the 8-byte BCD DATE_AND_TIME representation.

	Layout matches SFC_e ch 5.2 and awlsim's tryParseImmediate_DT().
	"""
	year = dt.year % 100
	month = dt.month
	day = dt.day
	hour = dt.hour
	minute = dt.minute
	second = dt.second
	msec = dt.microsecond // 1000
	weekday = _PY_TO_DT_WEEKDAY[dt.weekday()]

	def bcd2(v):
		return (v % 10) | (((v // 10) % 10) << 4)

	msec_bcd = (msec % 10) | (((msec // 10) % 10) << 4) | (((msec // 100) % 10) << 8)

	return bytearray((
		bcd2(year), bcd2(month), bcd2(day),
		bcd2(hour), bcd2(minute), bcd2(second),
		(msec_bcd >> 4) & 0xFF,
		((msec_bcd & 0xF) << 4) | weekday,
	))


class SFC1(SFC): #+cdef
	name = (1, "READ_CLK", "read system clock")

	interfaceFields = {
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
			BlockInterfaceField(name="CDT", dataType="DATE_AND_TIME"),
		),
	}

	def run(self): #+cpdef
#@cy		cdef S7StatusWord s

		s = self.cpu.statusWord

		now = datetime.datetime.now()
		dt_bytes = _datetime_to_dt_bytes(now)

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		self.storeInterfaceFieldByName("CDT",
			make_AwlMemoryObject_fromBytes(dt_bytes, 64))
		s.BIE = 1
