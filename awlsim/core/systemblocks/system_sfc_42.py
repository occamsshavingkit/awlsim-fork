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

# SFC 42 EN_AIRT — re-enable higher-priority interrupts (undoes one
# SFC 41 DIS_AIRT call). Per SFC_e ch 12.5.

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


class SFC42(SFC): #+cdef
	name = (42, "EN_AIRT", "re-enable higher-priority interrupts")

	interfaceFields = {
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
		),
	}

	def run(self): #+cpdef
		cpu = self.cpu
		s = cpu.statusWord

		ensure = _get_ensure_ctrl()
		ic = ensure(cpu)

		result = ic.dis_airt.en(ic.current_priority)
		if result is None:
			# Already enabled — SFC 42 was called without a matching 41.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8080, 16))
			s.BIE = 0
			return

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(result & 0xFFFF, 16))
		s.BIE = 1
