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

# SFC 40 EN_IRT — enable new interrupts and async errors.
# Per SFC_e ch 12.3. Reverses SFC 39.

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


class SFC40(SFC): #+cdef
	name = (40, "EN_IRT", "enable new interrupts and async errors")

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

		if mode not in (0x00, 0x01, 0x02):
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8091, 16))
			s.BIE = 0
			return

		ensure = _get_ensure_ctrl()
		ic = ensure(cpu)

		if mode == 0x00:
			if ob_nr != 0:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8090, 16))
				s.BIE = 0
				return
			ic.global_irt_disabled = False
		elif mode == 0x01:
			if ob_nr not in _CLASS_BUCKETS:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8090, 16))
				s.BIE = 0
				return
			ic.irt_class_disabled.discard(ob_nr)
		else:
			# mode == 0x02
			if ob_nr not in ic.ob_priority:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8090, 16))
				s.BIE = 0
				return
			ic.irt_ob_disabled.discard(ob_nr)

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
