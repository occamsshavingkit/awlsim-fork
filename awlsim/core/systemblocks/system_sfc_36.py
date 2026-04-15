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

# SFC 36 MSK_FLT — mask synchronous errors at the current priority class.
# Per SFC_e ch 11.2: sets bits in the per-priority-class mask.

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


class SFC36(SFC): #+cdef
	name = (36, "MSK_FLT", "mask synchronous errors")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="PRGFLT_SET_MASK", dataType="DWORD"),
			BlockInterfaceField(name="ACCFLT_SET_MASK", dataType="DWORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
			BlockInterfaceField(name="PRGFLT_MASKED", dataType="DWORD"),
			BlockInterfaceField(name="ACCFLT_MASKED", dataType="DWORD"),
		),
	}

	def run(self): #+cpdef
		cpu = self.cpu
		s = cpu.statusWord

		prg_set = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("PRGFLT_SET_MASK")) & 0xFFFFFFFF
		acc_set = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("ACCFLT_SET_MASK")) & 0xFFFFFFFF

		ensure = _get_ensure_ctrl()
		ic = ensure(cpu)
		priority = ic.current_priority

		ret_val, prg_masked, acc_masked = ic.sync_mask.mask_set(
			priority, prg_set, acc_set)

		self.storeInterfaceFieldByName("PRGFLT_MASKED",
			make_AwlMemoryObject_fromScalar(prg_masked & 0xFFFFFFFF, 32))
		self.storeInterfaceFieldByName("ACCFLT_MASKED",
			make_AwlMemoryObject_fromScalar(acc_masked & 0xFFFFFFFF, 32))
		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(ret_val & 0xFFFF, 16))
		# BIE semantics per SFC_e: ret_val=0 means none were already masked;
		# ret_val=1 means at least one was already masked. BIE stays 1 in
		# both cases (the call succeeded — no hard error).
		s.BIE = 1
