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

# SFC 38 READ_ERR — read and destructively clear the synchronous-error
# register entries for the queried bits at the current priority class.
# Per SFC_e ch 11.4.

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


class SFC38(SFC): #+cdef
	name = (38, "READ_ERR", "read synchronous error register")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="PRGFLT_QUERY", dataType="DWORD"),
			BlockInterfaceField(name="ACCFLT_QUERY", dataType="DWORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
			BlockInterfaceField(name="PRGFLT_CLR", dataType="DWORD"),
			BlockInterfaceField(name="ACCFLT_CLR", dataType="DWORD"),
		),
	}

	def run(self): #+cpdef
		cpu = self.cpu
		s = cpu.statusWord

		prg_query = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("PRGFLT_QUERY")) & 0xFFFFFFFF
		acc_query = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("ACCFLT_QUERY")) & 0xFFFFFFFF

		ensure = _get_ensure_ctrl()
		ic = ensure(cpu)
		priority = ic.current_priority

		ret_val, prg_clr, acc_clr = ic.sync_mask.read_err(
			priority, prg_query, acc_query)

		self.storeInterfaceFieldByName("PRGFLT_CLR",
			make_AwlMemoryObject_fromScalar(prg_clr & 0xFFFFFFFF, 32))
		self.storeInterfaceFieldByName("ACCFLT_CLR",
			make_AwlMemoryObject_fromScalar(acc_clr & 0xFFFFFFFF, 32))
		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(ret_val & 0xFFFF, 16))
		s.BIE = 1
