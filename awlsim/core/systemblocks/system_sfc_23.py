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


class SFC23(SFC): #+cdef
	name = (23, "DEL_DB", "delete data block")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="DB_NUMBER", dataType="WORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
		),
	}

	def run(self): #+cpdef
#@cy		cdef S7StatusWord s
#@cy		cdef uint32_t dbNr

		s = self.cpu.statusWord

		dbNr = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("DB_NUMBER"))

		if dbNr == 0:
			# 0x80A1: DB_NUMBER is 0 or > max permissible (SFC_e ch 3.5).
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80A1, 16))
			s.BIE = 0
			return

		db = self.cpu.getDB(dbNr)
		if db is None or db.index != dbNr:
			# 0x80B1: DB does not exist on the CPU.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B1, 16))
			s.BIE = 0
			return

		if db.isInstanceDB():
			# 0x80B4: DB cannot be deleted (instance DB).
			# Per SFC_e ch 3.5: "It is not advisable to delete instance
			# DBs with SFC 23. This always leads to program errors."
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B4, 16))
			s.BIE = 0
			return

		self.cpu.removeDB(dbNr)

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
