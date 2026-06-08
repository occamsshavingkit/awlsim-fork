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
from awlsim.core.datablocks import * #+cimport
from awlsim.core.memory import * #+cimport


class SFC22(SFC): #+cdef
	name = (22, "CREAT_DB", "create data block")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="LOW_LIMIT", dataType="WORD"),
			BlockInterfaceField(name="UP_LIMIT", dataType="WORD"),
			BlockInterfaceField(name="COUNT", dataType="WORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
			BlockInterfaceField(name="DB_NUMBER", dataType="WORD"),
		),
	}

	def run(self): #+cpdef
#@cy		cdef S7StatusWord s
#@cy		cdef uint32_t low
#@cy		cdef uint32_t up
#@cy		cdef uint32_t count
#@cy		cdef uint32_t freeNr
#@cy		cdef uint32_t i

		from awlsim.core.datatypes import AwlDataType

		s = self.cpu.statusWord

		low = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("LOW_LIMIT"))
		up = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("UP_LIMIT"))
		count = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("COUNT"))

		# 0x80A1: DB number error (LOW=0, LOW>UP). Per SFC_e ch 3.4.
		if low == 0 or up == 0 or low > up:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80A1, 16))
			self.storeInterfaceFieldByName("DB_NUMBER",
				make_AwlMemoryObject_fromScalar(0, 16))
			s.BIE = 0
			return

		# 0x80A2: DB length error (0, odd, or > 65534).
		if count == 0 or count > 65534 or (count & 1) != 0:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80A2, 16))
			self.storeInterfaceFieldByName("DB_NUMBER",
				make_AwlMemoryObject_fromScalar(0, 16))
			s.BIE = 0
			return

		# Find lowest free DB number in [low, up].
		freeNr = 0
		for i in range(low, up + 1):
			existing = self.cpu.getDB(i)
			if existing is None or existing.index != i:
				freeNr = i
				break

		if freeNr == 0:
			# 0x80B1: No free DB number in range.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B1, 16))
			self.storeInterfaceFieldByName("DB_NUMBER",
				make_AwlMemoryObject_fromScalar(0, 16))
			s.BIE = 0
			return

		# Build the DB: a single ARRAY[1..count] OF BYTE field.
		# SFC 22 reserves raw byte storage; the structure is opaque to S7.
		byteArrayType = AwlDataType.makeByName(["BYTE"],
						       arrayDimensions=[(1, count)])
		db = DB(freeNr)
		db.struct.addField(self.cpu, "DATA", byteArrayType)
		db.allocate()
		self.cpu.addDB(db)

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		self.storeInterfaceFieldByName("DB_NUMBER",
			make_AwlMemoryObject_fromScalar(freeNr, 16))
		s.BIE = 1
