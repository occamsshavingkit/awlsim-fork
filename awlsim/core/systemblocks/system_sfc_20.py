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

from awlsim.common.wordpacker import *
from awlsim.common.datatypehelpers import * #+cimport
from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.systemblocks.error_codes import *
from awlsim.core.cpu import * #+cimport
from awlsim.core.offset import * #+cimport
from awlsim.core.operatortypes import * #+cimport
from awlsim.core.operators import * #+cimport
from awlsim.core.memory import * #+cimport
from awlsim.core.blockinterface import *


class SFC20(SFC): #+cdef
	name = (20, "BLKMOV", "copy memory area")

	# Maximum copy length in bytes. Per SFC_e 3.1, SFC 20 has no hard
	# spec limit on the amount of data copied. Subclasses (SFC 81
	# UBLKMOV) override this to narrow the cap.
	MAX_COPY_BYTES = 0x7FFFFFFF

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="SRCBLK", dataType="ANY"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
			BlockInterfaceField(name="DSTBLK", dataType="ANY"),
		),
	}

	def __init__(self, *args, **kwargs):
		SFC.__init__(self, *args, **kwargs)

		from awlsim.core.datatypes import AwlDataType

		self.__typeWidths = AwlDataType.typeWidths

	def run(self): #+cpdef
#@cy		cdef S7CPU cpu
#@cy		cdef S7StatusWord s
#@cy		cdef int32_t operType
#@cy		cdef AwlMemoryObject data
#@cy		cdef uint32_t copy_len

		cpu = self.cpu
		s = cpu.statusWord

		# Get the inputs (DSTBLK actually is declared as output though)
		SRCBLK = AwlMemoryObject_asBytes(self.fetchInterfaceFieldByName("SRCBLK"))
		DSTBLK = AwlMemoryObject_asBytes(self.fetchInterfaceFieldByName("DSTBLK"))

		# Check ANY pointer S7 magic.
		if SRCBLK[0] != ANYPointerConst.MAGIC:
			s.BIE = 0
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(
					SystemErrCode.make(SystemErrCode.E_RAREA, 1), 16))
			return
		if DSTBLK[0] != ANYPointerConst.MAGIC:
			s.BIE = 0
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(
					SystemErrCode.make(SystemErrCode.E_WAREA, 3), 16))
			return

		# Get the repetition counts from the ANY pointers
		SRCBLK_repCount = WordPacker.fromBytes(SRCBLK, 16, 2)
		DSTBLK_repCount = WordPacker.fromBytes(DSTBLK, 16, 2)

		# Get the data types from the ANY pointers.
		try:
			SRCBLK_typeId = ANYPointerConst.typeCode2typeId[SRCBLK[1]]
			SRCBLK_typeWidth = self.__typeWidths[SRCBLK_typeId]
			if SRCBLK_typeWidth <= 0:
				raise KeyError
		except KeyError:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(
					SystemErrCode.make(SystemErrCode.E_RAREA, 1), 16))
			s.BIE = 0
			return
		try:
			DSTBLK_typeId = ANYPointerConst.typeCode2typeId[DSTBLK[1]]
			DSTBLK_typeWidth = self.__typeWidths[DSTBLK_typeId]
			if DSTBLK_typeWidth <= 0:
				raise KeyError
		except KeyError:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(
					SystemErrCode.make(SystemErrCode.E_WAREA, 3), 16))
			s.BIE = 0
			return

		# Calculate the area sizes (in bytes).
		# Per SFC_e 3.1: "If the ANY pointer (source or destination) is of
		# the type BOOL, the length specified must be divisible by 8;
		# otherwise the SFC will not be executed."
		SRCBLK_len = SRCBLK_typeWidth * SRCBLK_repCount
		if SRCBLK_len % 8:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(
					SystemErrCode.make(SystemErrCode.E_RLEN, 1), 16))
			s.BIE = 0
			return
		SRCBLK_len //= 8
		DSTBLK_len = DSTBLK_typeWidth * DSTBLK_repCount
		if DSTBLK_len % 8:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(
					SystemErrCode.make(SystemErrCode.E_WLEN, 3), 16))
			s.BIE = 0
			return
		DSTBLK_len //= 8

		# Per SFC_e 3.1: "If the specified destination area is larger than
		# the source area, the function only copies as much data to the
		# destination area as is contained in the source area."
		# "If the specified destination area (DSTBLK parameter) is smaller
		# than the source area (SRCBLK parameter), the function only copies
		# as much data as can be written to the destination area."
		# => copy_len = min(SRCBLK_len, DSTBLK_len)
		if SRCBLK_len < DSTBLK_len:
			copy_len = SRCBLK_len
		else:
			copy_len = DSTBLK_len

		# Enforce the per-class byte-copy limit (subclasses can narrow it,
		# e.g. SFC 81 UBLKMOV = 512 bytes).
		if copy_len > self.MAX_COPY_BYTES:
			copy_len = self.MAX_COPY_BYTES

		# Get the pointer dwords from the ANY pointers
		SRCBLK_ptr = Pointer(WordPacker.fromBytes(SRCBLK, 32, 6))
		SRCBLK_ptrArea = SRCBLK_ptr.getArea()
		DSTBLK_ptr = Pointer(WordPacker.fromBytes(DSTBLK, 32, 6))
		DSTBLK_ptrArea = DSTBLK_ptr.getArea()

		if SRCBLK_ptrArea in {PointerConst.AREA_DB, PointerConst.AREA_DI}:
			# Get the DB number from SRCBLK ANY pointer
			SRCBLK_dbNr = WordPacker.fromBytes(SRCBLK, 16, 4)
			# Open the DB
			SRCBLK_ptr.setArea(PointerConst.AREA_DB)
			SRCBLK_ptrArea = SRCBLK_ptr.getArea()
			try:
				db = cpu.getDB(SRCBLK_dbNr)
				if not db:
					raise KeyError
				if (db.permissions & db.PERM_READ) == 0:
					raise KeyError
				cpu.openDB(SRCBLK_dbNr, False)
			except (AwlSimError, KeyError) as e:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(
						SystemErrCode.make(SystemErrCode.E_DBNOTEXIST, 1), 16))
				s.BIE = 0
				return
		if DSTBLK_ptrArea in {PointerConst.AREA_DB, PointerConst.AREA_DI}:
			# Get the DB number from DSTBLK ANY pointer
			DSTBLK_dbNr = WordPacker.fromBytes(DSTBLK, 16, 4)
			# Open the DB (as DI)
			DSTBLK_ptr.setArea(PointerConst.AREA_DI)
			DSTBLK_ptrArea = DSTBLK_ptr.getArea()
			try:
				db = cpu.getDB(DSTBLK_dbNr)
				if not db:
					raise KeyError
				if (db.permissions & db.PERM_WRITE) == 0:
					raise KeyError
				cpu.openDB(DSTBLK_dbNr, True)
			except (AwlSimError, KeyError) as e:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(
						SystemErrCode.make(SystemErrCode.E_DBNOTEXIST, 3), 16))
				s.BIE = 0
				return

		# Copy the data.
		SRCBLK_offset = make_AwlOffset_fromPointerValue(SRCBLK_ptr.toPointerValue())
		SRCBLK_end = SRCBLK_offset.dup().addInt(copy_len, 0)
		operType = AwlIndirectOpConst.area2optype((SRCBLK_ptrArea << PointerConst.AREA_SHIFT),
							  False)
		if SRCBLK_offset.bitOffset or operType < 0:
			# SRCBLK data is not byte aligned or area is invalid.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(
					SystemErrCode.make(SystemErrCode.E_RALIGN, 1), 16))
			s.BIE = 0
			return
		SRCBLK_fetchOper = make_AwlOperator(operType, 8, SRCBLK_offset, None)
		DSTBLK_offset = make_AwlOffset_fromPointerValue(DSTBLK_ptr.toPointerValue())
		DSTBLK_end = DSTBLK_offset.dup().addInt(copy_len, 0)
		operType = AwlIndirectOpConst.area2optype((DSTBLK_ptrArea << PointerConst.AREA_SHIFT),
							  False)
		if DSTBLK_offset.bitOffset or operType < 0:
			# DSTBLK data is not byte aligned or area is invalid.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(
					SystemErrCode.make(SystemErrCode.E_WALIGN, 3), 16))
			s.BIE = 0
			return
		DSTBLK_storeOper = make_AwlOperator(operType, 8, DSTBLK_offset, None)
		while DSTBLK_offset.byteOffset < DSTBLK_end.byteOffset:
			if DSTBLK_offset.byteOffset + 4 <= DSTBLK_end.byteOffset:
				# Copy one DWORD
				SRCBLK_fetchOper.width = DSTBLK_storeOper.width = 32
			elif DSTBLK_offset.byteOffset + 2 <= DSTBLK_end.byteOffset:
				# Copy one WORD
				SRCBLK_fetchOper.width = DSTBLK_storeOper.width = 16
			else:
				# Copy one BYTE
				SRCBLK_fetchOper.width = DSTBLK_storeOper.width = 8
			# Fetch the data from SRCBLK
			try:
				data = cpu.fetch(SRCBLK_fetchOper,
						 AwlOperatorWidths.WIDTH_MASK_ALL)
			except AwlSimError:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(
						SystemErrCode.make(SystemErrCode.E_RAREA, 1), 16))
				s.BIE = 0
				return
			# Store the data to DSTBLK
			try:
				cpu.store(DSTBLK_storeOper, data,
					  AwlOperatorWidths.WIDTH_MASK_ALL)
			except AwlSimError:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(
						SystemErrCode.make(SystemErrCode.E_WAREA, 3), 16))
				s.BIE = 0
				return
			SRCBLK_offset.byteOffset += SRCBLK_fetchOper.width // 8
			DSTBLK_offset.byteOffset += DSTBLK_storeOper.width // 8

		# Everything is fine.
		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
