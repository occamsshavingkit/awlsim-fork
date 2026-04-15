# -*- coding: utf-8 -*-
#
# AWL simulator - SFC 14 DPRD_DAT
#
# Copyright 2026 QuackS7 contributors
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# SFC 14 DPRD_DAT — read consistent data from a DP slave.
#
# Parameter reference (SFC_e manual Tier 4):
#   IN:   LADDR  WORD   logical base address of the slave's input window
#   OUT:  RET_VAL INT   sub-code (0 on success; 0x8xxx on error)
#   OUT:  RECORD ANY    destination buffer for the consistent payload
#
# Error codes used here:
#   0x0000 — OK
#   0x8090 — LADDR does not exist / no DP slave configured at that address
#   0x8092 — RECORD is not a valid ANY pointer
#   0x80A1 — the slave's input data has not yet been received
#           (first-cycle race; AWL retries)
#   0x80B0 — no DP master configured in this CPU (dummy-HW case)
#   0x80B1 — RECORD byte length does not match the slave's input_size
#   0x80B2 — RECORD ANY type is not BYTE/WORD/DWORD (bit-aligned not supported)
#

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.wordpacker import *
from awlsim.common.datatypehelpers import * #+cimport
from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.offset import * #+cimport
from awlsim.core.operatortypes import * #+cimport
from awlsim.core.operators import * #+cimport
from awlsim.core.memory import * #+cimport
from awlsim.core.blockinterface import *


# Lazy mutable-cell accessor for the DP registry — same pattern as SFC 51's
# SZL catalog, keeps awlsim.core free of a hard quacks7 import.
_DP_REGISTRY = [None]


def _get_dp_registry():
	if _DP_REGISTRY[0] is None:
		from quacks7.dp.registry import get_registry
		_DP_REGISTRY[0] = get_registry
	return _DP_REGISTRY[0]()


class SFC14(SFC): #+cdef
	name = (14, "DPRD_DAT", "read consistent data from DP slave")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="LADDR", dataType="WORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
			BlockInterfaceField(name="RECORD", dataType="ANY"),
		),
	}

	def run(self): #+cpdef
		cpu = self.cpu
		s = cpu.statusWord

		laddr = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("LADDR")) & 0xFFFF

		# Locate the backing slave.
		registry = _get_dp_registry()
		slave = registry.find_by_laddr(laddr)
		if slave is None:
			# No slave configured at this LADDR.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8090, 16))
			s.BIE = 0
			return

		# Decode the RECORD ANY pointer.
		RECORD = AwlMemoryObject_asBytes(self.fetchInterfaceFieldByName("RECORD"))
		if RECORD[0] != ANYPointerConst.MAGIC:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8092, 16))
			s.BIE = 0
			return
		try:
			rec_typeId = ANYPointerConst.typeCode2typeId[RECORD[1]]
		except KeyError:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B2, 16))
			s.BIE = 0
			return
		from awlsim.core.datatypes import AwlDataType
		rec_typeWidth = AwlDataType.typeWidths.get(rec_typeId, 0)
		if rec_typeWidth <= 0 or (rec_typeWidth % 8) != 0:
			# Bit-level ANY pointers are not supported (S7 spec refuses too).
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B2, 16))
			s.BIE = 0
			return
		rec_repCount = WordPacker.fromBytes(RECORD, 16, 2)
		rec_totalBits = rec_typeWidth * rec_repCount
		if rec_totalBits % 8:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B1, 16))
			s.BIE = 0
			return
		rec_totalBytes = rec_totalBits // 8

		if rec_totalBytes != slave.input_size:
			# Classic 0x80B1: wrong length. Siemens flags any mismatch —
			# requested-too-much and requested-too-little both fail.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B1, 16))
			s.BIE = 0
			return

		# Ask the backend for the most recent input payload.
		try:
			payload = slave.backend.read_consistent(slave, slave.input_size)
		except Exception as e:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B0, 16))
			s.BIE = 0
			return
		if payload is None:
			# No data yet (first-cycle race / slave not in Data_Exchange).
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80A1, 16))
			s.BIE = 0
			return
		if len(payload) != slave.input_size:
			# Backend disagreed with its own config — treat as transient.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80A1, 16))
			s.BIE = 0
			return

		# Resolve the RECORD destination area and copy the payload in.
		rec_ptr = Pointer(WordPacker.fromBytes(RECORD, 32, 6))
		rec_area = rec_ptr.getArea()
		if rec_area in {PointerConst.AREA_DB, PointerConst.AREA_DI}:
			rec_dbNr = WordPacker.fromBytes(RECORD, 16, 4)
			rec_ptr.setArea(PointerConst.AREA_DB)
			rec_area = rec_ptr.getArea()
			try:
				db = cpu.getDB(rec_dbNr)
				if not db:
					raise KeyError
				if (db.permissions & db.PERM_WRITE) == 0:
					raise KeyError
				cpu.openDB(rec_dbNr, False)
			except (AwlSimError, KeyError):
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8092, 16))
				s.BIE = 0
				return

		rec_offset = make_AwlOffset_fromPointerValue(rec_ptr.toPointerValue())
		operType = AwlIndirectOpConst.area2optype(
			(rec_area << PointerConst.AREA_SHIFT), False)
		if rec_offset.bitOffset or operType < 0:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8092, 16))
			s.BIE = 0
			return

		off = rec_offset.dup()
		for i in range(slave.input_size):
			storeOper = make_AwlOperator(
				operType, 8,
				make_AwlOffset(off.byteOffset, 0),
				None)
			try:
				cpu.store(storeOper,
					make_AwlMemoryObject_fromScalar(payload[i] & 0xFF, 8),
					AwlOperatorWidths.WIDTH_MASK_ALL)
			except AwlSimError:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8092, 16))
				s.BIE = 0
				return
			off.byteOffset += 1

		# Happy path.
		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
