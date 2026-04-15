# -*- coding: utf-8 -*-
#
# AWL simulator - SFC 13 DPNRM_DG
#
# Copyright 2026 QuackS7 contributors
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# SFC 13 DPNRM_DG — read slave diagnostic data from a DP slave.
#
# Parameter reference (SFC_e manual Tier 4):
#   IN:   REQ    BOOL   trigger (rising edge starts a new request)
#   IN:   LADDR  WORD   diagnostic address of the slave (we key on input
#                       LADDR; S7 allows either)
#   OUT:  RET_VAL INT   length on success, 0x8xxx on error
#   OUT:  RECORD ANY    destination; max 240 bytes per spec
#   OUT:  BUSY   BOOL   True while fetching; QuackS7 completes in-cycle
#                       (dummy PHY) so BUSY is always False on return
#
# RET_VAL in S7 encodes success as a non-negative INT == bytes written. On
# error it is a signed INT with the high bit set (0x8xxx). We return bytes
# on success and stay within the 240-byte cap on any clamp case.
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


DPNRM_DG_MAX_BYTES = 240


_DP_REGISTRY = [None]


def _get_dp_registry():
	if _DP_REGISTRY[0] is None:
		from quacks7.dp.registry import get_registry
		_DP_REGISTRY[0] = get_registry
	return _DP_REGISTRY[0]()


class SFC13(SFC): #+cdef
	name = (13, "DPNRM_DG", "read DP slave diagnostic data")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="REQ", dataType="BOOL"),
			BlockInterfaceField(name="LADDR", dataType="WORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
			BlockInterfaceField(name="BUSY", dataType="BOOL"),
			BlockInterfaceField(name="RECORD", dataType="ANY"),
		),
	}

	def run(self): #+cpdef
		cpu = self.cpu
		s = cpu.statusWord

		req = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("REQ")) & 0x1
		laddr = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("LADDR")) & 0xFFFF

		if not req:
			# REQ=0 is a no-op: leave any previously-reported value in
			# RET_VAL alone per the spec, just clear BUSY.
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 1
			return

		registry = _get_dp_registry()
		slave = registry.find_by_laddr(laddr)
		if slave is None:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8090, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		# Decode RECORD ANY.
		RECORD = AwlMemoryObject_asBytes(self.fetchInterfaceFieldByName("RECORD"))
		if RECORD[0] != ANYPointerConst.MAGIC:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8092, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return
		try:
			rec_typeId = ANYPointerConst.typeCode2typeId[RECORD[1]]
		except KeyError:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B2, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return
		from awlsim.core.datatypes import AwlDataType
		rec_typeWidth = AwlDataType.typeWidths.get(rec_typeId, 0)
		if rec_typeWidth <= 0 or (rec_typeWidth % 8) != 0:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B2, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return
		rec_repCount = WordPacker.fromBytes(RECORD, 16, 2)
		rec_totalBits = rec_typeWidth * rec_repCount
		if rec_totalBits % 8:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B1, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return
		rec_totalBytes = rec_totalBits // 8
		if rec_totalBytes < 6:
			# Siemens minimum: slave diag has a 6-byte mandatory header.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B1, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		# Fetch diag from the backend.
		try:
			diag = slave.backend.read_diagnostic(slave)
		except Exception:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B0, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return
		if diag is None:
			# No diag yet. Return header-only zero (treated as "station
			# present, not yet reporting") per common S7 practice.
			diag = bytearray(6)

		# Clamp to the smaller of RECORD size and the 240-byte spec cap.
		write_len = min(len(diag), rec_totalBytes, DPNRM_DG_MAX_BYTES)

		# Resolve RECORD destination area.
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
				self.storeInterfaceFieldByName("BUSY",
					make_AwlMemoryObject_fromScalar(0, 1))
				s.BIE = 0
				return

		rec_offset = make_AwlOffset_fromPointerValue(rec_ptr.toPointerValue())
		operType = AwlIndirectOpConst.area2optype(
			(rec_area << PointerConst.AREA_SHIFT), False)
		if rec_offset.bitOffset or operType < 0:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8092, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		off = rec_offset.dup()
		for i in range(write_len):
			storeOper = make_AwlOperator(
				operType, 8,
				make_AwlOffset(off.byteOffset, 0),
				None)
			try:
				cpu.store(storeOper,
					make_AwlMemoryObject_fromScalar(diag[i] & 0xFF, 8),
					AwlOperatorWidths.WIDTH_MASK_ALL)
			except AwlSimError:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8092, 16))
				self.storeInterfaceFieldByName("BUSY",
					make_AwlMemoryObject_fromScalar(0, 1))
				s.BIE = 0
				return
			off.byteOffset += 1

		# Success: RET_VAL carries the number of bytes actually written
		# (an S7 convention for SFC 13).
		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(write_len & 0xFFFF, 16))
		self.storeInterfaceFieldByName("BUSY",
			make_AwlMemoryObject_fromScalar(0, 1))
		s.BIE = 1
