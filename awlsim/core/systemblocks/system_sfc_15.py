# -*- coding: utf-8 -*-
#
# AWL simulator - SFC 15 DPWR_DAT
#
# Copyright 2026 QuackS7 contributors
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# SFC 15 DPWR_DAT — write consistent data to a DP slave.
#
# Parameter reference (SFC_e manual Tier 4):
#   IN:   LADDR  WORD   logical base address of the slave's output window
#   IN:   RECORD ANY    source buffer; exactly output_size bytes
#   OUT:  RET_VAL INT   sub-code (0 on success; 0x8xxx on error)
#
# Error codes mirror SFC 14. See system_sfc_14.py for the table.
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


_DP_REGISTRY = [None]


def _get_dp_registry():
	if _DP_REGISTRY[0] is None:
		from quacks7.dp.registry import get_registry
		_DP_REGISTRY[0] = get_registry
	return _DP_REGISTRY[0]()


class SFC15(SFC): #+cdef
	name = (15, "DPWR_DAT", "write consistent data to DP slave")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="LADDR", dataType="WORD"),
			BlockInterfaceField(name="RECORD", dataType="ANY"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
		),
	}

	def run(self): #+cpdef
		cpu = self.cpu
		s = cpu.statusWord

		laddr = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("LADDR")) & 0xFFFF

		registry = _get_dp_registry()
		slave = registry.find_by_laddr(laddr)
		if slave is None:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8090, 16))
			s.BIE = 0
			return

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

		if rec_totalBytes != slave.output_size:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B1, 16))
			s.BIE = 0
			return

		# Resolve RECORD source and gather bytes.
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
				if (db.permissions & db.PERM_READ) == 0:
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
		payload = bytearray(slave.output_size)
		for i in range(slave.output_size):
			fetchOper = make_AwlOperator(
				operType, 8,
				make_AwlOffset(off.byteOffset, 0),
				None)
			try:
				data = cpu.fetch(fetchOper, AwlOperatorWidths.WIDTH_MASK_ALL)
				payload[i] = AwlMemoryObject_asScalar(data) & 0xFF
			except AwlSimError:
				self.storeInterfaceFieldByName("RET_VAL",
					make_AwlMemoryObject_fromScalar(0x8092, 16))
				s.BIE = 0
				return
			off.byteOffset += 1

		try:
			ok = slave.backend.write_consistent(slave, payload)
		except Exception:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80B0, 16))
			s.BIE = 0
			return
		if not ok:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x80C3, 16))
			s.BIE = 0
			return

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
