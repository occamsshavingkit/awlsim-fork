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

# SFC 6 RD_SINFO — read start information of the active and suspended OB.
#
# Real Siemens signature:
#   TOP_SI      : OUT STRUCT (12 bytes) — start-info for currently-running OB.
#   START_UP_SI : OUT STRUCT (12 bytes) — start-info for most-recently
#                                         preempted OB, or all-zero if none.
#   RET_VAL     : OUT INT
#
# awlsim's block-interface layer does not accept nested STRUCT parameters on
# system blocks, so we flatten the interface to two ANY pointers pointing at
# caller-allocated 12-byte structures. This is the same approach SFC 51 uses
# for its DR parameter and keeps the byte layout identical to the Siemens
# definition — only the callsite differs.
#
# 12-byte start-info layout (per SFC_e__1_.pdf chapter 13):
#   Byte  0: EV_CLASS        (e.g. 0x11 for IRQ OBs, 0x35 for OB 80)
#   Byte  1: EV_NUM          (event number, OB-class specific, 0 MVP)
#   Byte  2: PRIORITY        (scheduler priority class)
#   Byte  3: NUM             (OB number)
#   Bytes 4..5: reserved/type-specific (0 MVP)
#   Bytes 6..7: ZI1          (additional info, 0 MVP)
#   Bytes 8..11: ZI2_3       (additional info, 0 MVP)

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.wordpacker import *
from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.systemblocks.error_codes import *
from awlsim.core.offset import * #+cimport
from awlsim.core.operatortypes import * #+cimport
from awlsim.core.operators import * #+cimport
from awlsim.core.memory import * #+cimport
from awlsim.core.blockinterface import *


# Default event class per OB number. Matches the table in
# quacks7/intctrl/controller.py DEFAULT_PRIORITIES + awlsim/core/obtemp.py.
_EV_CLASS_BY_OB = {
	1:   0x11,
	10:  0x11, 11:  0x11, 12:  0x11, 13:  0x11,
	14:  0x11, 15:  0x11, 16:  0x11, 17:  0x11,
	20:  0x11, 21:  0x11, 22:  0x11, 23:  0x11,
	30:  0x11, 31:  0x11, 32:  0x11, 33:  0x11,
	34:  0x11, 35:  0x11, 36:  0x11, 37:  0x11, 38:  0x11,
	40:  0x11, 41:  0x11, 42:  0x11, 43:  0x11,
	44:  0x11, 45:  0x11, 46:  0x11, 47:  0x11,
	55:  0x11, 56:  0x11, 57:  0x11,
	80:  0x35,
	81:  0x39, 82:  0x39, 83:  0x39, 84:  0x39,
	85:  0x39, 86:  0x39, 87:  0x39,
	121: 0x25,
	122: 0x29,
}


def _build_start_info(ob_number, priority):
	"""Build a 12-byte start-info record for SFC 6.

	Returns a bytes object. If ob_number is None or 0, returns 12 zero bytes
	(the "no OB" sentinel used for START_UP_SI when nothing is suspended).
	"""
	rec = bytearray(12)
	if not ob_number:
		return bytes(rec)
	rec[0] = _EV_CLASS_BY_OB.get(ob_number, 0x11) & 0xFF
	rec[1] = 0x00  # EV_NUM — OB-class specific; left 0 MVP.
	rec[2] = priority & 0xFF
	rec[3] = ob_number & 0xFF
	# Bytes 4..11 left zero.
	return bytes(rec)


def _resolve_any_pointer(cpu, any_mem, record_len):
	"""Decode an ANY pointer from ``any_mem`` (bytes) and resolve the
	destination area. Does not touch any AwlMemoryObject — only computes
	the addressing metadata. The actual per-byte cpu.store() happens in
	SFC6.run() so AwlMemoryObject never crosses this def boundary (see
	feedback_sfc_cython_helpers).

	Returns (ok, operType, startByteOffset, writeLen). ok=False means
	the ANY pointer is malformed or the destination is not writable.
	"""
	if any_mem[0] != ANYPointerConst.MAGIC:
		return (False, 0, 0, 0)
	try:
		typeId = ANYPointerConst.typeCode2typeId[any_mem[1]]
	except KeyError:
		return (False, 0, 0, 0)
	from awlsim.core.datatypes import AwlDataType
	typeWidth = AwlDataType.typeWidths.get(typeId, 0)
	if typeWidth <= 0:
		return (False, 0, 0, 0)
	repCount = WordPacker.fromBytes(any_mem, 16, 2)
	totalBits = typeWidth * repCount
	if totalBits % 8:
		return (False, 0, 0, 0)
	totalBytes = totalBits // 8
	writeLen = min(totalBytes, record_len)
	if writeLen <= 0:
		return (True, 0, 0, 0)

	ptr = Pointer(WordPacker.fromBytes(any_mem, 32, 6))
	area = ptr.getArea()
	if area in {PointerConst.AREA_DB, PointerConst.AREA_DI}:
		dbNr = WordPacker.fromBytes(any_mem, 16, 4)
		ptr.setArea(PointerConst.AREA_DB)
		area = ptr.getArea()
		try:
			db = cpu.getDB(dbNr)
			if not db:
				return (False, 0, 0, 0)
			if (db.permissions & db.PERM_WRITE) == 0:
				return (False, 0, 0, 0)
			cpu.openDB(dbNr, False)
		except (AwlSimError, KeyError):
			return (False, 0, 0, 0)
	offset = make_AwlOffset_fromPointerValue(ptr.toPointerValue())
	operType = AwlIndirectOpConst.area2optype(
		(area << PointerConst.AREA_SHIFT), False)
	if offset.bitOffset or operType < 0:
		return (False, 0, 0, 0)
	return (True, operType, offset.byteOffset, writeLen)


class SFC6(SFC): #+cdef
	name = (6, "RD_SINFO", "read OB start information")

	# Real SFC 6 declares TOP_SI and START_UP_SI as STRUCT OUT. awlsim's
	# block-interface layer does not currently accept nested STRUCTs on
	# system blocks, so we pass them as ANY pointers — same approach as
	# SFC 51's DR parameter.
	interfaceFields = {
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
			BlockInterfaceField(name="TOP_SI", dataType="ANY"),
			BlockInterfaceField(name="START_UP_SI", dataType="ANY"),
		),
	}

	def run(self): #+cpdef
#@cy		cdef S7CPU cpu
#@cy		cdef S7StatusWord s

		cpu = self.cpu
		s = cpu.statusWord

		# Collect OB info from the QuackS7 interrupt controller, if wired.
		# In pure OB1 programs (no intCtrl) report OB 1 priority 1 as TOP_SI
		# and all-zeros as START_UP_SI.
		top_ob = 1
		top_pri = 1
		startup_ob = 0
		startup_pri = 0
		ic = getattr(cpu, "intCtrl", None)
		if ic is not None:
			info = ic.current_ob_info()
			top_ob = info["ob_number"]
			top_pri = info["priority"]
			sinfo = ic.suspended_ob_info()
			if sinfo is not None:
				startup_ob = sinfo["ob_number"]
				startup_pri = sinfo["priority"]

		top_rec = _build_start_info(top_ob, top_pri)
		startup_rec = _build_start_info(startup_ob, startup_pri)

		# Write TOP_SI.
		top_any = AwlMemoryObject_asBytes(
			self.fetchInterfaceFieldByName("TOP_SI"))
		ok_top, top_type, top_off, top_len = _resolve_any_pointer(
			cpu, top_any, len(top_rec))
		if ok_top:
			for i in range(top_len):
				storeOper = make_AwlOperator(
					top_type, 8,
					make_AwlOffset(top_off + i, 0),
					None)
				try:
					cpu.store(storeOper,
						make_AwlMemoryObject_fromScalar(
							top_rec[i] & 0xFF, 8),
						AwlOperatorWidths.WIDTH_MASK_ALL)
				except AwlSimError:
					ok_top = False
					break

		# Write START_UP_SI.
		startup_any = AwlMemoryObject_asBytes(
			self.fetchInterfaceFieldByName("START_UP_SI"))
		ok_startup, su_type, su_off, su_len = _resolve_any_pointer(
			cpu, startup_any, len(startup_rec))
		if ok_startup:
			for i in range(su_len):
				storeOper = make_AwlOperator(
					su_type, 8,
					make_AwlOffset(su_off + i, 0),
					None)
				try:
					cpu.store(storeOper,
						make_AwlMemoryObject_fromScalar(
							startup_rec[i] & 0xFF, 8),
						AwlOperatorWidths.WIDTH_MASK_ALL)
				except AwlSimError:
					ok_startup = False
					break

		if not (ok_top and ok_startup):
			# Malformed ANY pointer or destination not writable.
			# Real CPUs return 0x8081 / 0x8083. 0x8081 ("result buffer
			# too short") is the closest MVP match.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8081, 16))
			s.BIE = 0
			return

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
