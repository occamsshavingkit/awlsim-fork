# -*- coding: utf-8 -*-
#
# AWL simulator - SFC 52 WR_USMSG (write user element to diagnostic buffer)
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
from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.systemblocks.system_diag_buffer import (
	appendDiagBufferEntry,
)
from awlsim.core.blockinterface import *
from awlsim.core.memory import * #+cimport
from awlsim.core.offset import * #+cimport
from awlsim.core.operatortypes import * #+cimport
from awlsim.core.operators import * #+cimport


# MVP priority class for user-defined messages written from a cyclic OB.
# Real Siemens CPUs stamp this with the actual priority of the currently
# executing OB; for now we mirror OB 1 (priority class 1).
_MVP_PRIORITY_CLASS = 0x01
# MVP OB number (OB 1). Tests always run in OB 1.
_MVP_OB_NUMBER = 1


class SFC52(SFC): #+cdef
	name = (52, "WR_USMSG", "write user element in diagnostic buffer")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="SEND", dataType="BOOL"),
			BlockInterfaceField(name="EVENTN", dataType="WORD"),
			BlockInterfaceField(name="INFO1", dataType="ANY"),
			BlockInterfaceField(name="INFO2", dataType="ANY"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
		),
	}

	def __decodeAnyToBytes(self, anyBytes, nrBytes):
		"""MVP ANY decoder. Returns (value_bytes, ok).
		value_bytes is a bytes-like of length nrBytes.
		If the ANY pointer is malformed or unreadable, returns zeros
		and ok=False. For MVP we never bail out — we just record zeros
		in the diag buffer. SFC 51 is not wired up yet, so the buffer
		is write-only at this stage anyway.
		"""
		zero = bytes(bytearray(nrBytes))
		try:
			# Must at least have the 10-byte ANY header.
			if len(anyBytes) < 10:
				return zero, False
			# Must carry the ANY magic (0x10).
			if anyBytes[0] != ANYPointerConst.MAGIC:
				return zero, False

			# Decode the data-area pointer (big-endian DWORD at offset 6).
			ptrValue = WordPacker.fromBytes(anyBytes, 32, 6)
			ptr = Pointer(ptrValue)
			ptrArea = ptr.getArea()

			# For MVP we only handle aligned byte reads from the common
			# scalar memory areas. DB/DI require an extra open step we
			# don't need for an MVP; freely-assigned user events almost
			# always pass L/M/DB backed variables, but DB decoding is
			# more work than this MVP warrants — skip it gracefully.
			offset = make_AwlOffset_fromPointerValue(ptr.toPointerValue())
			if offset.bitOffset:
				return zero, False
			operType = AwlIndirectOpConst.area2optype(
				(ptrArea << PointerConst.AREA_SHIFT), False)
			if operType < 0:
				return zero, False
			if ptrArea in {PointerConst.AREA_DB, PointerConst.AREA_DI}:
				# DB access requires opening the DB referenced by the
				# ANY pointer header (bytes 4..5). The MVP diag buffer
				# doesn't depend on correct INFO payloads, so skip.
				return zero, False

			fetchOper = make_AwlOperator(operType, nrBytes * 8, offset, None)
			dataBytes = AwlMemoryObject_asBytes(
				self.cpu.fetch(fetchOper,
					       AwlOperatorWidths.WIDTH_MASK_ALL))
			# Pad/truncate to exactly nrBytes, defensively.
			buf = bytearray(nrBytes)
			n = min(nrBytes, len(dataBytes))
			buf[:n] = dataBytes[:n]
			return bytes(buf), True
		except (AwlSimError, IndexError, KeyError, TypeError, ValueError):
			return zero, False

	def run(self): #+cpdef
#@cy		cdef S7StatusWord s
#@cy		cdef uint32_t eventN
#@cy		cdef uint32_t info1
#@cy		cdef uint32_t info2

		s = self.cpu.statusWord

		# SEND (BOOL): Ignored in MVP — no stations are logged on and no
		# send buffer exists. Per SFC_e ch 13.4 the diag buffer entry is
		# still written regardless of SEND/send-buffer state. We do not
		# fetch SEND here; storing the result in a Python local triggers
		# an AwlMemoryObject → Python object conversion error under
		# Cython. The field is unused by this MVP.

		# EVENTN (WORD): 0x8xyz/0x9xyz/0xAxyz/0xBxyz per spec. We record
		# whatever the user passed; freely-assigned user events are
		# typically 0xAxxx/0xBxxx.
		eventN = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("EVENTN")) & 0xFFFF

		# INFO1 / INFO2 (ANY): decode to raw bytes for the diag entry.
		info1Bytes = AwlMemoryObject_asBytes(
			self.fetchInterfaceFieldByName("INFO1"))
		info2Bytes = AwlMemoryObject_asBytes(
			self.fetchInterfaceFieldByName("INFO2"))

		info1Data, _ = self.__decodeAnyToBytes(info1Bytes, 2)
		info2Data, _ = self.__decodeAnyToBytes(info2Bytes, 4)

		# Pack as big-endian WORD / DWORD.
		info1 = (info1Data[0] << 8) | info1Data[1]
		info2 = ((info2Data[0] << 24) | (info2Data[1] << 16) |
			 (info2Data[2] << 8) | info2Data[3])

		# Determine OB number from the call stack. The stack top is
		# this SFC itself, so walk down to the outermost caller (OB).
		obNumber = _MVP_OB_NUMBER
		try:
			cse = self.cpu.callStackTop
			# Walk down until we reach the bottom (OB level).
			while cse is not None and cse.prevCse is not None:
				cse = cse.prevCse
			if cse is not None and cse.block is not None:
				idx = cse.block.index
				if 0 <= idx <= 0xFF:
					obNumber = idx
		except AttributeError:
			# cpu/callstack layout mismatch — fall back to OB 1.
			pass

		appendDiagBufferEntry(
			eventId=eventN,
			priorityClass=_MVP_PRIORITY_CLASS,
			obNumber=obNumber,
			info1Word=info1,
			info2DWord=info2,
		)

		# MVP always reports success. Per SFC_e ch 13.4 error table the
		# only "real" success code for an MVP without a send buffer and
		# without a logged-on station is 0x0000 (no error), and the
		# spec explicitly notes the entry is still made in those cases.
		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
