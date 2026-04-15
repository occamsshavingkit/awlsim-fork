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
from awlsim.core.offset import * #+cimport
from awlsim.core.operatortypes import * #+cimport
from awlsim.core.operators import * #+cimport
from awlsim.core.memory import * #+cimport
from awlsim.core.blockinterface import *


# --- Shared SSL/SZL catalog -----------------------------------------------
#
# SFC 51 and the S7comm userdata Read-SZL handler share one catalog so
# an AWL call and a wire read see identical bytes (Phase 3 acceptance
# criterion 12). The catalog lives in quacks7/s7comm/szl/. See
# CODER-0006 for the cross-boundary-import rationale.
#
# The catalog's handler contract takes a ``context`` object. For SFC 51
# we pass ``cpu.config`` (the CpuConfig). Dynamic handlers that need a
# PlcRunController or diag buffer read optional attributes via getattr;
# SFC 51 callsite doesn't provide them, so mode queries fall back to RUN
# and diag-buffer queries use the module-global awlsim diag buffer.

# Module-level singleton — built on first SFC 51 call, reused afterwards.
_SZL_CATALOG = [None]


def _get_szl_catalog():
	"""Return the shared catalog, lazily constructing on first call.

	Lazy so the quacks7 package isn't required at awlsim import time
	(matters for running the upstream awlsim test suite in a
	quacks7-less checkout). The one-element list is a Python 2/3 +
	Cython-friendly mutable-cell pattern; assigning a module-level
	bare name from inside a cpdef method is awkward under Cython.
	"""
	if _SZL_CATALOG[0] is None:
		from quacks7.s7comm.szl.catalog import default_catalog
		_SZL_CATALOG[0] = default_catalog()
	return _SZL_CATALOG[0]


class SFC51(SFC): #+cdef
	name = (51, "RDSYSST", "read system status list")

	# Real SFC 51 signature has SSL_HEADER declared as a STRUCT of two
	# WORDs (LENTHDR, N_DR). awlsim's block-interface layer does not
	# currently support nested STRUCT parameters on system blocks, so we
	# flatten the header into two separate WORD outputs. Consumers that
	# need the real struct layout can build it at the caller side.
	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="REQ", dataType="BOOL"),
			BlockInterfaceField(name="SSL_ID", dataType="WORD"),
			BlockInterfaceField(name="INDEX", dataType="WORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
			BlockInterfaceField(name="BUSY", dataType="BOOL"),
			BlockInterfaceField(name="LENTHDR", dataType="WORD"),
			BlockInterfaceField(name="N_DR", dataType="WORD"),
			BlockInterfaceField(name="DR", dataType="ANY"),
		),
	}

	def run(self): #+cpdef
#@cy		cdef S7CPU cpu
#@cy		cdef S7StatusWord s
#@cy		cdef uint32_t ssl_id
#@cy		cdef uint32_t index

		cpu = self.cpu
		s = cpu.statusWord

		# Read inputs.
		ssl_id = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("SSL_ID")) & 0xFFFF
		index = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("INDEX")) & 0xFFFF

		# Look up the SSL_ID. The catalog handler may return bytes
		# (single record), list-of-bytes (multi-record, e.g. 0x00A0),
		# or None (valid SSL_ID, unsupported INDEX).
		catalog = _get_szl_catalog()

		if not catalog.has(ssl_id):
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8082, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("LENTHDR",
				make_AwlMemoryObject_fromScalar(0, 16))
			self.storeInterfaceFieldByName("N_DR",
				make_AwlMemoryObject_fromScalar(0, 16))
			s.BIE = 0
			return

		lenthdr = catalog.record_length(ssl_id)
		result = catalog.read(cpu.config, ssl_id, index)
		if result is None:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8083, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("LENTHDR",
				make_AwlMemoryObject_fromScalar(0, 16))
			self.storeInterfaceFieldByName("N_DR",
				make_AwlMemoryObject_fromScalar(0, 16))
			s.BIE = 0
			return

		# Flatten to a single byte string; SFC 51 writes one contiguous
		# block into the DR ANY target and reports N_DR records.
		if isinstance(result, list):
			n_dr = len(result)
			record = b"".join(result)
		else:
			n_dr = 1
			record = result

		# Decode the DR ANY pointer and copy ``record`` bytes to it.
		# ``ok`` tracks decode/target-area success; ``written`` tracks
		# how many bytes were actually stored.
		ok = True
		written = 0
		DR = AwlMemoryObject_asBytes(self.fetchInterfaceFieldByName("DR"))
		if DR[0] != ANYPointerConst.MAGIC:
			ok = False
		else:
			try:
				dr_typeId = ANYPointerConst.typeCode2typeId[DR[1]]
			except KeyError:
				ok = False
				dr_typeId = 0
			if ok:
				from awlsim.core.datatypes import AwlDataType
				dr_typeWidth = AwlDataType.typeWidths.get(dr_typeId, 0)
				if dr_typeWidth <= 0:
					ok = False
			if ok:
				dr_repCount = WordPacker.fromBytes(DR, 16, 2)
				dr_totalBits = dr_typeWidth * dr_repCount
				if dr_totalBits % 8:
					ok = False
				else:
					dr_totalBytes = dr_totalBits // 8
					writeLen = min(dr_totalBytes, len(record))
					if writeLen > 0:
						# Resolve destination area.
						dr_ptr = Pointer(WordPacker.fromBytes(DR, 32, 6))
						dr_area = dr_ptr.getArea()
						if dr_area in {PointerConst.AREA_DB,
							       PointerConst.AREA_DI}:
							dr_dbNr = WordPacker.fromBytes(DR, 16, 4)
							dr_ptr.setArea(PointerConst.AREA_DB)
							dr_area = dr_ptr.getArea()
							try:
								db = cpu.getDB(dr_dbNr)
								if not db:
									ok = False
								elif (db.permissions & db.PERM_WRITE) == 0:
									ok = False
								else:
									cpu.openDB(dr_dbNr, False)
							except (AwlSimError, KeyError):
								ok = False
						if ok:
							dr_offset = make_AwlOffset_fromPointerValue(
								dr_ptr.toPointerValue())
							operType = AwlIndirectOpConst.area2optype(
								(dr_area << PointerConst.AREA_SHIFT), False)
							if dr_offset.bitOffset or operType < 0:
								ok = False
							else:
								# Write byte-by-byte; MVP path reuses
								# the tested store codepath.
								off = dr_offset.dup()
								for i in range(writeLen):
									storeOper = make_AwlOperator(
										operType, 8,
										make_AwlOffset(off.byteOffset, 0),
										None)
									try:
										cpu.store(storeOper,
											make_AwlMemoryObject_fromScalar(
												record[i] & 0xFF, 8),
											AwlOperatorWidths.WIDTH_MASK_ALL)
									except AwlSimError:
										ok = False
										break
									off.byteOffset += 1
									written += 1

		if not ok:
			# DR ANY pointer was invalid or destination area could not
			# be written. Report 0x8081 (result field too short / not
			# usable) and still publish the header so the caller sees
			# the intended record length.
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8081, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("LENTHDR",
				make_AwlMemoryObject_fromScalar(lenthdr & 0xFFFF, 16))
			self.storeInterfaceFieldByName("N_DR",
				make_AwlMemoryObject_fromScalar(0, 16))
			s.BIE = 0
			return

		# Partial write: result field too short.
		if written < len(record):
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x0081, 16))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("LENTHDR",
				make_AwlMemoryObject_fromScalar(lenthdr & 0xFFFF, 16))
			self.storeInterfaceFieldByName("N_DR",
				make_AwlMemoryObject_fromScalar(0, 16))
			s.BIE = 0
			return

		# Happy path: all records transferred.
		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		self.storeInterfaceFieldByName("BUSY",
			make_AwlMemoryObject_fromScalar(0, 1))
		self.storeInterfaceFieldByName("LENTHDR",
			make_AwlMemoryObject_fromScalar(lenthdr & 0xFFFF, 16))
		self.storeInterfaceFieldByName("N_DR",
			make_AwlMemoryObject_fromScalar(n_dr & 0xFFFF, 16))
		s.BIE = 1
