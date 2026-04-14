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


# --- SSL catalog (MVP) ---------------------------------------------------
#
# This is the minimum viable catalog for QuackS7 Phase 1. It is *not* a full
# SIMATIC SSL implementation; only the partial lists listed below are wired.
# Any other (SSL_ID, INDEX) combination returns 0x8082 / 0x8083.
#
# Format per entry: ``(lenthdr_bytes, list_of_record_bytes)``.
# LENTHDR is the length of one data record in bytes.
# N_DR is ``len(list_of_record_bytes)``.


def _pad_string(text, total_bytes):
	"""Encode ``text`` as ASCII and right-pad with 0x00 up to total_bytes.
	Truncates if longer.
	"""
	b = text.encode("ascii", "replace")[:total_bytes]
	return b + (b"\x00" * (total_bytes - len(b)))


def _ssl_0011_record(index):
	"""Build an SSL-ID 0x0011 (Module Identification) data record.
	Record layout (28 bytes):
	  - Index (1 word)
	  - MlFB  (20 bytes) = order number
	  - BGTyp (1 word)   = reserved
	  - Ausbg1 (1 word)  = module or HW/FW version
	  - Ausbg2 (1 word)  = reserved or remaining version digits
	"""
	if index == 0x0001:
		mlfb = _pad_string("6ES7 QuackS7-CPU-0AB0", 20)
		ausbg1 = 0x0100  # Placeholder module version.
		ausbg2 = 0x0000
	elif index == 0x0006:
		mlfb = _pad_string("6ES7 QuackS7-CPU-0AB0", 20)
		# "V" + first version digit.
		ausbg1 = (ord('V') << 8) | 0x01
		ausbg2 = 0x0000  # Remaining version digits.
	elif index == 0x0007:
		# Firmware: MlFB reserved (zero filled).
		mlfb = b"\x00" * 20
		ausbg1 = (ord('V') << 8) | 0x01
		ausbg2 = 0x0000
	else:
		return None
	rec = bytearray(28)
	WordPacker.toBytes(rec, 16, 0, index & 0xFFFF)
	rec[2:22] = mlfb
	WordPacker.toBytes(rec, 16, 22, 0x0000)  # BGTyp reserved.
	WordPacker.toBytes(rec, 16, 24, ausbg1 & 0xFFFF)
	WordPacker.toBytes(rec, 16, 26, ausbg2 & 0xFFFF)
	return bytes(rec)


def _ssl_001C_record(index):
	"""Build an SSL-ID 0x001C (Component Identification) data record.
	Record layout (34 bytes): index (1 word) + payload (16 words).
	"""
	rec = bytearray(34)
	WordPacker.toBytes(rec, 16, 0, index & 0xFFFF)
	if index == 0x0001:
		# Name of PLC (24 chars max -> 12 words).
		rec[2:2 + 24] = _pad_string("QuackS7 PLC", 24)
	elif index == 0x0002:
		# Name of module (24 chars max).
		rec[2:2 + 24] = _pad_string("QuackS7 CPU", 24)
	elif index == 0x0003:
		# Plant identification (32 chars max -> 16 words).
		rec[2:2 + 32] = _pad_string("QuackS7 plant", 32)
	elif index == 0x0004:
		# Copyright (13 words = 26 chars), then 3 reserved words.
		rec[2:2 + 26] = _pad_string("Original Siemens Equipment", 26)
	elif index == 0x0005:
		# Serial number (24 chars max).
		rec[2:2 + 24] = _pad_string("QS7-0000000001", 24)
	elif index == 0x0007:
		# Module type name (32 chars max -> 16 words).
		rec[2:2 + 32] = _pad_string("QuackS7 CPU", 32)
	else:
		return None
	return bytes(rec)


def _ssl_0024_record(index):
	"""Operating mode state (QuackS7-specific placeholder SSL).
	Returns a 4-byte record with the current operating mode in the low byte.
	0x08 = RUN.
	NOTE: SSL-ID 0x0024 is not a canonical Siemens SSL; it is a simulator
	convention for the MVP. Replace with proper 0x0124 / 0x0424 handling
	once the real operating-mode catalog is wired.
	"""
	if index != 0x0000:
		return None
	rec = bytearray(4)
	WordPacker.toBytes(rec, 16, 0, index & 0xFFFF)
	WordPacker.toBytes(rec, 16, 2, 0x0008)  # RUN.
	return bytes(rec)


def _ssl_0132_record(index):
	"""Communication status data (partial)."""
	if index != 0x0005:
		return None
	# 40 bytes = 20 words. Index + Erw + Send + Moeg + 16 reserved words.
	rec = bytearray(40)
	WordPacker.toBytes(rec, 16, 0, 0x0005)       # Index.
	WordPacker.toBytes(rec, 16, 2, 0x0000)       # Erw (extended functions: no).
	WordPacker.toBytes(rec, 16, 4, 0x0000)       # Send (auto send: no).
	# Moeg = 0 -> sending not possible (no stations logged on).
	WordPacker.toBytes(rec, 16, 6, 0x0000)
	# Bytes 8..39 reserved, stay zero.
	return bytes(rec)


# --- Catalog dispatch ----------------------------------------------------
#
# Map SSL_ID -> (lenthdr, index_builder). ``index_builder(index)`` returns
# either the record bytes or ``None`` if INDEX is not supported for that
# SSL_ID (caller returns 0x8083).

_SSL_CATALOG = {
	0x0011: (28, _ssl_0011_record),
	0x001C: (34, _ssl_001C_record),
	0x0024: (4,  _ssl_0024_record),
	0x0132: (40, _ssl_0132_record),
}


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

		# Look up the SSL_ID.
		if ssl_id not in _SSL_CATALOG:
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

		lenthdr, builder = _SSL_CATALOG[ssl_id]
		record = builder(index)
		if record is None:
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

		# Happy path: one record transferred.
		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		self.storeInterfaceFieldByName("BUSY",
			make_AwlMemoryObject_fromScalar(0, 1))
		self.storeInterfaceFieldByName("LENTHDR",
			make_AwlMemoryObject_fromScalar(lenthdr & 0xFFFF, 16))
		self.storeInterfaceFieldByName("N_DR",
			make_AwlMemoryObject_fromScalar(1, 16))
		s.BIE = 1
