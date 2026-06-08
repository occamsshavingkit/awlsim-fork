# -*- coding: utf-8 -*-
#
# AWL simulator - SFB 14 "GET"
#
# Read data from a remote CPU via S7 communication.
#
# QuackS7 implementation: uses S7Client for inter-CPU I/O.
# The connection manager is attached to the CPU at startup as
# cpu._quacks7_conn_mgr by the QuackS7 loader.
#
# Interface (simplified for QuackS7 emulation):
#   IN:   REQ (BOOL)    - rising edge triggers read
#         ID  (WORD)    - connection ID (maps to remote endpoint)
#         ADDR_DB (INT) - remote DB number (0 for non-DB areas)
#         ADDR_AREA (BYTE) - remote area code (0x81=I, 0x82=Q, 0x83=M, 0x84=DB)
#         ADDR_START (DWORD) - remote byte offset
#         ADDR_LEN (INT) - number of bytes to read
#   OUT:  NDR (BOOL)    - new data received (one-shot)
#         ERROR (BOOL)  - error occurred
#         STATUS (DWORD)- status/error code
#   INOUT: RD_1 (DWORD) - local destination DB number (high word) + byte offset (low word)
#   STAT:  REQ_OLD (BOOL) - previous REQ for edge detection
#          BUSY (BOOL)   - request in progress
#

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.datatypehelpers import * #+cimport
from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.blockinterface import *
from awlsim.core.datatypes import *


# Status codes for GET/PUT
_STATUS_OK       = 0x00000000
_STATUS_BUSY     = 0x00007001  # Communication busy
_STATUS_NO_CONN  = 0x80C40001  # Connection not configured
_STATUS_COMM_ERR = 0x80C40002  # Communication error
_STATUS_NO_MGR   = 0x80C40003  # Connection manager not available


class SFB14(SFB): #+cdef
	name = (14, "GET", "Read data from remote CPU")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="REQ", dataType="BOOL"),
			BlockInterfaceField(name="ID", dataType="WORD"),
			BlockInterfaceField(name="ADDR_DB", dataType="INT"),
			BlockInterfaceField(name="ADDR_AREA", dataType="BYTE"),
			BlockInterfaceField(name="ADDR_START", dataType="DWORD"),
			BlockInterfaceField(name="ADDR_LEN", dataType="INT"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="NDR", dataType="BOOL"),
			BlockInterfaceField(name="ERROR", dataType="BOOL"),
			BlockInterfaceField(name="STATUS", dataType="DWORD"),
		),
		BlockInterfaceField.FTYPE_INOUT	: (
			BlockInterfaceField(name="RD_1", dataType="DWORD"),
		),
		BlockInterfaceField.FTYPE_STAT	: (
			BlockInterfaceField(name="REQ_OLD", dataType="BOOL"),
			BlockInterfaceField(name="BUSY", dataType="BOOL"),
		),
	}

	def run(self): #+cpdef
#@cy		cdef S7StatusWord s

		s = self.cpu.statusWord

		# Fetch inputs
		REQ = AwlMemoryObject_asScalar(self.fetchInterfaceFieldByName("REQ"))
		REQ_OLD = AwlMemoryObject_asScalar(self.fetchInterfaceFieldByName("REQ_OLD"))

		# Save current REQ for next edge detection
		self.storeInterfaceFieldByName("REQ_OLD",
			make_AwlMemoryObject_fromScalar(REQ, 1))

		# Detect rising edge
		req_edge = REQ & (REQ_OLD ^ 1) & 1

		if not req_edge:
			# No new request — clear one-shot outputs
			self.storeInterfaceFieldByName("NDR",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_OK, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 1
			return

		# Rising edge on REQ — execute the read
		self.storeInterfaceFieldByName("BUSY",
			make_AwlMemoryObject_fromScalar(1, 1))

		# Get connection manager (lazy import from quacks7 layer)
		conn_mgr = getattr(self.cpu, "_quacks7_conn_mgr", None)
		if conn_mgr is None:
			self.storeInterfaceFieldByName("NDR",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(1, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_NO_MGR, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		# Fetch address parameters
		conn_id = AwlMemoryObject_asScalar(self.fetchInterfaceFieldByName("ID"))
		addr_db = wordToSignedPyInt(AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("ADDR_DB")))
		addr_area = AwlMemoryObject_asScalar(self.fetchInterfaceFieldByName("ADDR_AREA"))
		addr_start = AwlMemoryObject_asScalar(self.fetchInterfaceFieldByName("ADDR_START"))
		addr_len = wordToSignedPyInt(AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("ADDR_LEN")))

		# Fetch local destination spec from RD_1
		rd_1 = AwlMemoryObject_asScalar(self.fetchInterfaceFieldByName("RD_1"))
		local_db = (rd_1 >> 16) & 0xFFFF
		local_offset = rd_1 & 0xFFFF

		# Look up connection
		conn = conn_mgr.get_connection(conn_id)
		if conn is None:
			self.storeInterfaceFieldByName("NDR",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(1, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_NO_CONN, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		# Execute the read via S7 communication
		try:
			# transport_size=TS_BYTE(2), length=addr_len, db=addr_db,
			# area=addr_area, byte_offset=addr_start, bit_offset=0
			results = conn.read_var([
				(0x02, addr_len, addr_db, addr_area, addr_start, 0),
			])
		except Exception:
			self.storeInterfaceFieldByName("NDR",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(1, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_COMM_ERR, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		if not results or results[0] is None:
			self.storeInterfaceFieldByName("NDR",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(1, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_COMM_ERR, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		# Write received data into local CPU memory
		data = results[0]
		try:
			_write_local_data(self.cpu, local_db, local_offset, data)
		except Exception:
			self.storeInterfaceFieldByName("NDR",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(1, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_COMM_ERR, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		# Success
		self.storeInterfaceFieldByName("NDR",
			make_AwlMemoryObject_fromScalar(1, 1))
		self.storeInterfaceFieldByName("ERROR",
			make_AwlMemoryObject_fromScalar(0, 1))
		self.storeInterfaceFieldByName("STATUS",
			make_AwlMemoryObject_fromScalar(_STATUS_OK, 32))
		self.storeInterfaceFieldByName("BUSY",
			make_AwlMemoryObject_fromScalar(0, 1))
		s.BIE = 1


def _write_local_data(cpu, db_number, byte_offset, data):
	"""Write bytes into local CPU memory.

	If db_number > 0, write into the specified DB.
	If db_number == 0, write into the flags (M) area.
	"""
	if db_number > 0:
		# Write to DB
		db = cpu.dbs.get(db_number)
		if db is None:
			raise ValueError("DB %d not loaded" % db_number)
		struct_instance = db.structInstance
		buf = struct_instance.memory.getDataBytes()
		buf[byte_offset:byte_offset + len(data)] = data
	else:
		# Write to flags area
		flags = cpu.flags
		buf = flags.getDataBytes()
		buf[byte_offset:byte_offset + len(data)] = data


def _read_local_data(cpu, db_number, byte_offset, length):
	"""Read bytes from local CPU memory.

	If db_number > 0, read from the specified DB.
	If db_number == 0, read from the flags (M) area.
	"""
	if db_number > 0:
		db = cpu.dbs.get(db_number)
		if db is None:
			raise ValueError("DB %d not loaded" % db_number)
		struct_instance = db.structInstance
		buf = struct_instance.memory.getDataBytes()
		return bytes(buf[byte_offset:byte_offset + length])
	else:
		flags = cpu.flags
		buf = flags.getDataBytes()
		return bytes(buf[byte_offset:byte_offset + length])
