# -*- coding: utf-8 -*-
#
# AWL simulator - SFB 15 "PUT"
#
# Write data to a remote CPU via S7 communication.
#
# QuackS7 implementation: uses S7Client for inter-CPU I/O.
# The connection manager is attached to the CPU at startup as
# cpu._quacks7_conn_mgr by the QuackS7 loader.
#
# Interface (simplified for QuackS7 emulation):
#   IN:   REQ (BOOL)    - rising edge triggers write
#         ID  (WORD)    - connection ID (maps to remote endpoint)
#         ADDR_DB (INT) - remote DB number (0 for non-DB areas)
#         ADDR_AREA (BYTE) - remote area code (0x81=I, 0x82=Q, 0x83=M, 0x84=DB)
#         ADDR_START (DWORD) - remote byte offset
#         ADDR_LEN (INT) - number of bytes to write
#   OUT:  DONE (BOOL)   - write completed (one-shot)
#         ERROR (BOOL)  - error occurred
#         STATUS (DWORD)- status/error code
#   INOUT: SD_1 (DWORD) - local source DB number (high word) + byte offset (low word)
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

from awlsim.core.systemblocks.system_sfb_14 import _read_local_data


# Status codes (shared with SFB 14)
_STATUS_OK       = 0x00000000
_STATUS_BUSY     = 0x00007001
_STATUS_NO_CONN  = 0x80C40001
_STATUS_COMM_ERR = 0x80C40002
_STATUS_NO_MGR   = 0x80C40003


class SFB15(SFB): #+cdef
	name = (15, "PUT", "Write data to remote CPU")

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
			BlockInterfaceField(name="DONE", dataType="BOOL"),
			BlockInterfaceField(name="ERROR", dataType="BOOL"),
			BlockInterfaceField(name="STATUS", dataType="DWORD"),
		),
		BlockInterfaceField.FTYPE_INOUT	: (
			BlockInterfaceField(name="SD_1", dataType="DWORD"),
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
			self.storeInterfaceFieldByName("DONE",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_OK, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 1
			return

		# Rising edge on REQ — execute the write
		self.storeInterfaceFieldByName("BUSY",
			make_AwlMemoryObject_fromScalar(1, 1))

		# Get connection manager
		conn_mgr = getattr(self.cpu, "_quacks7_conn_mgr", None)
		if conn_mgr is None:
			self.storeInterfaceFieldByName("DONE",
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

		# Fetch local source spec from SD_1
		sd_1 = AwlMemoryObject_asScalar(self.fetchInterfaceFieldByName("SD_1"))
		local_db = (sd_1 >> 16) & 0xFFFF
		local_offset = sd_1 & 0xFFFF

		# Look up connection
		conn = conn_mgr.get_connection(conn_id)
		if conn is None:
			self.storeInterfaceFieldByName("DONE",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(1, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_NO_CONN, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		# Read local data to send
		try:
			send_data = _read_local_data(self.cpu, local_db, local_offset, addr_len)
		except Exception:
			self.storeInterfaceFieldByName("DONE",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(1, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_COMM_ERR, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		# Execute the write via S7 communication
		try:
			rcs = conn.write_var([
				((0x02, addr_len, addr_db, addr_area, addr_start, 0),
				 send_data),
			])
		except Exception:
			self.storeInterfaceFieldByName("DONE",
				make_AwlMemoryObject_fromScalar(0, 1))
			self.storeInterfaceFieldByName("ERROR",
				make_AwlMemoryObject_fromScalar(1, 1))
			self.storeInterfaceFieldByName("STATUS",
				make_AwlMemoryObject_fromScalar(_STATUS_COMM_ERR, 32))
			self.storeInterfaceFieldByName("BUSY",
				make_AwlMemoryObject_fromScalar(0, 1))
			s.BIE = 0
			return

		# Check return code (0xFF = success)
		if not rcs or rcs[0] != 0xFF:
			self.storeInterfaceFieldByName("DONE",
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
		self.storeInterfaceFieldByName("DONE",
			make_AwlMemoryObject_fromScalar(1, 1))
		self.storeInterfaceFieldByName("ERROR",
			make_AwlMemoryObject_fromScalar(0, 1))
		self.storeInterfaceFieldByName("STATUS",
			make_AwlMemoryObject_fromScalar(_STATUS_OK, 32))
		self.storeInterfaceFieldByName("BUSY",
			make_AwlMemoryObject_fromScalar(0, 1))
		s.BIE = 1
