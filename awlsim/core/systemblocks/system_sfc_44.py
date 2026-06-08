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

# SFC 44 REPL_VAL — replace the faulting value on I/O access error.
#
# Valid only inside OB 122 (I/O access error OB). The SFC writes VAL into
# ACCU 1 so the interrupted instruction, upon resuming, sees VAL in place of
# the real (unreadable) peripheral value.
#
# Outside OB 122, SFC 44 returns RET_VAL = 0x8080 (not called from within
# OB 122) and sets BIE = 0 — matching the Siemens error catalog for this SFC.

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.systemblocks.error_codes import *
from awlsim.core.blockinterface import *
from awlsim.core.memory import * #+cimport


class SFC44(SFC): #+cdef
	name = (44, "REPL_VAL", "replace I/O access error value")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="VAL", dataType="DWORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
		),
	}

	def run(self): #+cpdef
#@cy		cdef S7CPU cpu
#@cy		cdef S7StatusWord s
#@cy		cdef uint32_t val

		cpu = self.cpu
		s = cpu.statusWord

		# Read the replacement value (DWORD = 32 bits).
		val = AwlMemoryObject_asScalar(
			self.fetchInterfaceFieldByName("VAL")) & 0xFFFFFFFF

		# SFC 44 is only valid inside OB 122. Outside, Siemens reports
		# error 0x8080 ("not called from OB 122").
		ic = getattr(cpu, "intCtrl", None)
		in_ob122 = False
		if ic is not None:
			in_ob122 = (ic.current_ob_number == 122)

		if not in_ob122:
			self.storeInterfaceFieldByName("RET_VAL",
				make_AwlMemoryObject_fromScalar(0x8080, 16))
			s.BIE = 0
			return

		# Inside OB 122: write VAL into ACCU 1 so the interrupted
		# instruction, on resume, sees the replacement value instead of
		# the faulting peripheral read. QuackS7 does not yet dispatch
		# OB 122 on actual I/O faults (Phase 3+), but when it does, the
		# SavedCpuContext restore path on return from OB 122 picks up
		# ACCU 1 from the suspended context — and that suspended value
		# is what the instruction loop uses. To override it, we patch
		# the top-of-stack saved context's accu1_value rather than the
		# live ACCU 1 (which belongs to OB 122 itself).
		saved = ic.saved_contexts
		if saved:
			saved[-1].accu1_value = val
		else:
			# Defensive: if somehow we're in OB 122 with no saved
			# context, just write the live ACCU 1 — callers reading
			# ACCU 1 after SFC 44 will see VAL.
			cpu.accu1.set(val)

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
