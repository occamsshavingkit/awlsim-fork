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

# SFC 90 H_CTRL — H-CPU control.
#
# QuackS7 does not implement the S7-400H sync protocol. H-CPU programs load
# in single-CPU degraded mode per CONTRACT-0011. H_CTRL therefore always
# reports success-as-master: RET_VAL = 0, BIE = 1, regardless of MODE.
#
# Real Siemens semantics (S7-400H): MODE selects a control operation over
# the H-sync state machine (master/reserve transitions, link tests, etc.).
# Without redundancy hardware those operations are no-ops, so the stub
# simply acknowledges every call.

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.blockinterface import *
from awlsim.core.datatypes import *


class SFC90(SFC): #+cdef
	name = (90, "H_CTRL", "H-CPU control (QuackS7 degraded stub)")

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			BlockInterfaceField(name="MODE", dataType="BYTE"),
			BlockInterfaceField(name="SUBMODE", dataType="WORD"),
			BlockInterfaceField(name="INPUT", dataType="WORD"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			BlockInterfaceField(name="RET_VAL", dataType="INT"),
		),
	}

	def run(self): #+cpdef
#@cy		cdef S7StatusWord s

		s = self.cpu.statusWord

		self.storeInterfaceFieldByName("RET_VAL",
			make_AwlMemoryObject_fromScalar(0, 16))
		s.BIE = 1
