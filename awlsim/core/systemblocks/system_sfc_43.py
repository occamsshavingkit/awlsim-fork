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

# SFC 43 RE_TRIGR — re-trigger the cycle-time watchdog. Per SFC_e ch 4.1.
# Real CPUs restrict this to OB 1 and blocks called from OB 1. awlsim's
# cycle-time monitor uses cpu.cycleStartTime; reassigning it to cpu.now
# has the effect of resetting the watchdog. No parameters, no return.

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.exceptions import *
from awlsim.common.util import *

from awlsim.core.systemblocks.systemblocks import * #+cimport
from awlsim.core.blockinterface import *


class SFC43(SFC): #+cdef
	name = (43, "RE_TRIGR", "re-trigger cycle time monitoring")

	# No parameters per SFC_e chapter 4.1.
	interfaceFields = {}

	def run(self): #+cpdef
		cpu = self.cpu
		cpu.updateTimestamp()
		cpu.cycleStartTime = cpu.now
		cpu.statusWord.BIE = 1
