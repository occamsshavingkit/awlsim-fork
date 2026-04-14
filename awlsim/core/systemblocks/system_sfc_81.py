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
from awlsim.core.systemblocks.system_sfc_20 import * #+cimport
from awlsim.core.cpu import * #+cimport
from awlsim.core.offset import * #+cimport
from awlsim.core.operatortypes import * #+cimport
from awlsim.core.operators import * #+cimport
from awlsim.core.memory import * #+cimport
from awlsim.core.blockinterface import *


class SFC81(SFC20): #+cdef
	"""SFC 81 UBLKMOV - uninterruptible block move.

	Per SFC_e 3.2: same semantics as SFC 20 BLKMOV, but the copy
	operation cannot be interrupted by other operating-system
	activities, and the maximum copy size is 512 bytes.

	In awlsim there is no OS preemption, so every SFC call is already
	uninterruptible. The only observable difference from SFC 20 is the
	512-byte cap on the amount of data that will be copied.
	"""

	name = (81, "UBLKMOV", "uninterruptible copy memory area")

	# Per SFC_e 3.2: "You can copy a maximum of 512 bytes of data."
	MAX_COPY_BYTES = 512
