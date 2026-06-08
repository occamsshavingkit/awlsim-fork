# -*- coding: utf-8 -*-
#
# AWL simulator - SFCs
#
# Copyright 2012-2017 Michael Buesch <m@bues.ch>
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

from awlsim.core.systemblocks.system_sfc_m4 import * #+cimport
from awlsim.core.systemblocks.system_sfc_m3 import * #+cimport
from awlsim.core.systemblocks.system_sfc_m2 import * #+cimport
from awlsim.core.systemblocks.system_sfc_m1 import * #+cimport
from awlsim.core.systemblocks.system_sfc_0 import * #+cimport
from awlsim.core.systemblocks.system_sfc_1 import * #+cimport
from awlsim.core.systemblocks.system_sfc_4 import * #+cimport
from awlsim.core.systemblocks.system_sfc_6 import * #+cimport
from awlsim.core.systemblocks.system_sfc_13 import * #+cimport
from awlsim.core.systemblocks.system_sfc_14 import * #+cimport
from awlsim.core.systemblocks.system_sfc_15 import * #+cimport
from awlsim.core.systemblocks.system_sfc_20 import * #+cimport
from awlsim.core.systemblocks.system_sfc_21 import * #+cimport
from awlsim.core.systemblocks.system_sfc_22 import * #+cimport
from awlsim.core.systemblocks.system_sfc_23 import * #+cimport
from awlsim.core.systemblocks.system_sfc_24 import * #+cimport
from awlsim.core.systemblocks.system_sfc_28 import * #+cimport
from awlsim.core.systemblocks.system_sfc_29 import * #+cimport
from awlsim.core.systemblocks.system_sfc_30 import * #+cimport
from awlsim.core.systemblocks.system_sfc_31 import * #+cimport
from awlsim.core.systemblocks.system_sfc_32 import * #+cimport
from awlsim.core.systemblocks.system_sfc_33 import * #+cimport
from awlsim.core.systemblocks.system_sfc_34 import * #+cimport
from awlsim.core.systemblocks.system_sfc_36 import * #+cimport
from awlsim.core.systemblocks.system_sfc_37 import * #+cimport
from awlsim.core.systemblocks.system_sfc_38 import * #+cimport
from awlsim.core.systemblocks.system_sfc_39 import * #+cimport
from awlsim.core.systemblocks.system_sfc_40 import * #+cimport
from awlsim.core.systemblocks.system_sfc_41 import * #+cimport
from awlsim.core.systemblocks.system_sfc_42 import * #+cimport
from awlsim.core.systemblocks.system_sfc_43 import * #+cimport
from awlsim.core.systemblocks.system_sfc_44 import * #+cimport
from awlsim.core.systemblocks.system_sfc_46 import * #+cimport
from awlsim.core.systemblocks.system_sfc_47 import * #+cimport
from awlsim.core.systemblocks.system_sfc_51 import * #+cimport
from awlsim.core.systemblocks.system_sfc_52 import * #+cimport
from awlsim.core.systemblocks.system_sfc_64 import * #+cimport
from awlsim.core.systemblocks.system_sfc_81 import * #+cimport
from awlsim.core.systemblocks.system_sfc_90 import * #+cimport

__all__ = [
	"_SFC_table",
]

_SFC_table = { #+cdef-dict
	-4	: SFCm4,	# __CLKRST
	-3	: SFCm3,	# __SHUTDOWN
	-2	: SFCm2,	# __REBOOT
	-1	: SFCm1,	# __SFC_NOP

	0	: SFC0,		# SET_CLK
	1	: SFC1,		# READ_CLK
	4	: SFC4,		# READ_RTM
	6	: SFC6,		# RD_SINFO
	13	: SFC13,	# DPNRM_DG (Tier 4 DP — read slave diag)
	14	: SFC14,	# DPRD_DAT (Tier 4 DP — read consistent input data)
	15	: SFC15,	# DPWR_DAT (Tier 4 DP — write consistent output data)
	20	: SFC20,	# BLKMOV
	21	: SFC21,	# FILL
	22	: SFC22,	# CREAT_DB
	23	: SFC23,	# DEL_DB
	24	: SFC24,	# TEST_DB
	28	: SFC28,	# SET_TINT
	29	: SFC29,	# CAN_TINT
	30	: SFC30,	# ACT_TINT
	31	: SFC31,	# QRY_TINT
	32	: SFC32,	# SRT_DINT
	33	: SFC33,	# CAN_DINT
	34	: SFC34,	# QRY_DINT
	36	: SFC36,	# MSK_FLT
	37	: SFC37,	# DMSK_FLT
	38	: SFC38,	# READ_ERR
	39	: SFC39,	# DIS_IRT
	40	: SFC40,	# EN_IRT
	41	: SFC41,	# DIS_AIRT
	42	: SFC42,	# EN_AIRT
	43	: SFC43,	# RE_TRIGR
	44	: SFC44,	# REPL_VAL
	46	: SFC46,	# STP
	47	: SFC47,	# WAIT
	51	: SFC51,	# RDSYSST
	52	: SFC52,	# WR_USMSG
	64	: SFC64,	# TIME_TCK
	81	: SFC81,	# UBLKMOV
	90	: SFC90,	# H_CTRL (QuackS7 H-CPU degraded stub — CONTRACT-0011)
}
