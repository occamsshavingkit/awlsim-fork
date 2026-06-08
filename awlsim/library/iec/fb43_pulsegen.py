# -*- coding: utf-8 -*-
#
# AWL simulator - IEC library - FB 43 "PULSEGEN"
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

from awlsim.library.libentry import *


class Lib__IEC__FB43_PULSEGEN(AwlLibFB):
	"""FB 43 PULSEGEN — pulse-width modulation (stub).

	Phase 4 acceptance criteria do not exercise PULSEGEN, so this is
	a registerable stub. The full algorithm (period-ratio PWM, 2- and
	3-point outputs, minimum pulse/break-time enforcement) can be
	filled in later without touching callers because the interface is
	stable.
	"""

	libraryName	= "IEC"
	staticIndex	= 43
	symbolName	= "PULSEGEN"
	description	= "Pulse-width modulation (stub)"

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			VerboseBlockIntfField(name="INV", dataType="REAL",
					      desc="Input value (-100..+100)"),
			VerboseBlockIntfField(name="PER_TM", dataType="TIME",
					      desc="PWM period"),
			VerboseBlockIntfField(name="P_B_TM", dataType="TIME",
					      desc="Minimum pulse/break time"),
			VerboseBlockIntfField(name="RATIOFAC", dataType="REAL",
					      desc="Ratio factor (asymmetry)"),
			VerboseBlockIntfField(name="STEP3_ON", dataType="BOOL",
					      desc="Three-step mode enable"),
			VerboseBlockIntfField(name="ST2BI_ON", dataType="BOOL",
					      desc="Two-step bipolar mode enable"),
			VerboseBlockIntfField(name="MAN_ON", dataType="BOOL",
					      desc="Manual mode enable"),
			VerboseBlockIntfField(name="POS_P_ON", dataType="BOOL",
					      desc="Manual POS pulse"),
			VerboseBlockIntfField(name="NEG_P_ON", dataType="BOOL",
					      desc="Manual NEG pulse"),
			VerboseBlockIntfField(name="SYN_ON", dataType="BOOL",
					      desc="Synchronization enable"),
			VerboseBlockIntfField(name="COM_RST", dataType="BOOL",
					      desc="Complete restart"),
			VerboseBlockIntfField(name="CYCLE", dataType="TIME",
					      desc="Sample time"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			VerboseBlockIntfField(name="QPOS_P", dataType="BOOL",
					      desc="Positive pulse output"),
			VerboseBlockIntfField(name="QNEG_P", dataType="BOOL",
					      desc="Negative pulse output"),
		),
		BlockInterfaceField.FTYPE_STAT	: (
			VerboseBlockIntfField(name="INTERNAL", dataType="REAL",
					      desc="Placeholder internal state"),
		),
		BlockInterfaceField.FTYPE_TEMP	: (
			VerboseBlockIntfField(name="TMP", dataType="REAL",
					      desc="Scratch"),
		),
	}

	awlCodeCopyright = "Copyright (c) 2026 QuackS7 contributors"
	awlCodeLicense = "BSD-2-clause"
	awlCodeIsStandard = True
	awlCodeVersion = "0.1"

	# Stub: both outputs off.
	awlCode = """
	CLR
	=	#QPOS_P
	=	#QNEG_P

	SET
	SAVE
	BE
"""

AwlLib.registerEntry(Lib__IEC__FB43_PULSEGEN)
