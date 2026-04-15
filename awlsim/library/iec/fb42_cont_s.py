# -*- coding: utf-8 -*-
#
# AWL simulator - IEC library - FB 42 "CONT_S"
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


class Lib__IEC__FB42_CONT_S(AwlLibFB):
	"""FB 42 CONT_S — step controller for motorized valves (stub).

	Phase 4 acceptance criteria cover FB 41 only; this block is
	provided as a registerable stub so a project that CALLs "CONT_S"
	parses and loads. The stub clears both outputs and holds.
	"""

	libraryName	= "IEC"
	staticIndex	= 42
	symbolName	= "CONT_S"
	description	= "Step PID controller for motorized valves (stub)"

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			VerboseBlockIntfField(name="COM_RST", dataType="BOOL",
					      desc="Complete restart"),
			VerboseBlockIntfField(name="LMNR_HS", dataType="BOOL",
					      desc="Upper limit signal from actuator"),
			VerboseBlockIntfField(name="LMNR_LS", dataType="BOOL",
					      desc="Lower limit signal from actuator"),
			VerboseBlockIntfField(name="LMNS_ON", dataType="BOOL",
					      desc="Manual step mode enable"),
			VerboseBlockIntfField(name="LMNUP", dataType="BOOL",
					      desc="Manual step up"),
			VerboseBlockIntfField(name="LMNDN", dataType="BOOL",
					      desc="Manual step down"),
			VerboseBlockIntfField(name="PVPER_ON", dataType="BOOL",
					      desc="PV from peripheral"),
			VerboseBlockIntfField(name="I_SEL", dataType="BOOL",
					      desc="Enable I action"),
			VerboseBlockIntfField(name="CYCLE", dataType="TIME",
					      desc="Sample time"),
			VerboseBlockIntfField(name="SP_INT", dataType="REAL",
					      desc="Setpoint"),
			VerboseBlockIntfField(name="PV_IN", dataType="REAL",
					      desc="PV floating input"),
			VerboseBlockIntfField(name="PV_PER", dataType="WORD",
					      desc="PV peripheral input"),
			VerboseBlockIntfField(name="GAIN", dataType="REAL",
					      desc="Proportional gain"),
			VerboseBlockIntfField(name="TI", dataType="TIME",
					      desc="Integral time"),
			VerboseBlockIntfField(name="DEADB_W", dataType="REAL",
					      desc="Deadband width"),
			VerboseBlockIntfField(name="PV_FAC", dataType="REAL",
					      desc="PV scaling factor"),
			VerboseBlockIntfField(name="PV_OFF", dataType="REAL",
					      desc="PV scaling offset"),
			VerboseBlockIntfField(name="PULSE_TM", dataType="TIME",
					      desc="Minimum pulse time"),
			VerboseBlockIntfField(name="BREAK_TM", dataType="TIME",
					      desc="Minimum break time"),
			VerboseBlockIntfField(name="MTR_TM", dataType="TIME",
					      desc="Motor runtime"),
			VerboseBlockIntfField(name="DISV", dataType="REAL",
					      desc="Disturbance variable"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			VerboseBlockIntfField(name="QLMNUP", dataType="BOOL",
					      desc="Valve up command"),
			VerboseBlockIntfField(name="QLMNDN", dataType="BOOL",
					      desc="Valve down command"),
			VerboseBlockIntfField(name="PV", dataType="REAL",
					      desc="Scaled PV"),
			VerboseBlockIntfField(name="ER", dataType="REAL",
					      desc="Control error"),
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

	# Stub: keep outputs safe (both valve commands off) and pass PV
	# through the scaling equation so downstream code sees a plausible
	# signal. Full CONT_S is deferred.
	awlCode = """
	L	#PV_IN
	L	#PV_FAC
	*R
	L	#PV_OFF
	+R
	T	#PV

	L	#SP_INT
	L	#PV
	-R
	T	#ER

	CLR
	=	#QLMNUP
	=	#QLMNDN

	SET
	SAVE
	BE
"""

AwlLib.registerEntry(Lib__IEC__FB42_CONT_S)
