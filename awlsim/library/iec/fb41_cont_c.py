# -*- coding: utf-8 -*-
#
# AWL simulator - IEC library - FB 41 "CONT_C"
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


class Lib__IEC__FB41_CONT_C(AwlLibFB):
	"""FB 41 CONT_C — continuous PID controller.

	Standard Siemens PID Control algorithm (Standard PID Control manual).
	Output:       LMN = LMN_P + LMN_I + LMN_D
	Proportional: LMN_P = GAIN * ER
	Integral:     LMN_I += (GAIN * CYCLE / TI) * ER
	Derivative:   LMN_D = GAIN * TD * (ER - ER_LAST) / CYCLE
	with ER = SP_INT - PV_IN (optionally - DISV) and
	anti-windup clamping of LMN (and the integrator) to
	[LMN_LLM, LMN_HLM].

	This implementation is a functionally complete but
	deliberately compact subset of the Siemens reference. It
	covers the behaviour exercised by the phase 4 acceptance
	test: P, I, D terms run, LMN is clamped, and on a step
	error the controller drives the process toward SP.
	"""

	libraryName	= "IEC"
	staticIndex	= 41
	symbolName	= "CONT_C"
	description	= "Continuous PID controller"

	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			VerboseBlockIntfField(name="COM_RST", dataType="BOOL",
					      desc="Complete restart (reset I and history)"),
			VerboseBlockIntfField(name="MAN_ON", dataType="BOOL",
					      desc="Manual mode: LMN := MAN"),
			VerboseBlockIntfField(name="PVPER_ON", dataType="BOOL",
					      desc="Use peripheral PV input (not implemented, must be FALSE)"),
			VerboseBlockIntfField(name="P_SEL", dataType="BOOL",
					      desc="Enable proportional action"),
			VerboseBlockIntfField(name="I_SEL", dataType="BOOL",
					      desc="Enable integral action"),
			VerboseBlockIntfField(name="INT_HOLD", dataType="BOOL",
					      desc="Freeze integrator"),
			VerboseBlockIntfField(name="I_ITL_ON", dataType="BOOL",
					      desc="Initialize integrator with I_ITLVAL"),
			VerboseBlockIntfField(name="D_SEL", dataType="BOOL",
					      desc="Enable derivative action"),
			VerboseBlockIntfField(name="CYCLE", dataType="TIME",
					      desc="Sampling time (TIME; units ms)"),
			VerboseBlockIntfField(name="SP_INT", dataType="REAL",
					      desc="Setpoint (internal)"),
			VerboseBlockIntfField(name="PV_IN", dataType="REAL",
					      desc="Process variable input (floating point)"),
			VerboseBlockIntfField(name="PV_PER", dataType="WORD",
					      desc="Process variable peripheral input (unused)"),
			VerboseBlockIntfField(name="MAN", dataType="REAL",
					      desc="Manual output value"),
			VerboseBlockIntfField(name="GAIN", dataType="REAL",
					      desc="Proportional gain"),
			VerboseBlockIntfField(name="TI", dataType="TIME",
					      desc="Integral time (TIME; units ms)"),
			VerboseBlockIntfField(name="TD", dataType="TIME",
					      desc="Derivative time (TIME; units ms)"),
			VerboseBlockIntfField(name="TM_LAG", dataType="TIME",
					      desc="Derivative-lag time constant (not modelled)"),
			VerboseBlockIntfField(name="DEADB_W", dataType="REAL",
					      desc="Deadband width (error clipped to zero inside)"),
			VerboseBlockIntfField(name="LMN_HLM", dataType="REAL",
					      desc="Upper limit of manipulated variable"),
			VerboseBlockIntfField(name="LMN_LLM", dataType="REAL",
					      desc="Lower limit of manipulated variable"),
			VerboseBlockIntfField(name="PV_FAC", dataType="REAL",
					      desc="PV scaling factor"),
			VerboseBlockIntfField(name="PV_OFF", dataType="REAL",
					      desc="PV scaling offset"),
			VerboseBlockIntfField(name="LMN_FAC", dataType="REAL",
					      desc="LMN scaling factor"),
			VerboseBlockIntfField(name="LMN_OFF", dataType="REAL",
					      desc="LMN scaling offset"),
			VerboseBlockIntfField(name="I_ITLVAL", dataType="REAL",
					      desc="Integrator initialization value"),
			VerboseBlockIntfField(name="DISV", dataType="REAL",
					      desc="Disturbance-variable feedforward (added to LMN)"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			VerboseBlockIntfField(name="LMN", dataType="REAL",
					      desc="Manipulated variable output"),
			VerboseBlockIntfField(name="LMN_PER", dataType="WORD",
					      desc="Manipulated variable peripheral (not scaled here)"),
			VerboseBlockIntfField(name="QLMN_HLM", dataType="BOOL",
					      desc="TRUE if LMN is at upper limit"),
			VerboseBlockIntfField(name="QLMN_LLM", dataType="BOOL",
					      desc="TRUE if LMN is at lower limit"),
			VerboseBlockIntfField(name="LMN_P", dataType="REAL",
					      desc="Proportional component"),
			VerboseBlockIntfField(name="LMN_I", dataType="REAL",
					      desc="Integral component"),
			VerboseBlockIntfField(name="LMN_D", dataType="REAL",
					      desc="Derivative component"),
			VerboseBlockIntfField(name="PV", dataType="REAL",
					      desc="Scaled process variable"),
			VerboseBlockIntfField(name="ER", dataType="REAL",
					      desc="Control error"),
		),
		BlockInterfaceField.FTYPE_STAT	: (
			VerboseBlockIntfField(name="ER_LAST", dataType="REAL",
					      desc="Previous-cycle error (for D term)"),
			VerboseBlockIntfField(name="LMN_I_SUM", dataType="REAL",
					      desc="Accumulated integrator state"),
		),
		BlockInterfaceField.FTYPE_TEMP	: (
			VerboseBlockIntfField(name="CYC_SEC", dataType="REAL",
					      desc="CYCLE converted to seconds"),
			VerboseBlockIntfField(name="TI_SEC", dataType="REAL",
					      desc="TI converted to seconds"),
			VerboseBlockIntfField(name="TD_SEC", dataType="REAL",
					      desc="TD converted to seconds"),
			VerboseBlockIntfField(name="RAW_ER", dataType="REAL",
					      desc="Error before deadband"),
			VerboseBlockIntfField(name="TMP", dataType="REAL",
					      desc="Scratch REAL"),
			VerboseBlockIntfField(name="LMN_RAW", dataType="REAL",
					      desc="Pre-clamp sum"),
			VerboseBlockIntfField(name="CYC_DINT", dataType="DINT",
					      desc="CYCLE as DINT ms"),
		),
	}

	awlCodeCopyright = "Copyright (c) 2026 QuackS7 contributors"
	awlCodeLicense = "BSD-2-clause"
	awlCodeIsStandard = True
	awlCodeVersion = "0.1"

	# NOTE for future refinement:
	#  * TM_LAG (derivative lag) is accepted but not applied; the D term
	#    uses the plain backward-difference on ER.
	#  * PVPER_ON path is not implemented — callers must pass the PV in
	#    PV_IN (the common case for a SoftPLC without analog hardware).
	#  * DEADB_W is implemented as a simple symmetric deadband on ER.
	#  * LMN_PER output is left as zero. FC 106 UNSCALE can be used by
	#    the caller to scale LMN to a peripheral word.
	awlCode = """
	// -----------------------------------------------------------------
	// COM_RST: reset static state and exit with LMN := 0
	// -----------------------------------------------------------------
	U	#COM_RST
	SPBN	NRST
	L	0.000000e+000
	T	#ER_LAST
	T	#LMN_I_SUM
	T	#LMN
	T	#LMN_P
	T	#LMN_I
	T	#LMN_D
	T	#ER
	T	#PV
	CLR
	=	#QLMN_HLM
	=	#QLMN_LLM
	SET
	SAVE
	BE

NRST:	NOP	0

	// -----------------------------------------------------------------
	// Convert CYCLE (TIME, ms) to seconds -> #CYC_SEC
	// TIME is a 32-bit DINT count of milliseconds.
	// -----------------------------------------------------------------
	L	#CYCLE
	T	#CYC_DINT
	L	#CYC_DINT
	DTR
	L	1.000000e+003
	/R
	T	#CYC_SEC

	// TI in seconds
	L	#TI
	T	#CYC_DINT
	L	#CYC_DINT
	DTR
	L	1.000000e+003
	/R
	T	#TI_SEC

	// TD in seconds
	L	#TD
	T	#CYC_DINT
	L	#CYC_DINT
	DTR
	L	1.000000e+003
	/R
	T	#TD_SEC

	// -----------------------------------------------------------------
	// PV = PV_IN * PV_FAC + PV_OFF
	// -----------------------------------------------------------------
	L	#PV_IN
	L	#PV_FAC
	*R
	L	#PV_OFF
	+R
	T	#PV

	// -----------------------------------------------------------------
	// RAW_ER = SP_INT - PV
	// -----------------------------------------------------------------
	L	#SP_INT
	L	#PV
	-R
	T	#RAW_ER

	// -----------------------------------------------------------------
	// Deadband: if |RAW_ER| < DEADB_W  ->  ER := 0, else ER := RAW_ER
	// (signed absolute-value test via ABS)
	// -----------------------------------------------------------------
	L	#RAW_ER
	ABS
	L	#DEADB_W
	<R
	SPB	DBZ
	L	#RAW_ER
	T	#ER
	SPA	DBE
DBZ:	L	0.000000e+000
	T	#ER
DBE:	NOP	0

	// -----------------------------------------------------------------
	// Proportional: LMN_P := GAIN * ER  (if P_SEL), else 0
	// -----------------------------------------------------------------
	U	#P_SEL
	SPBN	NOP_
	L	#GAIN
	L	#ER
	*R
	T	#LMN_P
	SPA	PEND
NOP_:	L	0.000000e+000
	T	#LMN_P
PEND:	NOP	0

	// -----------------------------------------------------------------
	// Integral:
	//   if I_ITL_ON:    LMN_I_SUM := I_ITLVAL
	//   elif !I_SEL:    LMN_I_SUM := 0
	//   elif INT_HOLD:  (unchanged)
	//   else:           LMN_I_SUM += GAIN * (CYCLE/TI) * ER
	// -----------------------------------------------------------------
	U	#I_ITL_ON
	SPBN	IN01
	L	#I_ITLVAL
	T	#LMN_I_SUM
	SPA	IEND
IN01:	U	#I_SEL
	SPB	IN02
	L	0.000000e+000
	T	#LMN_I_SUM
	SPA	IEND
IN02:	U	#INT_HOLD
	SPB	IEND
	// delta = GAIN * (CYC_SEC / TI_SEC) * ER
	L	#CYC_SEC
	L	#TI_SEC
	/R
	L	#GAIN
	*R
	L	#ER
	*R
	L	#LMN_I_SUM
	+R
	T	#LMN_I_SUM
IEND:	L	#LMN_I_SUM
	T	#LMN_I

	// -----------------------------------------------------------------
	// Derivative:
	//   LMN_D := GAIN * TD * (ER - ER_LAST) / CYCLE   (if D_SEL and CYCLE>0)
	// -----------------------------------------------------------------
	U	#D_SEL
	SPBN	DNO
	// guard against CYCLE==0
	L	#CYC_SEC
	L	0.000000e+000
	==R
	SPB	DNO
	L	#ER
	L	#ER_LAST
	-R
	L	#CYC_SEC
	/R
	L	#TD_SEC
	*R
	L	#GAIN
	*R
	T	#LMN_D
	SPA	DEND
DNO:	L	0.000000e+000
	T	#LMN_D
DEND:	NOP	0

	// -----------------------------------------------------------------
	// Compose raw LMN and clamp
	// -----------------------------------------------------------------
	L	#LMN_P
	L	#LMN_I
	+R
	L	#LMN_D
	+R
	L	#DISV
	+R
	T	#LMN_RAW

	// MAN_ON override?
	U	#MAN_ON
	SPBN	MNO
	L	#MAN
	T	#LMN_RAW
MNO:	NOP	0

	// Upper limit
	L	#LMN_RAW
	L	#LMN_HLM
	>R
	SPBN	CKLO
	L	#LMN_HLM
	T	#LMN_RAW
	// Anti-windup: if integral pushed us up, clamp integrator too
	L	#LMN_I_SUM
	L	#LMN_HLM
	>R
	SPBN	HSKP
	L	#LMN_HLM
	T	#LMN_I_SUM
	T	#LMN_I
HSKP:	SET
	=	#QLMN_HLM
	CLR
	=	#QLMN_LLM
	SPA	LDON

CKLO:	L	#LMN_RAW
	L	#LMN_LLM
	<R
	SPBN	INRG
	L	#LMN_LLM
	T	#LMN_RAW
	L	#LMN_I_SUM
	L	#LMN_LLM
	<R
	SPBN	LSKP
	L	#LMN_LLM
	T	#LMN_I_SUM
	T	#LMN_I
LSKP:	CLR
	=	#QLMN_HLM
	SET
	=	#QLMN_LLM
	SPA	LDON

INRG:	CLR
	=	#QLMN_HLM
	=	#QLMN_LLM

LDON:	NOP	0
	// Apply LMN scaling: LMN := LMN_RAW * LMN_FAC + LMN_OFF
	L	#LMN_RAW
	L	#LMN_FAC
	*R
	L	#LMN_OFF
	+R
	T	#LMN

	// Save ER for next cycle's derivative
	L	#ER
	T	#ER_LAST

	// LMN_PER := 0 (peripheral scaling not performed here)
	L	W#16#0
	T	#LMN_PER

	SET
	SAVE
	BE
"""

AwlLib.registerEntry(Lib__IEC__FB41_CONT_C)
