# -*- coding: utf-8 -*-
#
# AWL simulator - IEC library - FC 105 "SCALE"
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


class Lib__IEC__FC105_SCALE(AwlLibFC):
	libraryName	= "IEC"
	staticIndex	= 105
	symbolName	= "SCALE"
	description	= "Scale raw PIW value to engineering units"

	# FC 105 SCALE: OUT = ((IN - K1) * (HI_LIM - LO_LIM)) / (K2 - K1) + LO_LIM
	# where for BIPOLAR=FALSE (unipolar): K1=0,      K2=27648
	#       for BIPOLAR=TRUE  (bipolar):  K1=-27648, K2=27648
	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			VerboseBlockIntfField(name="IN", dataType="INT",
					      desc="Raw input value (0..27648 or -27648..27648)"),
			VerboseBlockIntfField(name="HI_LIM", dataType="REAL",
					      desc="High limit of engineering range"),
			VerboseBlockIntfField(name="LO_LIM", dataType="REAL",
					      desc="Low limit of engineering range"),
			VerboseBlockIntfField(name="BIPOLAR", dataType="BOOL",
					      desc="TRUE = bipolar (-27648..27648); FALSE = unipolar"),
		),
		BlockInterfaceField.FTYPE_OUT	: (
			VerboseBlockIntfField(name="RET_VAL", dataType="WORD",
					      desc="Error code (0 = OK, W#16#0008 = out of range)"),
			VerboseBlockIntfField(name="OUT", dataType="REAL",
					      desc="Scaled engineering value"),
		),
		BlockInterfaceField.FTYPE_TEMP	: (
			VerboseBlockIntfField(name="IN_REAL", dataType="REAL",
					      desc="IN converted to REAL"),
			VerboseBlockIntfField(name="K1", dataType="REAL",
					      desc="Low raw-range constant"),
			VerboseBlockIntfField(name="K2", dataType="REAL",
					      desc="High raw-range constant"),
			VerboseBlockIntfField(name="NUM", dataType="REAL",
					      desc="Numerator"),
			VerboseBlockIntfField(name="SPAN", dataType="REAL",
					      desc="HI_LIM - LO_LIM"),
			VerboseBlockIntfField(name="KSPAN", dataType="REAL",
					      desc="K2 - K1"),
		),
	}

	awlCodeCopyright = "Copyright (c) 2026 QuackS7 contributors"
	awlCodeLicense = "BSD-2-clause"
	awlCodeIsStandard = True
	awlCodeVersion = "0.1"

	# Algorithm:
	#   K1 = 0      if BIPOLAR=FALSE, -27648 if BIPOLAR=TRUE
	#   K2 = 27648 (both modes)
	#   OUT = ((IN - K1) * (HI_LIM - LO_LIM)) / (K2 - K1) + LO_LIM
	awlCode = """
	// Convert IN to REAL.
	L	#IN
	ITD			// INT -> DINT
	DTR			// DINT -> REAL
	T	#IN_REAL

	// K2 = 27648.0
	L	2.764800e+004
	T	#K2

	// K1 = 0.0 (unipolar) or -27648.0 (bipolar)
	U	#BIPOLAR
	SPB	BIPL
	L	0.000000e+000
	SPA	KSET
BIPL:	L	-2.764800e+004
KSET:	T	#K1

	// NUM = IN_REAL - K1
	L	#IN_REAL
	L	#K1
	-R
	T	#NUM

	// SPAN = HI_LIM - LO_LIM
	L	#HI_LIM
	L	#LO_LIM
	-R
	T	#SPAN

	// KSPAN = K2 - K1
	L	#K2
	L	#K1
	-R
	T	#KSPAN

	// OUT = NUM * SPAN / KSPAN + LO_LIM
	L	#NUM
	L	#SPAN
	*R
	L	#KSPAN
	/R
	L	#LO_LIM
	+R
	T	#OUT

	// RET_VAL = 0 (no error reporting for now)
	L	W#16#0
	T	#RET_VAL

	SET
	SAVE
	BE
"""

AwlLib.registerEntry(Lib__IEC__FC105_SCALE)
