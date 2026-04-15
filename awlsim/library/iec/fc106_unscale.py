# -*- coding: utf-8 -*-
#
# AWL simulator - IEC library - FC 106 "UNSCALE"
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


class Lib__IEC__FC106_UNSCALE(AwlLibFC):
	libraryName	= "IEC"
	staticIndex	= 106
	symbolName	= "UNSCALE"
	description	= "Unscale engineering-units value back to raw range"

	# FC 106 UNSCALE is the inverse of FC 105:
	#   OUT = ((IN - LO_LIM) / (HI_LIM - LO_LIM)) * (K2 - K1) + K1
	# where K1/K2 depend on BIPOLAR as with SCALE.
	interfaceFields = {
		BlockInterfaceField.FTYPE_IN	: (
			VerboseBlockIntfField(name="IN", dataType="REAL",
					      desc="Engineering-units input value"),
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
			VerboseBlockIntfField(name="OUT", dataType="INT",
					      desc="Raw output value (0..27648 or -27648..27648)"),
		),
		BlockInterfaceField.FTYPE_TEMP	: (
			VerboseBlockIntfField(name="SCALED", dataType="REAL",
					      desc="Computed raw value as REAL before conversion to INT"),
			VerboseBlockIntfField(name="K1", dataType="REAL",
					      desc="Low raw-range constant"),
			VerboseBlockIntfField(name="K2", dataType="REAL",
					      desc="High raw-range constant"),
			VerboseBlockIntfField(name="NUM", dataType="REAL",
					      desc="IN - LO_LIM"),
			VerboseBlockIntfField(name="SPAN", dataType="REAL",
					      desc="HI_LIM - LO_LIM"),
			VerboseBlockIntfField(name="KSPAN", dataType="REAL",
					      desc="K2 - K1"),
			VerboseBlockIntfField(name="RATIO", dataType="REAL",
					      desc="NUM / SPAN"),
		),
	}

	awlCodeCopyright = "Copyright (c) 2026 QuackS7 contributors"
	awlCodeLicense = "BSD-2-clause"
	awlCodeIsStandard = True
	awlCodeVersion = "0.1"

	# Algorithm:
	#   K1 = 0      if BIPOLAR=FALSE, -27648 if BIPOLAR=TRUE
	#   K2 = 27648
	#   SCALED = ((IN - LO_LIM) / (HI_LIM - LO_LIM)) * (K2 - K1) + K1
	#   OUT = ROUND(SCALED)
	awlCode = """
	// K2 = 27648.0
	L	2.764800e+004
	T	#K2

	// K1 = 0.0 or -27648.0
	U	#BIPOLAR
	SPB	BIPL
	L	0.000000e+000
	SPA	KSET
BIPL:	L	-2.764800e+004
KSET:	T	#K1

	// NUM = IN - LO_LIM
	L	#IN
	L	#LO_LIM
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

	// SCALED = (NUM / SPAN) * KSPAN + K1
	L	#NUM
	L	#SPAN
	/R
	L	#KSPAN
	*R
	L	#K1
	+R
	T	#SCALED

	// Convert REAL -> DINT (rounded) and store the low word as INT.
	// For values within -27648..27648 the DINT fits in 16 bits, so the
	// INT destination receives the correct value.
	L	#SCALED
	RND			// REAL -> DINT (nearest-even rounding)
	T	#OUT		// DINT -> INT (truncates to low 16 bits)

	// RET_VAL = 0
	L	W#16#0
	T	#RET_VAL

	SET
	SAVE
	BE
"""

AwlLib.registerEntry(Lib__IEC__FC106_UNSCALE)
