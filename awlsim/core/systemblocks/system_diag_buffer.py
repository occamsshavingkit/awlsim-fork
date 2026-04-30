# -*- coding: utf-8 -*-
#
# AWL simulator - Shared diagnostic buffer state.
#
# The diagnostic buffer is a ring of 20-byte entries that S7 CPUs maintain
# for mode transitions, errors, and user-defined events written via
# SFC 52 "WR_USMSG". It is also read back by SFC 51 "RDSYSST" when the
# SZL ID 0x00A0 / 0x01A0 is queried. Because SFC 51 and SFC 52 both
# operate on the same buffer, the state lives in a module-level list
# (rather than on the CPU object, which is intentionally untouched in
# this fork).
#
# Entry layout (SFC_e ch 13.4 "General Structure", 20 bytes, big-endian):
#   [0..1]   Event ID (WORD)
#   [2]      Priority class
#   [3]      OB number
#   [4..5]   Reserved
#   [6..7]   Additional information 1 (INFO1, 1 word)
#   [8..11]  Additional information 2 (INFO2, 2 words)
#   [12..19] Time stamp (DATE_AND_TIME, 8-byte BCD)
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
from awlsim.common.compat import *

import collections

from awlsim.core.systemblocks.system_clock_state import (
	datetime_to_dt_bytes,
	getCurrentDateTime,
)


__all__ = [
	"DIAG_BUFFER_ENTRY_SIZE",
	"DIAG_BUFFER_CAPACITY",
	"appendDiagBufferEntry",
	"getDiagBuffer",
	"resetDiagBuffer",
]


# Every entry is exactly 20 bytes per SFC_e ch 13.4.
DIAG_BUFFER_ENTRY_SIZE = 20

# Diag buffer is a 100-entry ring with FIFO eviction (oldest dropped) per
# ADR-0085 § "Diagnostic buffer entry format". 100 matches the default
# size on a typical S7-400 CPU; real hardware exposes this as a
# configurable parameter, but the default is the relevant figure here.
DIAG_BUFFER_CAPACITY = 100

# Module-level diag buffer. Newest entries appended at the end. Readers
# that want "most recent first" (SZL 0x01A0) should iterate in reverse.
# Bounded deque: appending past DIAG_BUFFER_CAPACITY evicts the oldest
# entry from the left, matching the documented S7 ring semantics.
_diagBuffer = collections.deque(maxlen=DIAG_BUFFER_CAPACITY)


def getDiagBuffer():
	"""Return the raw diag-buffer deque. Callers must not mutate."""
	return _diagBuffer


def resetDiagBuffer():
	"""Drop all diag-buffer entries. Intended for test setup only."""
	_diagBuffer.clear()


def appendDiagBufferEntry(eventId, priorityClass, obNumber,
			  info1Word, info2DWord, dt=None):
	"""Append one 20-byte entry to the diag buffer.

	eventId       - WORD (0..0xFFFF)
	priorityClass - BYTE (0..0xFF)
	obNumber      - BYTE (0..0xFF)
	info1Word     - WORD (0..0xFFFF), INFO1 value
	info2DWord    - DWORD (0..0xFFFFFFFF), INFO2 value
	dt            - Optional datetime; defaults to the current wall-clock.
	"""
	if dt is None:
		dt = getCurrentDateTime()

	entry = bytearray(DIAG_BUFFER_ENTRY_SIZE)
	# Bytes 0..1: Event ID (big-endian WORD).
	entry[0] = (eventId >> 8) & 0xFF
	entry[1] = eventId & 0xFF
	# Byte 2: Priority class.
	entry[2] = priorityClass & 0xFF
	# Byte 3: OB number.
	entry[3] = obNumber & 0xFF
	# Bytes 4..5: Reserved (already zero).
	# Bytes 6..7: INFO1 (big-endian WORD).
	entry[6] = (info1Word >> 8) & 0xFF
	entry[7] = info1Word & 0xFF
	# Bytes 8..11: INFO2 (big-endian DWORD).
	entry[8] = (info2DWord >> 24) & 0xFF
	entry[9] = (info2DWord >> 16) & 0xFF
	entry[10] = (info2DWord >> 8) & 0xFF
	entry[11] = info2DWord & 0xFF
	# Bytes 12..19: Time stamp (BCD DATE_AND_TIME).
	entry[12:20] = datetime_to_dt_bytes(dt)

	_diagBuffer.append(bytes(entry))
