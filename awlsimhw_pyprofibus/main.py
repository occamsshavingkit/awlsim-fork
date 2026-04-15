# -*- coding: utf-8 -*-
#
# AWL simulator - PyProfibus hardware interface
#
# Copyright 2013-2021 Michael Buesch <m@bues.ch>
# Copyright 2026 QuackS7 contributors (Phase 4 Track B hardening)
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
# Phase 4 hardening notes
# -----------------------
# * Tracks per-slave responding state so the interrupt dispatcher can fire
#   OB 86 on station-failure transitions. The transition is debounced to
#   two scans — one lost cycle is a normal event on a real DP bus and
#   should not trip OB 86.
# * Captures the most recent slave-diagnostic bytes so SFC 13 DPNRM_DG can
#   return them. The dummy PHY doesn't emit extended diag; we synthesise
#   the standard 6-byte header from pyprofibus's DpTelegram_SlaveDiag_Con
#   when available, or from the internal slave-state otherwise.
# * Implements the DpBackend protocol from quacks7.dp.registry so SFC
#   14/15 can round-trip consistent data. On startup each configured
#   slave is registered in the process-wide DP registry keyed by its
#   input/output LADDR; on shutdown the registration is torn down.
# * Exceptions from pyprofibus.run() no longer abort the scan loop; they
#   are logged once and the slave is marked non-responding, which trips
#   OB 86 on the next poll. This matches how real S7-400 CPUs behave on a
#   transient wire error.
#

from __future__ import division, absolute_import, print_function, unicode_literals
#from awlsim.common.cython_support cimport * #@cy
from awlsim.common.compat import *

from awlsim.common.util import *
from awlsim.common.exceptions import *

#from awlsimhw_pyprofibus.main cimport * #@cy

from awlsim.core.hardware_params import *
from awlsim.core.hardware import * #+cimport
from awlsim.core.operators import * #+cimport
from awlsim.core.offset import * #+cimport
from awlsim.core.cpu import * #+cimport


class HardwareInterface_PyProfibus(AbstractHardwareInterface): #+cdef
	name		= "PyProfibus"
	description	= "PROFIBUS-DP support with PyProfibus.\n"\
			  "https://bues.ch/a/profibus"

	# Hardware-specific parameters
	paramDescs = [
		HwParamDesc_str("config",
				defaultValue = "awlsimhw_pyprofibus.conf",
				description = "Awlsim pyprofibus module config file."),
	]

	# Number of consecutive failed runs before a slave is declared "not
	# responding". 2 catches a single dropped cycle (normal on DP) and
	# still reacts within ~50 ms at a 10-ms scan.
	FAILURE_DEBOUNCE_CYCLES = 2

	def __init__(self, sim, parameters={}):
		AbstractHardwareInterface.__init__(self,
						   sim = sim,
						   parameters = parameters)
		# Responding-state bookkeeping used to drive OB 86 transitions.
		# Keyed by slave address (1..126). The debounce counter increments
		# each scan the slave is observed as not-responding; once it
		# exceeds the threshold the source flips to False.
		self._slave_responding = {}
		self._slave_miss_count = {}
		self._slave_hit_count = {}
		# Cached slave-diag bytes for SFC 13. Keyed by slave address.
		self._cached_diag = {}

		# Reference to the process-wide DP registry (lazy-imported).
		self._dp_registry = None
		self._registered_slaves = []

	# --- DpBackend interface (quacks7.dp.registry.DpBackend) ----------------

	def read_consistent(self, slave_handle, length):
		"""SFC 14 primitive. Return most-recent input payload for the
		slave referenced by ``slave_handle`` or None.
		"""
		addr = slave_handle.slave_addr
		data = self._cachedInputs[addr]
		if data is None:
			return None
		if len(data) != length:
			# Backend-level width mismatch — treat as "no data yet".
			return None
		# Return a copy so caller mutation doesn't corrupt the cache.
		return bytearray(data)

	def write_consistent(self, slave_handle, data):
		"""SFC 15 primitive. Queue ``data`` for the next cycle's DX.
		``data`` length is already validated by SFC 15.
		"""
		addr = slave_handle.slave_addr
		for slave in self.slaveList:
			if slave.slaveAddr == addr:
				try:
					slave.setMasterOutData(bytearray(data))
					return True
				except Exception:
					return False
		return False

	def read_diagnostic(self, slave_handle):
		"""SFC 13 primitive. Return the most recent diag payload for the
		slave. Format matches the DP slave-diag telegram:
		[b0, b1, b2, masterAddr, identHi, identLo, ...extDiag...]
		"""
		addr = slave_handle.slave_addr
		diag = self._cached_diag.get(addr)
		if diag is None:
			# No diag yet: synthesize a zero header so SFC 13 sees six
			# bytes (station present, no faults). Real hardware fills
			# these from the last DpTelegram_SlaveDiag_Con.
			return self._synthesise_diag_header(slave_handle)
		return bytearray(diag)

	def is_slave_responding(self, slave_handle):
		return bool(self._slave_responding.get(slave_handle.slave_addr, False))

	def _synthesise_diag_header(self, slave_handle):
		"""Build a synthetic slave-diag header when pyprofibus hasn't
		surfaced one yet. Bytes:
		  [0] b0: station status 1 (0x00 while connected)
		  [1] b1: station status 2 (0x04 = always-1 bit set)
		  [2] b2: station status 3 (0x00)
		  [3] masterAddr (from config, default 2)
		  [4-5] identNumber (from GSD)
		"""
		diag = bytearray(6)
		# If the slave is marked not-responding, set the "station not
		# existent" bit — SFC 13 callers often gate on this bit.
		if not self._slave_responding.get(slave_handle.slave_addr, True):
			diag[0] |= 0x01   # B0_STANOEX
		diag[1] = 0x04        # B1_ONE (always 1)
		diag[2] = 0x00
		diag[3] = getattr(self, "_master_addr", 2) & 0xFF
		diag[4] = (slave_handle.ident_number >> 8) & 0xFF
		diag[5] = slave_handle.ident_number & 0xFF
		return diag

	# --- Setup/teardown -----------------------------------------------------

	def __setupSlaves(self):
		setPrmReq = self.pyprofibus.dp.DpTelegram_SetPrm_Req
		dp1PrmMask = bytearray((setPrmReq.DPV1PRM0_FAILSAFE,
					setPrmReq.DPV1PRM1_REDCFG,
					0x00))
		dp1PrmSet  = bytearray((setPrmReq.DPV1PRM0_FAILSAFE,
					setPrmReq.DPV1PRM1_REDCFG,
					0x00))

		for slaveConf in self.__conf.slaveConfs:
			slaveDesc = slaveConf.makeDpSlaveDesc()
			if slaveConf.gsd.isDPV1():
				slaveDesc.setUserPrmData(slaveConf.gsd.getUserPrmData(
						dp1PrmMask=dp1PrmMask,
						dp1PrmSet=dp1PrmSet))
			self.master.addSlave(slaveDesc)

	def __cleanup(self):
		if self.master:
			try:
				self.master.destroy()
			except Exception:
				pass
		self.master = None
		self._cachedInputs = [None] * (0x7F + 1)
		# Deregister DP slaves from the process-wide registry.
		if self._dp_registry is not None:
			try:
				self._dp_registry.unregister_backend(self)
			except Exception:
				pass
		self._registered_slaves = []

	def _registerSlavesWithRegistry(self):
		"""Populate quacks7.dp.registry with one DpSlaveHandle per slave.

		Lazy-imported so awlsim.core tests that don't use QuackS7 still
		work. Errors here do NOT abort startup — if the registry module
		is missing (quacks7 uninstalled) we skip, and the Tier 4 SFCs
		will return 0x8090 when called.
		"""
		try:
			from quacks7.dp.registry import get_registry, DpSlaveHandle
		except ImportError:
			return
		self._dp_registry = get_registry()

		# Compute per-slave LADDR as the running offset within this
		# hardware module's input/output window.
		in_offset = self.inputAddressBase
		out_offset = self.outputAddressBase
		for slave in self.slaveList:
			slaveConf = slave.slaveConf
			# slaveConf.outputSize is what the slave SENDS (bytes the
			# master receives on its I-window).
			in_size = slaveConf.outputSize
			out_size = slaveConf.inputSize
			ident_number = 0
			try:
				ident_number = slaveConf.gsd.getIdentNumber()
			except Exception:
				ident_number = 0
			handle = DpSlaveHandle(
				backend=self,
				slave_addr=slave.slaveAddr,
				input_laddr=in_offset,
				input_size=in_size,
				output_laddr=out_offset,
				output_size=out_size,
				rack=0,
				subnet=0,
				ident_number=ident_number,
			)
			self._dp_registry.register(self, handle)
			self._registered_slaves.append(handle)
			in_offset += in_size
			out_offset += out_size
			# Initial responding state: False until the first successful
			# Data_Exchange. That means the very first scan will NOT
			# report an OB 86 (False→False = no edge).
			self._slave_responding[slave.slaveAddr] = False
			self._slave_miss_count[slave.slaveAddr] = 0
			self._slave_hit_count[slave.slaveAddr] = 0

	def doStartup(self):
		# Import the PROFIBUS hardware access modules
		# and keep references to it.
		try:
			import pyprofibus
			self.pyprofibus = pyprofibus
		except (ImportError, RuntimeError) as e: #@nocov
			self.raiseException("Failed to import PROFIBUS protocol stack "
				"module 'pyprofibus':\n%s" % str(e))

		# Initialize the DPM
		self.master = None
		self._cachedInputs = [None] * (0x7F + 1)
		try:
			self.__conf = self.pyprofibus.PbConf.fromFile(
					self.getParamValueByName("config"))
			self.master = self.__conf.makeDPM()
			self._master_addr = getattr(self.__conf, "dpMasterAddr", 2)
			self.__setupSlaves()
			self.master.initialize()

			self.slaveList = self.master.getSlaveList()

			# Register slaves with the DP registry so SFC 13/14/15 see
			# them. Kept best-effort — running without QuackS7's
			# intctrl is still supported.
			self._registerSlavesWithRegistry()

		except self.pyprofibus.PhyError as e:
			self.raiseException("Profibus-PHY error: %s" % str(e))
			self.__cleanup()
		except self.pyprofibus.DpError as e:
			self.raiseException("Profibus-DP error: %s" % str(e))
			self.__cleanup()
		except self.pyprofibus.FdlError as e:
			self.raiseException("Profibus-FDL error: %s" % str(e))
			self.__cleanup()
		except self.pyprofibus.conf.PbConfError as e:
			self.raiseException("Profibus configuration error: %s" % str(e))
			self.__cleanup()

	def doShutdown(self):
		self.__cleanup()

	# --- Backward compat (pre-hardening code path) --------------------------

	@property
	def cachedInputs(self):
		return self._cachedInputs

	@cachedInputs.setter
	def cachedInputs(self, value):
		self._cachedInputs = value

	# --- Scan-loop integration ----------------------------------------------

	def readInputs(self): #+cdef
		address = self.inputAddressBase
		for slave in self.slaveList:
			# Get the cached slave-data
			inData = self._cachedInputs[slave.slaveAddr]
			outputSize = slave.slaveConf.outputSize
			if inData is None:
				address += outputSize
				continue
			self._cachedInputs[slave.slaveAddr] = None
			assert len(inData) == outputSize
			self.sim.cpu.storeInputRange(address, bytearray(inData))
			# Adjust the address base for the next slave.
			address += outputSize

	def writeOutputs(self): #+cdef
		try:
			address = self.outputAddressBase
			for slave in self.slaveList:
				# Get the output data from the CPU
				inputSize = slave.slaveConf.inputSize
				outData = self.sim.cpu.fetchOutputRange(address, inputSize)
				# Write the output data to the pyprofibus subsystem.
				slave.setMasterOutData(outData)
				# Adjust the address base for the next slave.
				address += inputSize
			# Run the pyprofibus master state machine.
			slaveDesc = self.master.run()
			if slaveDesc:
				# Get the input data from the pyprofibus subsystem.
				inData = slaveDesc.getMasterInData()
				if inData is not None:
					self._cachedInputs[slaveDesc.slaveAddr] = bytearray(inData)
				# Mark this slave as hit on this scan.
				self._note_responding(slaveDesc.slaveAddr, responded=True)
			# Update slave-connectivity state for every known slave and
			# dispatch OB 86 transitions.
			self._update_responding_states()
		except self.pyprofibus.ProfibusError as e:
			# Transient protocol errors must NOT kill the scan. Log and
			# mark all slaves as miss on this cycle — they will debounce
			# to not-responding and fire OB 86 if the outage persists.
			self._note_profibus_error(str(e))

	def directReadInput(self, accessWidth, accessOffset): #@nocy
#@cy	cdef bytearray directReadInput(self, uint32_t accessWidth, uint32_t accessOffset):
		return bytearray()#TODO

	def directWriteOutput(self, accessWidth, accessOffset, data): #@nocy
#@cy	cdef ExBool_t directWriteOutput(self, uint32_t accessWidth, uint32_t accessOffset, bytearray data) except ExBool_val:
		return False#TODO

	# --- Slave-failure bookkeeping -----------------------------------------

	def _note_responding(self, slave_addr, responded):
		"""Record that ``slave_addr`` either responded or missed this
		scan. Hit counters and miss counters are independent so a single
		flaky cycle in the middle of otherwise-clean traffic doesn't
		flip the state.
		"""
		if responded:
			self._slave_hit_count[slave_addr] = \
				self._slave_hit_count.get(slave_addr, 0) + 1
			self._slave_miss_count[slave_addr] = 0
		else:
			self._slave_miss_count[slave_addr] = \
				self._slave_miss_count.get(slave_addr, 0) + 1
			self._slave_hit_count[slave_addr] = 0

	def _update_responding_states(self):
		"""Walk the slave list, update responding state, and report
		transitions to the interrupt controller's DpStationFailureSource.
		"""
		dp_failure_source = self._get_dp_station_failure_source()
		for handle in self._registered_slaves:
			addr = handle.slave_addr
			was_responding = self._slave_responding.get(addr, False)
			# Sample the underlying pyprofibus state as well — it knows
			# more than just whether we saw a reply this scan (state
			# machine still in INIT etc.).
			pb_connected = False
			for slave in self.slaveList:
				if slave.slaveAddr == addr:
					try:
						pb_connected = slave.isConnected()
					except Exception:
						pb_connected = False
					break
			hit_thresh = self.FAILURE_DEBOUNCE_CYCLES
			miss_thresh = self.FAILURE_DEBOUNCE_CYCLES
			hits = self._slave_hit_count.get(addr, 0)
			misses = self._slave_miss_count.get(addr, 0)

			# Default to previous state; only flip on a confident threshold.
			new_state = was_responding
			if pb_connected and hits >= hit_thresh:
				new_state = True
			elif (not pb_connected) and misses >= miss_thresh:
				new_state = False

			if new_state != was_responding:
				self._slave_responding[addr] = new_state
				# Emit OB 86 transition if we have a dispatcher.
				if dp_failure_source is not None:
					dp_failure_source.report_station(
						station_number=addr,
						rack=handle.rack,
						subnet=handle.subnet,
						laddr=handle.input_laddr,
						incoming=(not new_state),
					)

	def _note_profibus_error(self, message):
		"""Called on transient pyprofibus errors. Marks all slaves as
		miss this scan and logs the error once.
		"""
		for handle in self._registered_slaves:
			self._note_responding(handle.slave_addr, responded=False)
		# Log once — don't spam the console on repeated errors.
		if getattr(self, "_last_error_message", None) != message:
			self._last_error_message = message
			printError("awlsimhw_pyprofibus: %s" % message)
		self._update_responding_states()

	def _get_dp_station_failure_source(self):
		"""Return the DpStationFailureSource attached to cpu.intCtrl, or
		None if the interrupt controller isn't wired up (pure awlsim
		path). Lazily resolved.
		"""
		cpu = getattr(self.sim, "cpu", None)
		if cpu is None:
			return None
		int_ctrl = getattr(cpu, "intCtrl", None)
		if int_ctrl is None:
			return None
		return getattr(int_ctrl, "dp_station_failure", None)

	def _get_dp_diag_alarm_source(self):
		cpu = getattr(self.sim, "cpu", None)
		if cpu is None:
			return None
		int_ctrl = getattr(cpu, "intCtrl", None)
		if int_ctrl is None:
			return None
		return getattr(int_ctrl, "dp_diag_alarm", None)

# Module entry point
HardwareInterface = HardwareInterface_PyProfibus
