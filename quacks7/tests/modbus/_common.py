# -*- coding: utf-8 -*-
#
# Shared helpers for Modbus tests:
#
# * FakeMemory / FakeCpu — in-memory stand-in for awlsim memory areas.
# * _ServerThread       — background pump for a select-based server.
#

import threading

from awlsim.common.exceptions import AwlSimError
from awlsim.core.memory import (
    AwlMemoryObject_asBytes,
    make_AwlMemoryObject_fromBytes,
)


class FakeMemory(object):
    """Minimal AwlMemory stand-in (mirrors the one used by s7comm
    tests). Backs a bytearray and implements the fetch/store surface
    exercised by the Modbus handlers.
    """

    def __init__(self, size=512):
        self._buf = bytearray(size)

    # Expose raw bytes for test assertions.
    @property
    def buf(self):
        return self._buf

    def _check_range(self, byte_off, length_bytes):
        if byte_off < 0 or byte_off + length_bytes > len(self._buf):
            raise AwlSimError(
                "FakeMemory: offset %d+%d out of range" % (byte_off, length_bytes))

    def fetch(self, offset, width_bits):
        byte_off = offset.byteOffset
        bit_off = offset.bitOffset
        if width_bits == 1:
            self._check_range(byte_off, 1)
            bit = (self._buf[byte_off] >> bit_off) & 0x01
            return make_AwlMemoryObject_fromBytes(bytes((bit,)), 1)
        n_bytes = width_bits // 8
        self._check_range(byte_off, n_bytes)
        return make_AwlMemoryObject_fromBytes(
            bytes(self._buf[byte_off:byte_off + n_bytes]), width_bits)

    def store(self, offset, mem_obj):
        byte_off = offset.byteOffset
        bit_off = offset.bitOffset
        raw = AwlMemoryObject_asBytes(mem_obj)
        if len(raw) == 1 and mem_obj.width == 1:
            self._check_range(byte_off, 1)
            v = self._buf[byte_off]
            if raw[0] & 0x01:
                v |= (1 << bit_off)
            else:
                v &= ~(1 << bit_off)
            self._buf[byte_off] = v & 0xFF
            return
        self._check_range(byte_off, len(raw))
        self._buf[byte_off:byte_off + len(raw)] = raw

    def fetchPyBytes(self, byteOffset, bitOffset, widthBits):
        if widthBits == 1:
            self._check_range(byteOffset, 1)
            bit = (self._buf[byteOffset] >> bitOffset) & 0x01
            return bytes((bit,))
        n_bytes = widthBits // 8
        self._check_range(byteOffset, n_bytes)
        return bytes(self._buf[byteOffset:byteOffset + n_bytes])

    def storePyBytes(self, byteOffset, bitOffset, data, widthBits):
        if widthBits == 1:
            self._check_range(byteOffset, 1)
            v = self._buf[byteOffset]
            if data[0] & 0x01:
                v |= (1 << bitOffset)
            else:
                v &= ~(1 << bitOffset)
            self._buf[byteOffset] = v & 0xFF
            return
        self._check_range(byteOffset, len(data))
        self._buf[byteOffset:byteOffset + len(data)] = data


class FakeDB(object):
    """DB stub with a structInstance.memory and PERM_READ/WRITE flags."""
    PERM_READ = 1
    PERM_WRITE = 2

    def __init__(self, size=512, permissions=PERM_READ | PERM_WRITE):
        self.permissions = permissions
        self.structInstance = _StructInstance(FakeMemory(size))


class _StructInstance(object):
    def __init__(self, memory):
        self.memory = memory


class FakeCpu(object):
    def __init__(self):
        self.inputs = FakeMemory(512)
        self.outputs = FakeMemory(512)
        self.flags = FakeMemory(512)
        self._dbs = {}

    def addDB(self, number, size=512):
        db = FakeDB(size)
        self._dbs[number] = db
        return db

    def getDB(self, number):
        return self._dbs.get(number)


class ServerThread(threading.Thread):
    """Pump server.poll() at 10 Hz until stop()."""

    def __init__(self, server, tick=0.05):
        super().__init__(daemon=True)
        self.server = server
        self._stop_event = threading.Event()
        self._tick = tick

    def stop(self):
        self._stop_event.set()

    def run(self):
        while not self._stop_event.is_set():
            try:
                self.server.poll(timeout=self._tick)
            except Exception:
                # Leave the thread alive so the test can close() cleanly.
                if self._stop_event.is_set():
                    return
