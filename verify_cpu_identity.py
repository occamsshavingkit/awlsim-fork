#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# verify_cpu_identity.py — Start a server on a high port, read SZL 0x0011
# (indices 0x0001, 0x0006, 0x0007) and SZL 0x001C (indices 0x0001, 0x0002,
# 0x0007), hex-dump the MLFB field, and check byte-exact match against the
# customer's CPU identity (ADR-0084).
#
# Run:  python3 verify_cpu_identity.py
#
import sys
import threading
import time

sys.path.insert(0, "/home/quackdcs/awlsim-phase7-s1")

from quacks7.s7comm.server import S7commServer
from quacks7.s7comm.client import S7Client

# ADR-0084 expected values
EXPECTED_MLFB = "6ES7 416-3ES07-0AB0"
EXPECTED_FIRMWARE = "V7.0"
EXPECTED_PLC_NAME = "CPU 416-3 PN/DP"

# Expected 20-byte MLFB field: ASCII bytes + NUL padding
_mlfb_bytes = EXPECTED_MLFB.encode("ascii")
EXPECTED_MLFB_20 = _mlfb_bytes + b"\x00" * (20 - len(_mlfb_bytes))

# Expected Ausbg1/Ausbg2 for V7.0: (ord('V')<<8)|7, 0x0000
EXPECTED_AUSBG1 = (ord('V') << 8) | 7   # 0x5607
EXPECTED_AUSBG2 = 0x0000


class _LiveConfig:
    order_number = "6ES7 416-3ES07-0AB0"
    firmware_version = "V7.0"
    plc_name = "CPU 416-3 PN/DP"
    module_name = "CPU 416-3 PN/DP"
    module_type = "CPU 416-3 PN/DP"
    plant_designation = ""
    copyright = "Original Siemens Equipment"
    serial_number = ""
    allow_live_block_download = True


def _start_server(port):
    config = _LiveConfig()
    srv = S7commServer(config=config)
    srv.listen(host="127.0.0.1", port=port)
    stop = threading.Event()

    def _run():
        while not stop.is_set():
            srv.poll(timeout=0.05)
        srv.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return srv, stop, t


def _hex(b):
    return " ".join("%02x" % x for x in b)


def main():
    port = 19902
    srv, stop, t = _start_server(port)
    time.sleep(0.1)

    ok = True
    try:
        client = S7Client(timeout=5.0)
        client.connect("127.0.0.1", port, rack=0, slot=2)

        # ----- SZL 0x0011, index 0x0001 (module identification) -----
        r = client.read_szl(0x0011, 0x0001)
        assert len(r.records) == 1, "Expected 1 record for 0x0011/0x0001"
        rec = r.records[0]
        # record layout: 2 bytes index, 20 bytes MLFB, 2 BGTyp, 2 Ausbg1, 2 Ausbg2
        mlfb_raw = rec[2:22]
        print("SZL 0x0011 index 0x0001 (module ident):")
        print("  MLFB hex (20 bytes): %s" % _hex(mlfb_raw))
        print("  MLFB decoded: %r" % mlfb_raw.rstrip(b"\x00").decode("ascii", "replace"))
        if mlfb_raw == EXPECTED_MLFB_20:
            print("  MLFB MATCH OK")
        else:
            print("  MLFB MISMATCH!")
            print("  Expected:   %s" % _hex(EXPECTED_MLFB_20))
            ok = False

        # ----- SZL 0x0011, index 0x0006 (basic hardware) -----
        r6 = client.read_szl(0x0011, 0x0006)
        assert len(r6.records) == 1
        rec6 = r6.records[0]
        mlfb6 = rec6[2:22]
        import struct
        ausbg1 = struct.unpack_from(">H", rec6, 24)[0]
        ausbg2 = struct.unpack_from(">H", rec6, 26)[0]
        print("\nSZL 0x0011 index 0x0006 (basic hardware):")
        print("  MLFB hex (20 bytes): %s" % _hex(mlfb6))
        print("  Ausbg1: 0x%04X  Ausbg2: 0x%04X" % (ausbg1, ausbg2))
        fw_char = chr((ausbg1 >> 8) & 0xFF)
        fw_major = ausbg1 & 0xFF
        fw_minor = (ausbg2 >> 8) & 0xFF
        fw_patch = ausbg2 & 0xFF
        decoded_fw = "%s%d.%d.%d" % (fw_char, fw_major, fw_minor, fw_patch) if fw_patch else "%s%d.%d" % (fw_char, fw_major, fw_minor)
        print("  Decoded firmware: %s" % decoded_fw)
        if ausbg1 == EXPECTED_AUSBG1 and ausbg2 == EXPECTED_AUSBG2:
            print("  Firmware MATCH OK (V7.0 = Ausbg1=0x%04X Ausbg2=0x%04X)" % (EXPECTED_AUSBG1, EXPECTED_AUSBG2))
        else:
            print("  Firmware MISMATCH! Expected Ausbg1=0x%04X Ausbg2=0x%04X" % (EXPECTED_AUSBG1, EXPECTED_AUSBG2))
            ok = False

        # ----- SZL 0x0011, index 0x0007 (basic firmware) -----
        r7 = client.read_szl(0x0011, 0x0007)
        assert len(r7.records) == 1
        rec7 = r7.records[0]
        ausbg1_7 = struct.unpack_from(">H", rec7, 24)[0]
        ausbg2_7 = struct.unpack_from(">H", rec7, 26)[0]
        print("\nSZL 0x0011 index 0x0007 (basic firmware):")
        print("  Ausbg1: 0x%04X  Ausbg2: 0x%04X" % (ausbg1_7, ausbg2_7))
        if ausbg1_7 == EXPECTED_AUSBG1 and ausbg2_7 == EXPECTED_AUSBG2:
            print("  Firmware MATCH OK")
        else:
            print("  Firmware MISMATCH!")
            ok = False

        # ----- SZL 0x001C, index 0x0001 (PLC name) -----
        rc1 = client.read_szl(0x001C, 0x0001)
        assert len(rc1.records) == 1
        rec_c1 = rc1.records[0]
        # record layout: 2 bytes index, 32 bytes payload (but only width bytes used)
        name_bytes = rec_c1[2:2+24].rstrip(b"\x00")
        plc_name = name_bytes.decode("ascii", "replace")
        print("\nSZL 0x001C index 0x0001 (PLC name):")
        print("  Raw hex (32 bytes payload): %s" % _hex(rec_c1[2:]))
        print("  Decoded: %r" % plc_name)
        if plc_name == EXPECTED_PLC_NAME:
            print("  PLC name MATCH OK")
        else:
            print("  PLC name MISMATCH! Expected %r" % EXPECTED_PLC_NAME)
            ok = False

        # ----- SZL 0x001C, index 0x0002 (module name) -----
        rc2 = client.read_szl(0x001C, 0x0002)
        assert len(rc2.records) == 1
        rec_c2 = rc2.records[0]
        mod_name = rec_c2[2:2+24].rstrip(b"\x00").decode("ascii", "replace")
        print("\nSZL 0x001C index 0x0002 (module name):")
        print("  Decoded: %r" % mod_name)
        if mod_name == EXPECTED_PLC_NAME:
            print("  Module name MATCH OK")
        else:
            print("  Module name MISMATCH! Expected %r" % EXPECTED_PLC_NAME)
            ok = False

        # ----- SZL 0x001C, index 0x0007 (module type name) -----
        rc7 = client.read_szl(0x001C, 0x0007)
        assert len(rc7.records) == 1
        rec_c7 = rc7.records[0]
        mod_type = rec_c7[2:2+32].rstrip(b"\x00").decode("ascii", "replace")
        print("\nSZL 0x001C index 0x0007 (module type name):")
        print("  Decoded: %r" % mod_type)
        if mod_type == EXPECTED_PLC_NAME:
            print("  Module type MATCH OK")
        else:
            print("  Module type MISMATCH! Expected %r" % EXPECTED_PLC_NAME)
            ok = False

        client.disconnect()

    finally:
        stop.set()
        t.join(timeout=2.0)

    print()
    if ok:
        print("ALL CHECKS PASSED — CPU identity is byte-exact for ADR-0084.")
    else:
        print("FAILURES DETECTED — review mismatches above.")
        sys.exit(1)


if __name__ == "__main__":
    main()
