# -*- coding: utf-8 -*-
#
# QuackS7 — SZL 0x0011 Module Identification
#
# Record layout (28 bytes) per SFC_e ch 33.5:
#   0-1    Index (WORD, big-endian)
#   2-21   MLFB    (20 bytes) — order number, ASCII padded with 0x00
#   22-23  BGTyp   (WORD) — reserved
#   24-25  Ausbg1  (WORD) — module or HW/FW version
#   26-27  Ausbg2  (WORD) — remaining version digits
#
# Valid INDEX values: 0x0001 module identification,
#                     0x0006 basic hardware,
#                     0x0007 basic firmware.
#
# Values come from CpuConfig (quacks7/config/schema.py): order_number
# and firmware_version. Unset fields fall back to "6ES7 QuackS7-0AB0"
# and "V1.0.0" respectively so SZL responses are always well-formed.
#

import struct


SZL_ID_MODULE_IDENT = 0x0011
SZL_0011_RECORD_SIZE = 28
MLFB_SIZE = 20

DEFAULT_ORDER_NUMBER = "6ES7 QuackS7-0AB0"
DEFAULT_FIRMWARE = "V1.0.0"


def _pad_ascii(text, width):
    b = (text or "").encode("ascii", "replace")[:width]
    return b + b"\x00" * (width - len(b))


def _parse_firmware_version(fw_text):
    """Parse a string like 'V1.2.3' into (ausbg1, ausbg2) WORDs.

    Returns ('V' << 8 | major, minor << 8 | patch). Unparseable strings
    produce (('V' << 8) | 0x01, 0x0000).
    """
    text = (fw_text or DEFAULT_FIRMWARE).strip()
    if text.startswith(("V", "v")):
        text = text[1:]
    parts = text.split(".")
    try:
        major = int(parts[0]) if len(parts) > 0 else 1
        minor = int(parts[1]) if len(parts) > 1 else 0
        patch = int(parts[2]) if len(parts) > 2 else 0
    except ValueError:
        major, minor, patch = 1, 0, 0
    ausbg1 = (ord('V') << 8) | (major & 0xFF)
    ausbg2 = ((minor & 0xFF) << 8) | (patch & 0xFF)
    return ausbg1, ausbg2


def build_0011_record(config, index):
    """Build one SZL 0x0011 record for the given INDEX.

    Returns 28 bytes or None for unsupported INDEX.
    """
    order = getattr(config, "order_number", None) or DEFAULT_ORDER_NUMBER
    firmware = getattr(config, "firmware_version", None) or DEFAULT_FIRMWARE
    ausbg1_fw, ausbg2_fw = _parse_firmware_version(firmware)

    if index == 0x0001:
        mlfb = _pad_ascii(order, MLFB_SIZE)
        ausbg1 = 0x0100
        ausbg2 = 0x0000
    elif index == 0x0006:
        mlfb = _pad_ascii(order, MLFB_SIZE)
        ausbg1 = ausbg1_fw
        ausbg2 = ausbg2_fw
    elif index == 0x0007:
        mlfb = b"\x00" * MLFB_SIZE
        ausbg1 = ausbg1_fw
        ausbg2 = ausbg2_fw
    else:
        return None

    return (struct.pack(">H", index & 0xFFFF)
            + mlfb
            + struct.pack(">HHH", 0x0000, ausbg1, ausbg2))


def register(catalog):
    catalog.register(
        SZL_ID_MODULE_IDENT, SZL_0011_RECORD_SIZE, build_0011_record)
