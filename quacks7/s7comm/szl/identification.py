# -*- coding: utf-8 -*-
#
# QuackS7 — SZL 0x0011 Module Identification + 0x001C Component Identification
#
# 0x0011 record layout (28 bytes) per SFC_e ch 33.5:
#   0-1    Index (WORD, big-endian)
#   2-21   MLFB    (20 bytes) — order number, ASCII padded with 0x00
#   22-23  BGTyp   (WORD) — reserved
#   24-25  Ausbg1  (WORD) — module or HW/FW version
#   26-27  Ausbg2  (WORD) — remaining version digits
#
# 0x0011 valid INDEX: 0x0001 module identification,
#                     0x0006 basic hardware,
#                     0x0007 basic firmware.
#
# 0x001C record layout (34 bytes) per SFC_e ch 33.11:
#   0-1    Index (WORD, big-endian)
#   2-33   Fixed-width ASCII payload (width depends on INDEX)
#
# 0x001C valid INDEX: 0x0001 PLC name (24 chars),
#                     0x0002 module name (24 chars),
#                     0x0003 plant designation (32 chars),
#                     0x0004 copyright (26 chars + 6 reserved),
#                     0x0005 serial number (24 chars),
#                     0x0007 module type name (32 chars).
#
# Values come from CpuConfig. Unset fields fall back to QuackS7
# defaults so SZL responses are always well-formed.
#

import struct


SZL_ID_MODULE_IDENT = 0x0011
SZL_0011_RECORD_SIZE = 28
MLFB_SIZE = 20

SZL_ID_COMPONENT_IDENT = 0x001C
SZL_001C_RECORD_SIZE = 34

DEFAULT_ORDER_NUMBER = "6ES7 QuackS7-0AB0"
DEFAULT_FIRMWARE = "V1.0.0"
DEFAULT_PLC_NAME = "QuackS7"
DEFAULT_MODULE_NAME = "QuackS7"
DEFAULT_PLANT = ""
DEFAULT_COPYRIGHT = "Original Siemens Equipment"
DEFAULT_SERIAL = ""
DEFAULT_MODULE_TYPE = "QuackS7"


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


_001C_INDEX_FIELDS = {
    # (config_attr, default, width_bytes)
    0x0001: ("plc_name",          DEFAULT_PLC_NAME,    24),
    0x0002: ("module_name",       DEFAULT_MODULE_NAME, 24),
    0x0003: ("plant_designation", DEFAULT_PLANT,       32),
    0x0004: ("copyright",         DEFAULT_COPYRIGHT,   26),
    0x0005: ("serial_number",     DEFAULT_SERIAL,      24),
    0x0007: ("module_type",       DEFAULT_MODULE_TYPE, 32),
}


def build_001C_record(config, index):
    """Build one SZL 0x001C record for the given INDEX.

    Returns 34 bytes (2-byte index + 32-byte payload) or None.
    Unset CpuConfig attributes fall back to defaults so real Simatic
    Manager never sees an empty name field.
    """
    field = _001C_INDEX_FIELDS.get(index)
    if field is None:
        return None
    attr, default, width = field
    text = getattr(config, attr, None)
    if text is None:
        text = default
    ascii_bytes = text.encode("ascii", "replace")[:width]
    payload = bytearray(32)  # 16 words trailing the index.
    payload[:len(ascii_bytes)] = ascii_bytes
    return struct.pack(">H", index & 0xFFFF) + bytes(payload)


def register(catalog):
    catalog.register(
        SZL_ID_MODULE_IDENT, SZL_0011_RECORD_SIZE, build_0011_record)
    catalog.register(
        SZL_ID_COMPONENT_IDENT, SZL_001C_RECORD_SIZE, build_001C_record)
