# -*- coding: utf-8 -*-
#
# QuackS7 — PLC Control (0x28) + PLC Stop (0x29)
#
# These two functions drive the CPU's run/stop state from the wire.
# 0x29 is the historical dedicated Stop message (pre-PI-service); 0x28
# is the unified PI-service mechanism that carries warm/cold restart,
# hot restart, and memory reset commands identified by an ASCII tag
# (``P_PROGRAM``, ``_GARB``, ``_MRES``).
#
# Both handlers take a ``PlcRunController`` whose ``stop()`` /
# ``warm_start()`` / ``cold_start()`` / ``memory_reset()`` methods the
# server main loop wires into ``awlsim-server`` run-state control in
# Phase 3 S4. For Phase 3 S2 (criterion 11), the controller tracks
# state as a plain string attribute so tests can assert that a Stop
# PDU flipped state and a Control-warm-start PDU flipped it back.
#
# Reference: docs/architecture/06_S7COMM_PROTOCOL_V1.md §PLC Control
# and §PLC Stop.
#

import logging
import re
import struct
import time
import copy

from awlsim.awlcompiler.tokenizer import AwlParser
from awlsim.common.blockinfo import BlockInfo
from awlsim.common.exceptions import AwlSimError
from awlsim.common.sources import AwlSource
from awlsim.core.datablocks import DB
from awlsim.core.datatypes import AwlDataType
from awlsim.core.main import AwlSim
from quacks7.mc7.model import BlockType
from quacks7.mc7.ssb_decode import decode_ssb
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download, block_list


LOG = logging.getLogger(__name__)
_DEFERABLE_CALL_TARGET_MARKERS = (
    "Code block 'FC ",
    "Code block 'FB ",
    "Code block 'SFC ",
    "Code block 'SFB ",
    "Code block FC ",
    "Code block FB ",
    "Code block SFC ",
    "Code block SFB ",
    "Data block 'DB ",
)
_DEFERABLE_CALL_TARGET_RE = re.compile(
    r"Code block '?(FC|FB|SFC|SFB) +([0-9]+)'? "
    r"referenced in CALL does not exist")
_DEFERABLE_CALL_INSTANCE_DB_RE = re.compile(
    r"Data block 'DB +([0-9]+)' referenced in CALL does not exist")
_MISSING_INSTANCE_DB_CALL_RE = re.compile(
    r"^\s*CALL\s+FB\s+([0-9]+)\s*$", re.MULTILINE)
_CALL_LINE_RE = re.compile(
    r"^(\s*)CALL\s+(FC|FB|SFC|SFB)\s+([0-9]+)\b.*$")
_CALL_INSTANCE_DB_LINE_RE = re.compile(
    r"^\s*CALL\s+FB\s+[0-9]+\s*,\s*DB\s+([0-9]+)\b.*$")
_CALL_FB_WITHOUT_INSTANCE_DB_LINE_RE = re.compile(
    r"^\s*CALL\s+FB\s+([0-9]+)\s*$")
_EXPLICIT_DB_REF_RE = re.compile(r"\b(?:AUF|OPN)\s+DB\s+([0-9]+)\b")
_CALL_INSTANCE_DB_REF_RE = re.compile(
    r"\bCALL\s+FB\s+[0-9]+\s*,\s*DB\s+([0-9]+)\b")
STOP_FUNCTION = 0x29
CONTROL_FUNCTION = 0x28

# PLC Stop param block is fixed 16 bytes; the tail is the 9-character
# ASCII tag "P_PROGRAM" (a Siemens legacy convention; not negotiable).
STOP_PARAM_SIZE = 16
STOP_TAG = b"P_PROGRAM"
STOP_TAG_LENGTH = 9

# PI service tags. The Wireshark dissector treats the tag as arbitrary
# ASCII up to 254 chars; real Simatic Manager sends these three.
PI_WARM_RESTART = "P_PROGRAM"
PI_COLD_START = "_GARB"
PI_MEMORY_RESET = "_MRES"
PI_DELETE = "_DELE"
PI_INSERT = "_INSE"
MAX_DELETE_BLOCKS = 16
S7_ERROR_CLASS_APP = 0x81
S7_ERROR_CODE_UNSUPPORTED = 0x04
S7_ERROR_CODE_OBJECT_DOES_NOT_EXIST = 0x0A
S7_ERROR_CLASS_CPU_STATE = 0x83
S7_ERROR_CODE_CPU_STATE_CONFLICT = 0x04

# Map ASCII tag → PlcRunController method name. Looked up by the
# handler after scanning the PI-service block for one of the known
# strings.
_TAG_ACTION = {
    PI_WARM_RESTART: "warm_start",
    PI_COLD_START: "cold_start",
    PI_MEMORY_RESET: "memory_reset",
}

# BUG #2 fix: STEP 7 PI-service (_INSE/_DELE) block identifiers use the
# same MC7 block-type codes as download filenames (08=OB, 0A=DB, 0C=FC,
# 0E=FB).  The existing "0A/0B/0D/0F/11" entries use the block-list
# subfunction codes sent by python-snap7 test helpers; both sets are kept
# so real STEP 7 and test helpers both work.
_DELETE_TYPE_MAP = {
    b"08": BlockInfo.TYPE_OB,   # OB — STEP 7 MC7 type code
    b"0A": BlockInfo.TYPE_OB,   # OB — block-list / test-helper code
    b"0B": BlockInfo.TYPE_DB,   # DB — block-list / test-helper code
    b"0C": BlockInfo.TYPE_FC,   # FC — STEP 7 MC7 type code
    b"0D": BlockInfo.TYPE_FC,   # FC — block-list / test-helper code
    b"0E": BlockInfo.TYPE_FB,   # FB — STEP 7 MC7 type code
    b"0F": BlockInfo.TYPE_FB,   # FB — block-list / test-helper code
}

_INSERT_TYPE_MAP = {
    b"08": BlockInfo.TYPE_OB,   # OB — STEP 7 MC7 type code
    b"0A": BlockInfo.TYPE_OB,   # OB — block-list / test-helper code
    b"0B": BlockInfo.TYPE_DB,   # DB — block-list / test-helper code
    b"0C": BlockInfo.TYPE_FC,   # FC — STEP 7 MC7 type code
    b"0D": BlockInfo.TYPE_FC,   # FC — block-list / test-helper code
    b"0E": BlockInfo.TYPE_FB,   # FB — STEP 7 MC7 type code
    b"0F": BlockInfo.TYPE_FB,   # FB — block-list / test-helper code
    b"11": BlockInfo.TYPE_UDT,  # UDT — block-list / test-helper code
    b"12": BlockInfo.TYPE_UDT,  # UDT — STEP 7 MC7 type code
}

_PENDING_TO_BLOCK_INFO_TYPE = {
    block_download.BLOCK_TYPE_OB: BlockInfo.TYPE_OB,
    block_download.BLOCK_TYPE_DB: BlockInfo.TYPE_DB,
    block_download.BLOCK_TYPE_FC: BlockInfo.TYPE_FC,
    block_download.BLOCK_TYPE_FB: BlockInfo.TYPE_FB,
    block_download.BLOCK_TYPE_UDT: BlockInfo.TYPE_UDT,
}

# SDB is not in BlockInfo (no TYPE_SDB constant).  In STEP 7 _INSE PI-service
# blocks the SDB type code is "0B" which maps to BlockInfo.TYPE_DB in
# _INSERT_TYPE_MAP — the same code STEP 7 uses for SDB download filenames.
# A separate lookup is used to detect this case.
_SDB_PENDING_KEY_BLOCK_TYPE = block_download.BLOCK_TYPE_SDB

_BLOCK_INFO_TO_PENDING_TYPE = dict(
    (value, key) for key, value in _PENDING_TO_BLOCK_INFO_TYPE.items())

_CODE_BLOCK_INFO_TYPES = frozenset((
    BlockInfo.TYPE_OB,
    BlockInfo.TYPE_FC,
    BlockInfo.TYPE_FB,
    BlockInfo.TYPE_UDT,
))

_LIVE_GETTERS = {
    BlockInfo.TYPE_OB: "getOB",
    BlockInfo.TYPE_DB: "getDB",
    BlockInfo.TYPE_FC: "getFC",
    BlockInfo.TYPE_FB: "getFB",
    BlockInfo.TYPE_UDT: "getUDT",
}

_LIVE_ADDERS = {
    BlockInfo.TYPE_OB: "addOB",
    BlockInfo.TYPE_DB: "addDB",
    BlockInfo.TYPE_FC: "addFC",
    BlockInfo.TYPE_FB: "addFB",
    BlockInfo.TYPE_UDT: "addUDT",
}

_LIVE_REMOVERS = {
    BlockInfo.TYPE_OB: "removeOB",
    BlockInfo.TYPE_DB: "removeDB",
    BlockInfo.TYPE_FC: "removeFC",
    BlockInfo.TYPE_FB: "removeFB",
    BlockInfo.TYPE_UDT: "removeUDT",
}

_LIVE_ITERATORS = {
    BlockInfo.TYPE_OB: "allOBs",
    BlockInfo.TYPE_DB: "allDBs",
    BlockInfo.TYPE_FC: "allFCs",
    BlockInfo.TYPE_FB: "allFBs",
    BlockInfo.TYPE_UDT: "allUDTs",
}

_BLOCK_INFO_FLAGS = {
    BlockInfo.TYPE_OB: {"getOBInfo": True},
    BlockInfo.TYPE_FC: {"getFCInfo": True},
    BlockInfo.TYPE_FB: {"getFBInfo": True},
    BlockInfo.TYPE_DB: {"getDBInfo": True},
    BlockInfo.TYPE_UDT: {"getUDTInfo": True},
}


class PlcControlError(Exception):
    """Malformed PLC Control / Stop PDU."""


class PlcControlRequest(str):
    """String-like PI service name with optional decoded arguments."""

    def __new__(cls, pi_service, block_identifiers=()):
        obj = str.__new__(cls, pi_service)
        obj.block_identifiers = tuple(block_identifiers)
        return obj


class PlcControlBlockIdentifier(object):
    """Decoded 8-byte PLC Control block identifier."""

    __slots__ = ("block_type", "block_number", "filesystem")

    def __init__(self, block_type, block_number, filesystem):
        self.block_type = block_type
        self.block_number = block_number
        self.filesystem = filesystem

    def to_block_info(self):
        return BlockInfo(self.block_type, self.block_number)


class PlcRunController(object):
    """Minimal run-state tracker the handlers mutate.

    The server main loop can subclass or replace this with something
    that talks to awlsim's ``AwlSimServer.setRunState``. The handlers
    themselves only call the four action methods below and read
    ``state``.
    """

    STATE_RUN = "run"
    STATE_STOP = "stop"
    STATE_MEMRESET = "memreset"

    __slots__ = ("state", "cpu", "_pending_rebuild")

    def __init__(self, state=STATE_RUN, cpu=None):
        self.state = state
        self.cpu = cpu
        self._pending_rebuild = False

    def stop(self):
        self.state = self.STATE_STOP

    def warm_start(self):
        self._rebuild_cpu_if_pending()
        self.state = self.STATE_RUN

    def cold_start(self):
        self._rebuild_cpu_if_pending()
        self.state = self.STATE_RUN

    def memory_reset(self):
        self.state = self.STATE_MEMRESET

    def delete_blocks(self, block_infos):
        return _remove_blocks_from_cpu(self.cpu, block_infos)

    @property
    def is_running(self):
        return self.state == self.STATE_RUN

    def can_activate_at_scan_boundary(self, targets, cpu):
        return False

    @property
    def has_pending_rebuild(self):
        return self._pending_rebuild

    def mark_rebuild_pending(self):
        self._pending_rebuild = True

    def _rebuild_cpu_if_pending(self):
        if not self._pending_rebuild:
            return
        build = getattr(self.cpu, "build", None)
        if build is not None:
            try:
                build()
            except Exception as exc:
                if not _is_unresolved_call_target_error(exc):
                    raise
                LOG.warning(
                    "live_block_download_pending_rebuild_deferred "
                    "reason=%s",
                    str(exc))
        self._pending_rebuild = False


# ---------------------------------------------------------------------------
# PLC Stop (function 0x29)
# ---------------------------------------------------------------------------

def encode_stop_request(pdu_ref):
    """Build a PLC Stop Job PDU."""
    param = struct.pack(">B5xB", STOP_FUNCTION, STOP_TAG_LENGTH) + STOP_TAG
    header = s7header.encode_job(pdu_ref, len(param), 0)
    return header + param


def encode_stop_response(pdu_ref):
    """Build the empty-param Stop Ack-Data."""
    header = s7header.encode_ack_data(pdu_ref, 0, 0)
    return header


def decode_stop_request(request_pdu):
    """Parse a Stop Job PDU, returning the S7Header."""
    header, param, data = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_JOB:
        raise PlcControlError(
            "PLC Stop expects Job msg_type, got 0x%02X" % header.msg_type)
    if len(param) != STOP_PARAM_SIZE:
        raise PlcControlError(
            "PLC Stop param size %d != %d" % (len(param), STOP_PARAM_SIZE))
    if param[0] != STOP_FUNCTION:
        raise PlcControlError(
            "PLC Stop function must be 0x29, got 0x%02X" % param[0])
    if param[6] != STOP_TAG_LENGTH:
        raise PlcControlError(
            "PLC Stop tag-length byte %d != %d" % (param[6], STOP_TAG_LENGTH))
    if param[7:] != STOP_TAG:
        raise PlcControlError(
            "PLC Stop tag %r != %r" % (bytes(param[7:]), STOP_TAG))
    if data:
        raise PlcControlError(
            "PLC Stop request must have no data section")
    return header


def handle_stop(session, request_pdu, controller):
    """Server-side PLC Stop handler."""
    header = decode_stop_request(request_pdu)
    session.touch()
    controller.stop()
    return encode_stop_response(header.pdu_ref)


# ---------------------------------------------------------------------------
# PLC Control (function 0x28)
# ---------------------------------------------------------------------------

# The 0x28 param block has a 1-byte function, 7 filler bytes (last is
# 0xFD per the Wireshark dissector), 2 bytes big-endian length of the
# PI-service block, and the PI-service block itself. The PI-service
# block's byte layout varies by command but always contains the ASCII
# tag somewhere in the tail; we scan for one of the three known tags
# rather than decoding the full block structure.

CONTROL_HEADER_SIZE = 10  # function + 7 unknown + 2-byte PI length
CONTROL_UNKNOWN_TAIL = 0xFD


def encode_control_request(pdu_ref, pi_service):
    """Build a PLC Control Job PDU.

    ``pi_service`` is the ASCII tag (``P_PROGRAM``, ``_GARB``, ``_MRES``).
    The PI-service block layout we emit is the minimum Simatic Manager
    and python-snap7 accept: 1 byte unknown (0x00), 1 byte length of
    param block (0x00 — empty), 5 bytes unknown (zero), 1 byte tag
    length, then the ASCII tag.
    """
    tag = pi_service.encode("ascii")
    if len(tag) > 254:
        raise PlcControlError("PI service tag too long: %d" % len(tag))
    pi_block = bytes((0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, len(tag))) + tag
    param = (struct.pack(">B6xBH", CONTROL_FUNCTION, CONTROL_UNKNOWN_TAIL,
                         len(pi_block))
             + pi_block)
    header = s7header.encode_job(pdu_ref, len(param), 0)
    return header + param


def encode_control_response(pdu_ref):
    """Ack-Data response for PLC Control (_INSE, _DELE, etc.).

    PLCSIM ground truth (plcsim-selective-download.pcap proxy log):
      param_len=1, data_len=0, errclass=0, errcode=0, param = 0x28

    The 0x28 function-code byte must be echoed in the param section.
    An empty param (param_len=0) causes STEP 7 to treat the response
    as malformed and roll back the block with error 0294:23.
    """
    header = s7header.encode_ack_data(pdu_ref, 1, 0)
    return header + bytes([CONTROL_FUNCTION])


def encode_control_error_response(pdu_ref, error_class=S7_ERROR_CLASS_APP,
                                  error_code=S7_ERROR_CODE_UNSUPPORTED):
    return s7header.encode_ack_data(
        pdu_ref, 0, 0,
        error_class=error_class,
        error_code=error_code)


def decode_control_request(request_pdu):
    """Parse a Control Job PDU, returning (header, pi_service_request).

    Recognises the three known PI-service tags and returns the matched
    one. Unrecognised requests get rejected as PlcControlError — the
    caller turns those into an error Ack-Data.
    """
    header, param, data = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_JOB:
        raise PlcControlError(
            "PLC Control expects Job msg_type, got 0x%02X" % header.msg_type)
    if len(param) < CONTROL_HEADER_SIZE:
        raise PlcControlError(
            "PLC Control param too short: %d" % len(param))
    if param[0] != CONTROL_FUNCTION:
        raise PlcControlError(
            "PLC Control function must be 0x28, got 0x%02X" % param[0])
    param_block_length = struct.unpack(">H", param[8:10])[0]
    param_block_start = CONTROL_HEADER_SIZE
    param_block_end = param_block_start + param_block_length
    if param_block_end > len(param):
        raise PlcControlError(
            "PLC Control parameter block length %d exceeds param len %d"
            % (param_block_length, len(param)))
    if data:
        raise PlcControlError(
            "PLC Control request must have no data section")

    parameter_block = bytes(param[param_block_start:param_block_end])
    if param_block_end == len(param):
        return header, _decode_legacy_pi_service(parameter_block)

    service_len_offset = param_block_end
    service_len = param[service_len_offset]
    service_start = service_len_offset + 1
    service_end = service_start + service_len
    if service_end != len(param):
        raise PlcControlError(
            "PLC Control service-name length %d mismatches param len %d"
            % (service_len, len(param)))
    try:
        tag = bytes(param[service_start:service_end]).decode("ascii")
    except UnicodeDecodeError:
        raise PlcControlError("PLC Control service name is not ASCII")

    if tag == PI_DELETE:
        return header, PlcControlRequest(
            tag, _decode_delete_parameter_block(parameter_block))
    if tag == PI_INSERT:
        return header, PlcControlRequest(
            tag, _decode_insert_parameter_block(parameter_block))
    if tag in _TAG_ACTION:
        return header, PlcControlRequest(tag)
    raise PlcControlError(
        "PLC Control PI block recognises no known tag: %r" % bytes(param))


def _decode_control_service_name(request_pdu):
    _header, param, data = s7header.split(request_pdu)
    if data or len(param) < CONTROL_HEADER_SIZE:
        raise PlcControlError("PLC Control service name unavailable")
    if param[0] != CONTROL_FUNCTION:
        raise PlcControlError("PLC Control function must be 0x28")
    param_block_length = struct.unpack(">H", param[8:10])[0]
    service_len_offset = CONTROL_HEADER_SIZE + param_block_length
    if service_len_offset >= len(param):
        return None
    service_len = param[service_len_offset]
    service_start = service_len_offset + 1
    service_end = service_start + service_len
    if service_end != len(param):
        raise PlcControlError("PLC Control service-name length mismatch")
    try:
        return bytes(param[service_start:service_end]).decode("ascii")
    except UnicodeDecodeError:
        raise PlcControlError("PLC Control service name is not ASCII")


def _malformed_control_should_clear_staged_download(
        session, request_pdu, service_name):
    if service_name == PI_INSERT:
        return True
    pending = session.pending_download
    if ((pending is None or pending.pending_activation_state is None)
            and not session.has_pending_activations()):
        return False
    try:
        _header, param, _data = s7header.split(request_pdu)
    except s7header.S7HeaderError:
        return False
    if len(param) < CONTROL_HEADER_SIZE:
        return False
    if param[0] != CONTROL_FUNCTION:
        return False
    return True


def _decode_legacy_pi_service(pi_block):
    tag = None
    for candidate in _TAG_ACTION:
        if candidate.encode("ascii") in pi_block:
            tag = candidate
            break
    if tag is None:
        raise PlcControlError(
            "PLC Control PI block recognises no known tag: %r" % pi_block)
    return PlcControlRequest(tag)


def _decode_delete_parameter_block(parameter_block):
    if len(parameter_block) < 2:
        raise PlcControlError("PLC Control _DELE parameter block too short")
    count = parameter_block[0]
    if count < 1:
        raise PlcControlError("PLC Control _DELE block count must be at least 1")
    if count > MAX_DELETE_BLOCKS:
        raise PlcControlError(
            "PLC Control _DELE block count %d exceeds %d"
            % (count, MAX_DELETE_BLOCKS))
    if parameter_block[1] != 0x00:
        raise PlcControlError(
            "PLC Control _DELE unknown byte must be 0x00, got 0x%02X"
            % parameter_block[1])
    expected_len = 2 + count * 8
    if len(parameter_block) != expected_len:
        raise PlcControlError(
            "PLC Control _DELE block list length %d != %d"
            % (len(parameter_block), expected_len))

    identifiers = []
    seen_identifiers = set()
    offset = 2
    for _idx in range(count):
        raw = parameter_block[offset:offset + 8]
        offset += 8
        identifier = _decode_block_identifier(raw, _DELETE_TYPE_MAP, PI_DELETE)
        identifier_key = (
            identifier.block_type,
            identifier.block_number,
            identifier.filesystem)
        if identifier_key in seen_identifiers:
            raise PlcControlError(
                "PLC Control _DELE duplicate block identifier")
        seen_identifiers.add(identifier_key)
        identifiers.append(identifier)
    return tuple(identifiers)


def _decode_delete_identifier(raw):
    return _decode_block_identifier(raw, _DELETE_TYPE_MAP, PI_DELETE)


def _decode_block_identifier(raw, type_map, service_name):
    type_code = bytes(raw[0:2])
    number_ascii = bytes(raw[2:7])
    filesystem = bytes(raw[7:8])
    if type_code not in type_map:
        raise PlcControlError(
            "PLC Control %s unsupported block type: %r"
            % (service_name, type_code))
    if filesystem not in (b"P", b"A", b"B"):
        raise PlcControlError(
            "PLC Control %s unsupported filesystem: %r"
            % (service_name, filesystem))
    if not _is_ascii_digits(number_ascii):
        raise PlcControlError(
            "PLC Control %s bad block number: %r"
            % (service_name, number_ascii))
    return PlcControlBlockIdentifier(
        type_map[type_code], int(number_ascii), filesystem)


def _decode_insert_parameter_block(parameter_block):
    if len(parameter_block) < 2:
        raise PlcControlError("PLC Control _INSE parameter block too short")
    count = parameter_block[0]
    if count < 1:
        raise PlcControlError(
            "PLC Control _INSE block count must be at least 1")
    if count > MAX_DELETE_BLOCKS:
        raise PlcControlError(
            "PLC Control _INSE block count %d exceeds %d"
            % (count, MAX_DELETE_BLOCKS))
    if parameter_block[1] != 0x00:
        raise PlcControlError(
            "PLC Control _INSE unknown byte must be 0x00, got 0x%02X"
            % parameter_block[1])
    expected_len = 2 + count * 8
    if len(parameter_block) != expected_len:
        raise PlcControlError(
            "PLC Control _INSE block list length %d != %d"
            % (len(parameter_block), expected_len))

    identifiers = []
    seen_identifiers = set()
    offset = 2
    for _idx in range(count):
        raw = parameter_block[offset:offset + 8]
        offset += 8
        identifier = _decode_block_identifier(
            raw, _INSERT_TYPE_MAP, PI_INSERT)
        identifier_key = (
            identifier.block_type,
            identifier.block_number,
            identifier.filesystem)
        if identifier_key in seen_identifiers:
            raise PlcControlError(
                "PLC Control _INSE duplicate block identifier")
        seen_identifiers.add(identifier_key)
        identifiers.append(identifier)
    return tuple(identifiers)


def _is_ascii_digits(data):
    return all(0x30 <= byte <= 0x39 for byte in data)


def _remove_blocks_from_cpu(cpu, block_infos):
    missing_block = False
    if cpu is None:
        return missing_block
    for block_info in block_infos:
        if not _block_exists(cpu, block_info):
            missing_block = True
            continue
        try:
            _call_remove_block(cpu, block_info)
        except KeyError:
            missing_block = True
            continue
        except AwlSimError as exc:
            if "not found" in str(exc).lower():
                missing_block = True
                continue
            raise
    return missing_block


def _block_exists(cpu, block_info):
    get_block_infos = getattr(cpu, "getBlockInfos", None)
    if get_block_infos is None:
        return True
    flags = _BLOCK_INFO_FLAGS.get(block_info.blockType)
    if flags is None:
        return True
    try:
        infos = get_block_infos(**flags)
    except TypeError:
        return True
    return any(info.blockType == block_info.blockType
               and info.blockIndex == block_info.blockIndex
               for info in infos)


def _call_remove_block(cpu, block_info):
    remove_block = getattr(cpu, "removeBlock")
    try:
        remove_block(block_info, sanityChecks=False)
    except TypeError:
        remove_block(block_info)


def _activate_pending_db_download(
        session, cpu, identifier, pending_out=None,
        allow_existing_replacement=False):
    pending = session.pending_download
    if pending is None or pending.pending_activation_state is None:
        return False
    if pending.deadline is not None and time.monotonic() > pending.deadline:
        return False
    if pending.block_type != block_download.BLOCK_TYPE_DB:
        return False

    staged = pending.pending_activation_state
    if staged.block_type != block_download.BLOCK_TYPE_DB:
        return False
    if identifier.block_type != BlockInfo.TYPE_DB:
        return False
    if (pending.block_number != identifier.block_number
            or staged.block_number != identifier.block_number):
        return False
    if not _pending_db_download_identifier_matches(pending, staged, identifier):
        return False

    try:
        db_image = bytes(staged.decoded_data_bytes)
    except (TypeError, ValueError):
        return False
    if len(db_image) != staged.observed_mc7_length:
        return False
    if not _install_linear_db(
            cpu, identifier.block_number, db_image,
            allow_existing_replacement=allow_existing_replacement):
        return False
    LOG.warning(
        "live_block_download_activated peer=%r block_type=0x%02X "
        "block_number=%d bytes=%d",
        session.peer_address, staged.block_type, staged.block_number,
        len(db_image))
    block_download.clear_download_exchange(session, pending_out)
    return True


def _pending_db_download_identifier_matches(pending, staged, identifier):
    expected_filenames = _pending_download_filenames(
        pending.block_type, identifier.block_number, identifier.filesystem)
    return (pending.filesystem == identifier.filesystem
            and pending.filename in expected_filenames
            and staged.filename in expected_filenames)


def _db_download_filenames(block_number, filesystem):
    return _pending_download_filenames(
        block_download.BLOCK_TYPE_DB, block_number, filesystem)


def _pending_download_filenames(block_type, block_number, filesystem):
    # Collect all ASCII type codes that resolve to this block_type from both
    # the canonical block-list map and the STEP 7 download-filename map so
    # that filenames using either namespace (e.g. "0D" vs "0C" for FC) are
    # accepted.
    number = ("%05d" % block_number).encode("ascii")
    filenames = []
    seen = set()
    canonical = block_list.TYPE_ASCII_MAP.get(block_type)
    if canonical is not None:
        seen.add(canonical)
        base = canonical + number + filesystem
        filenames.extend((base, b"_" + base))
    for code, bt in block_download.DOWNLOAD_FILENAME_TYPE_MAP.items():
        if bt == block_type and code not in seen:
            seen.add(code)
            base = code + number + filesystem
            filenames.extend((base, b"_" + base))
    return tuple(filenames)


def _activate_pending_code_download(
        session, cpu, identifier, pending_out=None):
    pending = session.pending_download
    if pending is None or pending.pending_activation_state is None:
        return False, True
    if pending.deadline is not None and time.monotonic() > pending.deadline:
        return False, True

    staged = pending.pending_activation_state
    if (_PENDING_TO_BLOCK_INFO_TYPE.get(pending.block_type)
            != identifier.block_type):
        return False, True
    if (_PENDING_TO_BLOCK_INFO_TYPE.get(staged.block_type)
            != identifier.block_type):
        return False, True
    if (pending.block_number != identifier.block_number
            or staged.block_number != identifier.block_number):
        return False, True
    if not _pending_code_download_identifier_matches(
            pending, staged, identifier):
        return False, True
    parse_tree = getattr(staged, "parse_tree", None)
    if parse_tree is None:
        return False, True
    LOG.warning(
        "live_block_download_code_activation_rejected peer=%r "
        "block_type=0x%02X block_number=%d bytes=%d",
        session.peer_address, staged.block_type, staged.block_number,
        staged.observed_mc7_length)
    return False, True


def _pending_code_download_identifier_matches(pending, staged, identifier):
    expected_filenames = _pending_download_filenames(
        pending.block_type, identifier.block_number, identifier.filesystem)
    return (pending.filesystem == identifier.filesystem
            and pending.filename in expected_filenames
            and staged.filename in expected_filenames)


class _ActivationTarget(object):
    __slots__ = ("identifier", "staged", "key")

    def __init__(self, identifier, staged, key):
        self.identifier = identifier
        self.staged = staged
        self.key = key


def _pending_key_for_identifier(session, identifier):
    pending_type = _BLOCK_INFO_TO_PENDING_TYPE.get(identifier.block_type)
    if pending_type is None:
        return None
    return session.pending_activation_key(
        pending_type, identifier.block_number)


def _collect_sdb_insert_keys(session, identifiers):
    """Return the pending-activation keys for all-SDB _INSE identifiers.

    STEP 7 uses block-info code "0B" for both DB (in the block-info
    subfunction) and SDB (in download filenames and _INSE PI-service
    blocks).  When all identifiers resolve to staged SDB activations
    (block_type == BLOCK_TYPE_SDB), return the set of activation keys
    so the caller can clear them.  Returns None if any identifier does
    not match a staged SDB activation.
    """
    keys = []
    for identifier in identifiers:
        # _INSERT_TYPE_MAP[b"0B"] == BlockInfo.TYPE_DB — same wire code
        # that STEP 7 uses for SDB _INSE.  Accept TYPE_DB identifiers
        # whose pending activation is actually an SDB block.
        if identifier.block_type != BlockInfo.TYPE_DB:
            return None
        sdb_key = session.pending_activation_key(
            _SDB_PENDING_KEY_BLOCK_TYPE, identifier.block_number)
        # Check pending_download first (in-flight SDB activation).
        pending = session.pending_download
        if (pending is not None
                and pending.block_type == _SDB_PENDING_KEY_BLOCK_TYPE
                and pending.block_number == identifier.block_number):
            staged = pending.pending_activation_state
            if staged is None:
                return None
        else:
            staged = session.pending_activations.get(sdb_key)
        if staged is None:
            return None
        if staged.block_type != _SDB_PENDING_KEY_BLOCK_TYPE:
            return None
        if staged.deadline is not None and time.monotonic() > staged.deadline:
            return None
        keys.append(sdb_key)
    return keys if keys else None


def _collect_insert_activation_targets(session, identifiers):
    targets = []
    for identifier in identifiers:
        key = _pending_key_for_identifier(session, identifier)
        if key is None:
            return None
        pending = session.pending_download
        if (pending is not None
                and session.pending_activation_key(
                    pending.block_type, pending.block_number) == key):
            staged = pending.pending_activation_state
            if (staged is None
                    or session.pending_activation_key(
                        staged.block_type, staged.block_number) != key):
                return None
            if staged.deadline is None:
                staged.deadline = pending.deadline
        else:
            staged = session.pending_activations.get(key)
        if staged is None:
            # STEP 7 DB disambiguation: STEP 7 uses MC7 type code "0A" for DB
            # in both download filenames and _INSE PI-service block identifiers.
            # _INSERT_TYPE_MAP maps "0A" to TYPE_OB (for test-helper
            # compatibility), which means a real STEP 7 DB _INSE arrives here
            # as identifier.block_type == TYPE_OB but resolves to an OB key
            # that has no staged activation.  When that lookup misses and the
            # identifier resolved from the OB namespace, check whether there is
            # a staged DB activation for the same block number — that is the
            # STEP 7 DB case.
            if identifier.block_type == BlockInfo.TYPE_OB:
                db_key = session.pending_activation_key(
                    block_download.BLOCK_TYPE_DB, identifier.block_number)
                db_staged = session.pending_activations.get(db_key)
                if db_staged is not None:
                    # Re-evaluate with the DB key and a synthetic DB identifier.
                    db_identifier = PlcControlBlockIdentifier(
                        BlockInfo.TYPE_DB,
                        identifier.block_number,
                        identifier.filesystem)
                    if not _staged_activation_matches_identifier(
                            db_staged, db_identifier):
                        return None
                    if (db_staged.deadline is not None
                            and time.monotonic() > db_staged.deadline):
                        return None
                    if _db_image_from_staged_activation(db_staged) is None:
                        return None
                    LOG.warning(
                        "live_block_download_inse_0A_remapped_to_DB "
                        "block_number=%d (STEP 7 MC7 namespace: 0A=DB)",
                        identifier.block_number)
                    targets.append(
                        _ActivationTarget(db_identifier, db_staged, db_key))
                    continue
            return None
        if not _staged_activation_matches_identifier(staged, identifier):
            return None
        if staged.deadline is not None and time.monotonic() > staged.deadline:
            return None
        if identifier.block_type == BlockInfo.TYPE_DB:
            if _db_image_from_staged_activation(staged) is None:
                return None
        elif getattr(staged, "parse_tree", None) is None:
            return None
        targets.append(_ActivationTarget(identifier, staged, key))
    return targets


def _staged_activation_matches_identifier(staged, identifier):
    expected_pending_type = _BLOCK_INFO_TO_PENDING_TYPE.get(
        identifier.block_type)
    if staged.block_type != expected_pending_type:
        return False
    if staged.block_number != identifier.block_number:
        return False
    expected_filenames = _pending_download_filenames(
        staged.block_type, identifier.block_number, identifier.filesystem)
    return (staged.filesystem == identifier.filesystem
            and staged.filename in expected_filenames)


def _db_image_from_staged_activation(staged):
    try:
        db_image = bytes(staged.decoded_data_bytes)
    except (TypeError, ValueError):
        return None
    if len(db_image) != staged.observed_mc7_length:
        return None
    return db_image


def _targets_require_stop(
        controller, cpu, targets, shadow_cpu, boundary_allowed=None):
    if not getattr(controller, "is_running", False):
        return False
    if not _targets_need_scan_boundary(cpu, targets):
        return False
    if boundary_allowed is None:
        boundary_allowed = _controller_allows_scan_boundary(
            controller, cpu, targets)
    if not boundary_allowed:
        return True
    for target in targets:
        if not _run_target_interface_is_safe(cpu, shadow_cpu, target):
            return True
    return False


def _controller_allows_scan_boundary(controller, cpu, targets):
    can_activate = getattr(controller, "can_activate_at_scan_boundary", None)
    if can_activate is None:
        return False
    return bool(can_activate(tuple(targets), cpu))


def _targets_need_scan_boundary(cpu, targets):
    for target in targets:
        block_type = target.identifier.block_type
        block_number = target.identifier.block_number
        if block_type in _CODE_BLOCK_INFO_TYPES:
            return True
        if _live_block_exists(cpu, block_type, block_number):
            return True
    return False


def _targets_can_defer_rebuild(controller, targets):
    if getattr(controller, "is_running", False):
        return False
    if getattr(controller, "mark_rebuild_pending", None) is None:
        return False
    return all(_target_can_defer_rebuild(target) for target in targets)


def _target_can_defer_rebuild(target):
    if target.identifier.block_type == BlockInfo.TYPE_DB:
        return True
    return target.identifier.block_type in _CODE_BLOCK_INFO_TYPES


def _mark_rebuild_pending(controller):
    mark = getattr(controller, "mark_rebuild_pending", None)
    if mark is not None:
        mark()


def _run_target_interface_is_safe(cpu, shadow_cpu, target):
    block_type = target.identifier.block_type
    block_number = target.identifier.block_number
    old_block = _get_live_block(cpu, block_type, block_number)
    if old_block is None:
        return True
    if block_type == BlockInfo.TYPE_DB:
        return _run_db_replacement_interface_is_safe(
            old_block, target.staged)

    new_block = _get_live_block(shadow_cpu, block_type, block_number)
    old_fingerprint = _block_interface_fingerprint(block_type, old_block)
    new_fingerprint = _block_interface_fingerprint(block_type, new_block)
    return (old_fingerprint is not None
            and new_fingerprint is not None
            and old_fingerprint == new_fingerprint)


def _run_db_replacement_interface_is_safe(old_db, staged):
    live_fingerprint = _db_interface_fingerprint(old_db)
    staged_fingerprint = _staged_db_interface_fingerprint(staged)
    return (live_fingerprint is not None
            and staged_fingerprint is not None
            and live_fingerprint == staged_fingerprint)


def _block_interface_fingerprint(block_type, block):
    if block is None:
        return None
    explicit = getattr(block, "interface_fingerprint", None)
    if explicit is not None:
        return ("explicit", explicit)
    if block_type == BlockInfo.TYPE_DB:
        return _db_interface_fingerprint(block)
    if block_type == BlockInfo.TYPE_UDT:
        return _udt_interface_fingerprint(block)
    interface = getattr(block, "interface", None)
    return _code_interface_fingerprint(interface)


def _code_interface_fingerprint(interface):
    if interface is None:
        return None
    names = ("fields_IN", "fields_OUT", "fields_INOUT",
             "fields_STAT", "fields_TEMP")
    field_groups = []
    for name in names:
        fields = getattr(interface, name, None)
        if fields is None:
            return None
        field_groups.append(tuple(_struct_field_fingerprint(field)
                                  for field in fields))
    return (
        "code-interface",
        bool(getattr(interface, "hasInstanceDB", False)),
        getattr(interface, "interfaceFieldCount", None),
        getattr(interface, "staticFieldCount", None),
        getattr(interface, "tempFieldCount", None),
        getattr(interface, "tempAllocation", None),
        tuple(field_groups),
    )


def _db_interface_fingerprint(db):
    if db is None:
        return None
    explicit = getattr(db, "interface_fingerprint", None)
    if explicit is not None:
        return ("explicit", explicit)
    struct = getattr(db, "struct", None)
    struct_fingerprint = _db_struct_fingerprint(struct)
    size = _db_struct_unaligned_size(struct)
    if struct_fingerprint is None or size is None:
        return None
    return ("db-interface", struct_fingerprint, size)


def _udt_interface_fingerprint(udt):
    fields = getattr(udt, "fields", None)
    if fields is not None:
        return ("udt-interface", tuple(
            (str(getattr(field, "dataType", None)),)
            for field in fields))
    return _struct_fingerprint(getattr(udt, "struct", None))


def _staged_db_interface_fingerprint(staged):
    try:
        raw = bytes(staged.interface_bytes)
    except (TypeError, ValueError):
        return None
    try:
        sections = decode_ssb(raw, int(BlockType.DB))
    except Exception:
        return None
    fields = []
    for section in sections:
        for variable in section.variables:
            fields.append((
                variable.data_type,
                variable.byte_offset,
                variable.bit_offset,
            ))
    if not fields:
        return None
    try:
        size = int(staged.observed_mc7_length)
    except (TypeError, ValueError):
        return None
    return ("db-interface", ("db-struct", tuple(fields)), size)


def _db_struct_fingerprint(struct):
    if struct is None:
        return None
    fields = getattr(struct, "fields", None)
    if fields is None:
        return None
    return ("db-struct", tuple(
        _db_struct_field_fingerprint(field) for field in fields))


def _db_struct_field_fingerprint(field):
    offset = getattr(field, "offset", None)
    return (
        str(getattr(field, "dataType", None)),
        getattr(offset, "byteOffset", None),
        getattr(offset, "bitOffset", None),
    )


def _db_struct_unaligned_size(struct):
    get_size = getattr(struct, "getUnalignedSize", None)
    if get_size is None:
        return None
    try:
        return get_size()
    except Exception:
        return None


def _struct_fingerprint(struct):
    if struct is None:
        return None
    fields = getattr(struct, "fields", None)
    if fields is None:
        return None
    field_fingerprints = tuple(_struct_field_fingerprint(field)
                               for field in fields)
    return ("struct", field_fingerprints)


def _struct_field_fingerprint(field):
    offset = getattr(field, "offset", None)
    return (
        str(getattr(field, "dataType", None)),
        getattr(getattr(offset, "byteOffset", None), "__int__", lambda: None)(),
        getattr(getattr(offset, "bitOffset", None), "__int__", lambda: None)(),
        getattr(field, "bitSize", None),
    )


def _db_memory_size(db):
    instance = getattr(db, "structInstance", None)
    memory = getattr(instance, "memory", None)
    if memory is None:
        return None
    get_data = getattr(memory, "getDataBytes", None)
    if get_data is None:
        return None
    try:
        return len(get_data())
    except Exception:
        return None


def _targets_have_unavailable_replacement_snapshot(cpu, targets):
    for target in targets:
        block_type = target.identifier.block_type
        block_number = target.identifier.block_number
        if (cpu is not None
                and _live_block_exists(cpu, block_type, block_number)
                and _get_live_block(cpu, block_type, block_number) is None):
            return True
    return False


def _targets_can_defer_unresolved_calls(targets):
    code_block_types = frozenset((
        BlockInfo.TYPE_OB,
        BlockInfo.TYPE_FC,
        BlockInfo.TYPE_FB,
    ))
    return any(
        target.identifier.block_type in code_block_types
        and getattr(target.staged, "awl_text", None)
        for target in targets)


def _build_activation_shadow(
        cpu, targets, include_existing=True, allow_partial=False,
        allow_unresolved_calls=False):
    target_keys = set((target.identifier.block_type,
                       target.identifier.block_number)
                      for target in targets)
    shadow_cpu = _make_activation_shadow(
        cpu, targets, target_keys, include_existing,
        deferred_targets=None)
    try:
        shadow_cpu.build()
        return shadow_cpu
    except Exception as exc:
        target = _deferable_call_target_from_error(exc)
        instance_db = _deferable_call_instance_db_from_error(exc)
        missing_instance_fb = _deferable_missing_instance_fb_from_error(exc)
        if (not include_existing
                and target is not None
                and target not in target_keys
                and _is_block_info_key(target)
                and _get_live_block(cpu, target[0], target[1]) is not None):
            include_existing = True
            shadow_cpu = _make_activation_shadow(
                cpu, targets, target_keys, include_existing,
                deferred_targets=None)
            try:
                shadow_cpu.build()
                return shadow_cpu
            except Exception as seeded_exc:
                exc = seeded_exc
                target = _deferable_call_target_from_error(exc)
                instance_db = _deferable_call_instance_db_from_error(exc)
                missing_instance_fb = (
                    _deferable_missing_instance_fb_from_error(exc))
        if (not allow_unresolved_calls
                or (target is None and instance_db is None
                    and missing_instance_fb is None)):
            raise exc

    deferred_targets = set()
    deferred_call_dbs = set()
    deferred_missing_instance_fbs = set()
    if target is not None:
        deferred_targets.add(target)
    if instance_db is not None:
        deferred_call_dbs.add(instance_db)
    if missing_instance_fb is not None:
        deferred_missing_instance_fbs.add(missing_instance_fb)
    while True:
        validation_cpu = _make_activation_shadow(
            cpu, targets, target_keys, include_existing,
            deferred_targets=deferred_targets,
            deferred_call_dbs=deferred_call_dbs,
            deferred_missing_instance_fbs=deferred_missing_instance_fbs)
        try:
            validation_cpu.build()
            _require_partial_shadow_targets(shadow_cpu, targets)
            return shadow_cpu
        except Exception as exc:
            target = _deferable_call_target_from_error(exc)
            instance_db = _deferable_call_instance_db_from_error(exc)
            missing_instance_fb = (
                _deferable_missing_instance_fb_from_error(exc))
            if (target is None and instance_db is None
                    and missing_instance_fb is None):
                raise
            if target is not None:
                if target in deferred_targets:
                    raise
                deferred_targets.add(target)
            if instance_db is not None:
                if instance_db in deferred_call_dbs:
                    raise
                deferred_call_dbs.add(instance_db)
            if missing_instance_fb is not None:
                if missing_instance_fb in deferred_missing_instance_fbs:
                    raise
                deferred_missing_instance_fbs.add(missing_instance_fb)


def _build_deferred_activation_commit_shadow(cpu, targets):
    target_keys = set((target.identifier.block_type,
                       target.identifier.block_number)
                      for target in targets)
    shadow_cpu = _make_activation_shadow(
        cpu, targets, target_keys, include_existing=False)
    try:
        shadow_cpu.build()
    except Exception as exc:
        if not _is_unresolved_call_target_error(exc):
            raise
        _require_partial_shadow_targets(shadow_cpu, targets)
    return shadow_cpu


def _make_activation_shadow(
        cpu, targets, target_keys, include_existing, deferred_targets=None,
        deferred_call_dbs=None, deferred_missing_instance_fbs=None):
    sim = AwlSim()
    sim.reset()
    shadow_cpu = sim.getCPU()
    if include_existing:
        _seed_shadow_live_blocks(
            shadow_cpu, cpu, target_keys,
            deferred_targets=deferred_targets,
            deferred_call_dbs=deferred_call_dbs,
            deferred_missing_instance_fbs=deferred_missing_instance_fbs)
    for target in targets:
        _add_staged_activation_to_shadow(
            shadow_cpu, target, cpu,
            deferred_targets=deferred_targets,
            deferred_call_dbs=deferred_call_dbs,
            deferred_missing_instance_fbs=deferred_missing_instance_fbs)
    return shadow_cpu


def _is_unresolved_call_target_error(exc):
    return (_deferable_call_target_from_error(exc) is not None
            or _deferable_call_instance_db_from_error(exc) is not None
            or _deferable_missing_instance_fb_from_error(exc) is not None)


def _deferable_call_target_from_error(exc):
    match = _DEFERABLE_CALL_TARGET_RE.search(str(exc))
    if match is None:
        return None
    block_type_name, block_number_text = match.groups()
    block_type = {
        "FC": BlockInfo.TYPE_FC,
        "FB": BlockInfo.TYPE_FB,
        "SFC": "SFC",
        "SFB": "SFB",
    }[block_type_name]
    return block_type, int(block_number_text)


def _deferable_call_instance_db_from_error(exc):
    match = _DEFERABLE_CALL_INSTANCE_DB_RE.search(str(exc))
    if match is None:
        return None
    return int(match.group(1))


def _deferable_missing_instance_fb_from_error(exc):
    message = str(exc)
    if "Missing DB in function block call" not in message:
        return None
    match = _MISSING_INSTANCE_DB_CALL_RE.search(message)
    if match is None:
        return None
    return int(match.group(1))


def _is_block_info_key(key):
    return isinstance(key[0], int)


def _parse_awl_text(awl_text):
    parser = AwlParser()
    parser.parseData(awl_text.encode(AwlSource.ENCODING))
    return parser.getParseTree()


def _deferred_call_targets_elided_awl(
        awl_text, targets, instance_db_numbers=None,
        missing_instance_fb_numbers=None):
    instance_db_numbers = instance_db_numbers or frozenset()
    missing_instance_fb_numbers = (
        missing_instance_fb_numbers or frozenset())
    lines = []
    for line in awl_text.splitlines(True):
        content = line.rstrip("\r\n")
        ending = line[len(content):]
        match = _CALL_LINE_RE.match(content)
        if match is not None:
            indent, block_type_name, block_number_text = match.groups()
            block_type = {
                "FC": BlockInfo.TYPE_FC,
                "FB": BlockInfo.TYPE_FB,
                "SFC": "SFC",
                "SFB": "SFB",
            }[block_type_name]
            if (block_type, int(block_number_text)) in targets:
                line = indent + "NOP 0" + ending
            else:
                instance_match = _CALL_INSTANCE_DB_LINE_RE.match(content)
                if (instance_match is not None
                        and int(instance_match.group(1))
                        in instance_db_numbers):
                    line = indent + "NOP 0" + ending
                else:
                    missing_instance_match = (
                        _CALL_FB_WITHOUT_INSTANCE_DB_LINE_RE.match(content))
                    if (missing_instance_match is not None
                            and int(missing_instance_match.group(1))
                            in missing_instance_fb_numbers):
                        line = indent + "NOP 0" + ending
        lines.append(line)
    return "".join(lines)


def _require_partial_shadow_targets(shadow_cpu, targets):
    for target in targets:
        identifier = target.identifier
        if identifier.block_type == BlockInfo.TYPE_DB:
            continue
        if _get_live_block(
                shadow_cpu, identifier.block_type,
                identifier.block_number) is None:
            raise PlcControlError("Partial shadow target block missing")


def _seed_shadow_live_blocks(
        shadow_cpu, source_cpu, target_keys, deferred_targets=None,
        deferred_call_dbs=None, deferred_missing_instance_fbs=None):
    if source_cpu is None:
        return
    for block_type, iter_name in _LIVE_ITERATORS.items():
        iterator = getattr(source_cpu, iter_name, None)
        add_block = getattr(shadow_cpu, _LIVE_ADDERS[block_type], None)
        if iterator is None or add_block is None:
            continue
        for block in iterator():
            key = (block_type, getattr(block, "index", None))
            if key in target_keys:
                continue
            if (deferred_targets or deferred_call_dbs
                    or deferred_missing_instance_fbs):
                awl_text = getattr(block, "_quacks7_awl_text", None)
                if awl_text is not None:
                    parse_tree = _parse_awl_text(
                        _deferred_call_targets_elided_awl(
                            awl_text, deferred_targets or frozenset(),
                            deferred_call_dbs,
                            deferred_missing_instance_fbs))
                    shadow_cpu.load(parse_tree, rebuild=False)
                    continue
            add_block(_clone_live_block(block_type, block, cpu=shadow_cpu))


def _add_staged_activation_to_shadow(
        shadow_cpu, target, source_cpu=None, deferred_targets=None,
        deferred_call_dbs=None, deferred_missing_instance_fbs=None):
    identifier = target.identifier
    if identifier.block_type == BlockInfo.TYPE_DB:
        db_image = _db_image_from_staged_activation(target.staged)
        if db_image is None:
            raise PlcControlError("Malformed staged DB activation")
        shadow_cpu.addDB(_make_activation_db(
            shadow_cpu, source_cpu, identifier.block_number, db_image))
        return
    parse_tree = target.staged.parse_tree
    if (deferred_targets or deferred_call_dbs
            or deferred_missing_instance_fbs):
        awl_text = getattr(target.staged, "awl_text", None)
        if awl_text is None:
            raise PlcControlError(
                "Cannot validate deferred CALL without AWL text")
        parse_tree = _parse_awl_text(
            _deferred_call_targets_elided_awl(
                awl_text, deferred_targets or frozenset(),
                deferred_call_dbs,
                deferred_missing_instance_fbs))
    shadow_cpu.load(parse_tree, rebuild=False)


def _make_activation_db(shadow_cpu, source_cpu, db_number, image):
    old_db = _get_live_block(source_cpu, BlockInfo.TYPE_DB, db_number)
    if old_db is not None and _db_is_instance(old_db):
        code_block = getattr(old_db, "codeBlock", None)
        fb_number = getattr(code_block, "index", None)
        shadow_fb = None
        get_fb = getattr(shadow_cpu, "getFB", None)
        if get_fb is not None and fb_number is not None:
            shadow_fb = get_fb(fb_number)
        db = DB(db_number, codeBlock=(
            shadow_fb if shadow_fb is not None else code_block))
        db.allocate()
        _write_db_image(db, image)
        return db
    return _make_linear_db(db_number, image)


def _db_is_instance(db):
    is_instance = getattr(db, "isInstanceDB", None)
    if is_instance is None:
        return bool(getattr(db, "codeBlock", None))
    try:
        return bool(is_instance())
    except Exception:
        return bool(getattr(db, "codeBlock", None))


def _commit_activation_targets(
        cpu, targets, shadow_cpu, rebind_parameters=True):
    if cpu is None:
        return False
    targets = tuple(targets)
    snapshots = {}
    committed = []
    param_snapshots = []
    try:
        for target in targets:
            identifier = target.identifier
            key = (identifier.block_type, identifier.block_number)
            snapshots[key] = _get_live_block(
                cpu, identifier.block_type, identifier.block_number)
        for target in targets:
            identifier = target.identifier
            _remove_live_target(
                cpu, identifier.block_type, identifier.block_number)
        for target in _activation_commit_order(targets):
            identifier = target.identifier
            key = (identifier.block_type, identifier.block_number)
            new_block = _get_live_block(
                shadow_cpu, identifier.block_type, identifier.block_number)
            if new_block is None:
                raise PlcControlError("Shadow target block missing")
            staged = getattr(target, "staged", None)
            _stamp_download_metadata(new_block, staged)
            committed.append(key)
            _add_live_target(cpu, identifier.block_type, new_block)
            # Stamp live clone too; _add_live_target may clone without metadata.
            _stamp_download_metadata(
                _get_live_block(
                    cpu, identifier.block_type, identifier.block_number),
                staged)
        if rebind_parameters:
            _rebind_activation_call_parameters(cpu, committed, param_snapshots)
    except Exception:
        LOG.exception("live_block_download_activation_commit_failed")
        _restore_parameter_bindings(param_snapshots)
        _rollback_activation_commit(cpu, snapshots, committed)
        return False
    return True


def _stamp_download_metadata(block, staged):
    if block is None or staged is None:
        return
    # Stamp declared download lengths onto the block object so that
    # block-info readback (subfunction 0x03) can echo the lengths that
    # STEP 7 declared in the Request-Download (0x1A). Without this,
    # block_list._build_block_info_record estimates lengths from the loaded
    # NOP-stub insns, which do not match the declared lengths.
    declared_mc7 = getattr(staged, "expected_mc7_length", None)
    declared_load = getattr(staged, "expected_load_memory_length", None)
    if declared_mc7 is not None:
        block._quacks7_mc7_length = declared_mc7
    if declared_load is not None:
        block._quacks7_load_memory_length = declared_load
    raw_hdr = getattr(staged, "block_info_header_raw", None)
    if raw_hdr is not None:
        block._quacks7_block_info_raw = raw_hdr
    awl_text = getattr(staged, "awl_text", None)
    if awl_text is not None:
        block._quacks7_awl_text = awl_text


def _activation_commit_order(targets):
    return sorted(
        targets,
        key=lambda target: (
            target.identifier.block_type == BlockInfo.TYPE_DB,))


def _rollback_activation_commit(cpu, snapshots, committed):
    for block_type, block_number in reversed(committed):
        _remove_live_target(cpu, block_type, block_number)
    for (block_type, block_number), old_block in snapshots.items():
        if old_block is not None:
            _restore_live_target(cpu, block_type, block_number, old_block)


def _get_live_block(cpu, block_type, block_number):
    getter_name = _LIVE_GETTERS.get(block_type)
    getter = getattr(cpu, getter_name, None) if getter_name else None
    if getter is None:
        return None
    return getter(block_number)


def _live_block_exists(cpu, block_type, block_number):
    if _get_live_block(cpu, block_type, block_number) is not None:
        return True
    get_block_infos = getattr(cpu, "getBlockInfos", None)
    flags = _BLOCK_INFO_FLAGS.get(block_type)
    if get_block_infos is None or flags is None:
        return False
    try:
        infos = get_block_infos(**flags)
    except TypeError:
        return False
    return any(info.blockType == block_type
               and info.blockIndex == block_number
               for info in infos)


def _remove_live_target(cpu, block_type, block_number):
    remover_name = _LIVE_REMOVERS.get(block_type)
    remover = getattr(cpu, remover_name, None) if remover_name else None
    if remover is not None:
        try:
            remover(block_number)
            return
        except TypeError:
            pass
    remove_block = getattr(cpu, "removeBlock", None)
    if remove_block is not None:
        try:
            _call_remove_block(cpu, BlockInfo(block_type, block_number))
        except (AwlSimError, KeyError):
            pass


def _add_live_target(cpu, block_type, block, clone=True):
    add_name = _LIVE_ADDERS.get(block_type)
    add_block = getattr(cpu, add_name, None) if add_name else None
    if add_block is None:
        raise PlcControlError("CPU cannot add block type %d" % block_type)
    add_block(_clone_live_block(block_type, block, cpu=cpu) if clone else block)


def _clone_live_block(block_type, block, cpu=None):
    if block_type == BlockInfo.TYPE_DB:
        return _clone_db_block(block, cpu=cpu)
    if block_type == BlockInfo.TYPE_UDT:
        return copy.deepcopy(block)
    if block_type in _CODE_BLOCK_INFO_TYPES:
        return _clone_code_block(block, cpu=cpu)
    return copy.deepcopy(block)


def _clone_db_block(block, cpu=None):
    if block is None:
        return None
    if not _db_is_instance(block):
        return copy.deepcopy(block)
    code_block = getattr(block, "codeBlock", None)
    fb_number = getattr(code_block, "index", None)
    target_fb = code_block
    if cpu is not None and fb_number is not None:
        get_fb = getattr(cpu, "getFB", None)
        if get_fb is not None:
            candidate = get_fb(fb_number)
            if candidate is not None:
                target_fb = candidate
    clone = DB(block.index, codeBlock=target_fb)
    clone.allocate()
    memory = getattr(getattr(block, "structInstance", None), "memory", None)
    get_data = getattr(memory, "getDataBytes", None)
    if get_data is not None:
        _write_db_image(clone, bytes(get_data()))
    return clone


def _clone_code_block(block, cpu=None):
    clone = copy.copy(block)
    if hasattr(clone, "sourceRef"):
        clone.sourceRef = None
    if hasattr(block, "insns"):
        clone.insns = [
            _clone_code_instruction(insn, cpu=cpu)
            for insn in block.insns
        ]
        clone.nrInsns = len(clone.insns)
    if hasattr(clone, "resolveLabels"):
        clone.resolveLabels()
    elif hasattr(block, "labels"):
        clone.labels = copy.copy(block.labels)
        clone.nrLabels = len(clone.labels) if clone.labels else 0
    if hasattr(block, "interface"):
        clone.interface = copy.deepcopy(block.interface)
    if hasattr(block, "lstack"):
        clone.lstack = copy.deepcopy(block.lstack)
    return clone


def _clone_code_instruction(insn, cpu=None):
    clone = copy.copy(insn)
    clone.cpu = cpu if cpu is not None else getattr(insn, "cpu", None)
    if hasattr(insn, "parentInfo"):
        clone.parentInfo = copy.copy(insn.parentInfo)
    if hasattr(insn, "ops"):
        clone.ops = [
            _clone_operator_for_instruction(oper, clone)
            for oper in insn.ops
        ]
    if hasattr(insn, "params"):
        clone.params = tuple(
            _clone_parameter_for_instruction(param, clone)
            for param in insn.params)
    clone.finalSetup()
    return clone


def _clone_operator_for_instruction(oper, insn):
    if hasattr(oper, "dup"):
        clone = oper.dup()
    else:
        clone = copy.copy(oper)
    if hasattr(clone, "setInsn"):
        clone.setInsn(insn)
    elif hasattr(clone, "insn"):
        clone.insn = insn
    for attr in ("compound", "dataType"):
        if hasattr(oper, attr):
            setattr(clone, attr, getattr(oper, attr))
    return clone


def _clone_parameter_for_instruction(param, insn):
    clone = copy.copy(param)
    if hasattr(param, "rvalueOp"):
        clone.rvalueOp = _clone_operator_for_instruction(param.rvalueOp, insn)
    if hasattr(param, "scratchSpaceOp"):
        clone.scratchSpaceOp = copy.deepcopy(param.scratchSpaceOp)
    return clone


def _rebind_activation_call_parameters(cpu, committed, snapshots):
    callable_code_types = (BlockInfo.TYPE_OB, BlockInfo.TYPE_FC,
                           BlockInfo.TYPE_FB)
    committed_code_keys = set(
        key for key in committed
        if key[0] in callable_code_types)
    if not committed_code_keys:
        return

    seen_blocks = set()
    code_blocks = []
    for key in committed_code_keys:
        block = _get_live_block(cpu, key[0], key[1])
        if block is not None and hasattr(block, "insns"):
            seen_blocks.add(key)
            code_blocks.append((key, block))
    for key, block in _iter_live_code_blocks(cpu):
        if key not in seen_blocks:
            seen_blocks.add(key)
            code_blocks.append((key, block))

    seen_params = set()
    all_call_insns = getattr(cpu, "allCallInsns", None)
    if all_call_insns is None:
        if code_blocks:
            raise PlcControlError("CPU cannot enumerate CALL instructions")
        return
    for caller_key, block in code_blocks:
        try:
            call_insns = tuple(all_call_insns(block))
        except AwlSimError as exc:
            if _is_unresolved_call_target_error(exc):
                LOG.warning(
                    "live_block_download_rebind_deferred "
                    "block_type=%d block_number=%d reason=unresolved_call",
                    caller_key[0], caller_key[1])
                continue
            raise
        for insn, called_code_block, _called_data_block in call_insns:
            called_key = _live_code_block_key(cpu, called_code_block)
            if (caller_key not in committed_code_keys and
                    called_key not in committed_code_keys):
                continue
            for param in getattr(insn, "params", ()):
                param_key = id(param)
                if param_key in seen_params:
                    continue
                seen_params.add(param_key)
                _snapshot_parameter_binding(snapshots, param)
                param.setInterface(called_code_block.interface)


def _iter_live_code_blocks(cpu):
    for block_type in (BlockInfo.TYPE_OB, BlockInfo.TYPE_FC,
                       BlockInfo.TYPE_FB):
        iterator_name = _LIVE_ITERATORS.get(block_type)
        iterator = getattr(cpu, iterator_name, None) if iterator_name else None
        if iterator is None:
            continue
        for block in iterator():
            if block is None or not hasattr(block, "insns"):
                continue
            yield (block_type, getattr(block, "index", None)), block


def _live_code_block_key(cpu, code_block):
    block_number = getattr(code_block, "index", None)
    if block_number is None:
        return None
    for block_type in (BlockInfo.TYPE_FC, BlockInfo.TYPE_FB,
                       BlockInfo.TYPE_OB):
        block = _get_live_block(cpu, block_type, block_number)
        if block is code_block:
            return block_type, block_number
    return None


def _snapshot_parameter_binding(snapshots, param):
    snapshots.append((
        param,
        getattr(param, "interface", None),
        getattr(param, "isInbound", False),
        getattr(param, "isOutbound", False),
        getattr(param, "lValueDataType", None),
        getattr(param, "lValueStructField", None),
        getattr(param, "interfaceFieldIndex", -1),
    ))


def _restore_parameter_bindings(snapshots):
    for (param, interface, is_inbound, is_outbound, data_type,
         struct_field, field_index) in reversed(snapshots):
        param.interface = interface
        param.isInbound = is_inbound
        param.isOutbound = is_outbound
        param.lValueDataType = data_type
        param.lValueStructField = struct_field
        param.interfaceFieldIndex = field_index


def _restore_live_target(cpu, block_type, block_number, old_block):
    try:
        _add_live_target(cpu, block_type, old_block, clone=False)
        return
    except Exception:
        LOG.exception(
            "live_block_download_activation_restore_failed "
            "block_type=%d block_number=%d",
            block_type, block_number)
    if block_type == BlockInfo.TYPE_DB:
        dbs = getattr(cpu, "_dbs", None)
        if isinstance(dbs, dict):
            dbs[block_number] = old_block
            return
    blocks = getattr(cpu, "blocks", None)
    if isinstance(blocks, dict):
        blocks[(block_type, block_number)] = old_block


def _install_linear_db(
        cpu, db_number, image, allow_existing_replacement=False):
    if cpu is None:
        return False
    old_db = None
    if _db_exists_for_activation(cpu, db_number):
        if not allow_existing_replacement:
            return False
        old_db = _get_db_for_activation(cpu, db_number)
        if old_db is None:
            LOG.warning(
                "live_block_download_replacement_rejected_no_snapshot "
                "block_number=%d",
                db_number)
            return False
        if not _prepare_existing_db_replacement(cpu, db_number):
            return False

    db = _make_linear_db(db_number, image)
    add_db = getattr(cpu, "addDB", None)
    if add_db is not None:
        try:
            add_db(db)
            return True
        except TypeError:
            pass
        except Exception:
            _rollback_partial_db(cpu, db_number)
            _restore_replaced_db(cpu, db_number, old_db)
            LOG.exception(
                "live_block_download_activation_failed block_number=%d",
                db_number)
            return False

    if add_db is None:
        return False
    try:
        try:
            created = add_db(db_number, byte_count=len(image))
        except TypeError:
            created = add_db(db_number, len(image))
        get_db = getattr(cpu, "getDB", None)
        if created is None and get_db is not None:
            created = get_db(db_number)
        if created is not None:
            _write_db_image(created, image)
    except Exception:
        _rollback_partial_db(cpu, db_number)
        _restore_replaced_db(cpu, db_number, old_db)
        LOG.exception(
            "live_block_download_activation_failed block_number=%d",
            db_number)
        return False
    return True


def _prepare_existing_db_replacement(cpu, db_number):
    remove_block = getattr(cpu, "removeBlock", None)
    if remove_block is None:
        return True
    try:
        _call_remove_block(cpu, BlockInfo(BlockInfo.TYPE_DB, db_number))
    except Exception:
        LOG.exception(
            "live_block_download_replacement_delete_failed block_number=%d",
            db_number)
        return False
    return True


def _rollback_partial_db(cpu, db_number):
    block_info = BlockInfo(BlockInfo.TYPE_DB, db_number)
    remove_db = getattr(cpu, "removeDB", None)
    if remove_db is not None:
        try:
            remove_db(db_number)
        except Exception:
            LOG.exception(
                "live_block_download_activation_db_rollback_failed "
                "block_number=%d",
                db_number)

    remove_block = getattr(cpu, "removeBlock", None)
    if remove_block is not None:
        try:
            _call_remove_block(cpu, block_info)
            return
        except Exception:
            LOG.exception(
                "live_block_download_activation_rollback_failed "
                "block_number=%d",
                db_number)

    dbs = getattr(cpu, "_dbs", None)
    if isinstance(dbs, dict):
        dbs.pop(db_number, None)


def _restore_replaced_db(cpu, db_number, old_db):
    if old_db is None:
        return
    add_db = getattr(cpu, "addDB", None)
    if add_db is not None:
        try:
            add_db(old_db)
            return
        except Exception:
            LOG.exception(
                "live_block_download_replacement_restore_failed "
                "block_number=%d",
                db_number)
    dbs = getattr(cpu, "_dbs", None)
    if isinstance(dbs, dict):
        dbs[db_number] = old_db


def _get_db_for_activation(cpu, db_number):
    get_db = getattr(cpu, "getDB", None)
    if get_db is None:
        return None
    return get_db(db_number)


def _db_exists_for_activation(cpu, db_number):
    if _get_db_for_activation(cpu, db_number) is not None:
        return True

    get_block_infos = getattr(cpu, "getBlockInfos", None)
    if get_block_infos is None:
        return False
    try:
        infos = get_block_infos(**_BLOCK_INFO_FLAGS[BlockInfo.TYPE_DB])
    except TypeError:
        return False
    return any(info.blockType == BlockInfo.TYPE_DB
               and info.blockIndex == db_number
               for info in infos)


def _pending_insert_targets_existing_db(session, cpu, identifier):
    if cpu is None or identifier.block_type != BlockInfo.TYPE_DB:
        return False
    pending = session.pending_download
    if pending is None or pending.pending_activation_state is None:
        return False
    if pending.block_number != identifier.block_number:
        return False
    staged = pending.pending_activation_state
    if pending.block_type != block_download.BLOCK_TYPE_DB:
        return False
    if staged.block_type != block_download.BLOCK_TYPE_DB:
        return False
    if not _pending_db_download_identifier_matches(pending, staged, identifier):
        return False
    return _db_exists_for_activation(cpu, identifier.block_number)


def _controller_allows_db_replacement(controller):
    return getattr(controller, "state", None) == PlcRunController.STATE_STOP


def _make_linear_db(db_number, image):
    db = DB(db_number)
    byte_type = AwlDataType.makeByName("BYTE")
    for _byte in image:
        db.struct.addField(None, None, byte_type)
    db.allocate()
    _write_db_image(db, image)
    return db


def _write_db_image(db, image):
    memory = db.structInstance.memory
    data = bytearray(image)
    set_data = getattr(memory, "setDataBytes", None)
    if set_data is not None:
        set_data(data)
        return
    memory.getDataBytes()[:len(data)] = data


def _log_inse_reject(session, identifiers, reason, pending_out=None):
    """Log a reject-log record for an _INSE that has no matching staged
    activation, then clear the download exchange.

    Never raises — fail-open.
    """
    try:
        from quacks7.mc7.reject_log import record_reject, STAGE_INSERT_REJECTED
        pending = session.pending_download
        if pending is not None:
            record_reject(
                block_type=pending.block_type,
                block_number=pending.block_number,
                stage=STAGE_INSERT_REJECTED,
                arrived_bytes=bytes(pending.arrived_bytes)
                if pending.arrived_bytes else b"",
                load_memory_length=pending.expected_load_memory_length,
                mc7_length=pending.expected_mc7_length,
            )
        else:
            # Staged in pending_activations, not pending_download.
            for identifier in (identifiers or ()):
                pending_type = _BLOCK_INFO_TO_PENDING_TYPE.get(
                    identifier.block_type)
                if pending_type is None:
                    continue
                key = session.pending_activation_key(
                    pending_type, identifier.block_number)
                staged = session.pending_activations.get(key)
                if staged is not None:
                    record_reject(
                        block_type=staged.block_type,
                        block_number=staged.block_number,
                        stage=STAGE_INSERT_REJECTED,
                        arrived_bytes=bytes(staged.decoded_data_bytes)
                        if staged.decoded_data_bytes else b"",
                        load_memory_length=staged.expected_load_memory_length,
                        mc7_length=staged.expected_mc7_length,
                    )
    except Exception:
        LOG.debug("_log_inse_reject failed (non-fatal)", exc_info=True)
    block_download.clear_download_exchange(session, pending_out, reason)


def handle_control(
        session, request_pdu, controller, allow_live_block_download=False,
        pending_out=None):
    """Server-side PLC Control handler (start / cold / memreset)."""
    service_name = None
    try:
        service_name = _decode_control_service_name(request_pdu)
    except PlcControlError:
        pass

    if allow_live_block_download is not True:
        try:
            header = s7header.decode(request_pdu)
        except s7header.S7HeaderError:
            raise
        if service_name == PI_INSERT:
            block_download.clear_download_exchange(
                session, pending_out, "insert_disabled")
            return encode_control_error_response(header.pdu_ref)
        if service_name == PI_DELETE:
            session.touch()
            return encode_control_error_response(header.pdu_ref)

    try:
        header, request = decode_control_request(request_pdu)
    except PlcControlError:
        header = s7header.decode(request_pdu)
        if _malformed_control_should_clear_staged_download(
                session, request_pdu, service_name):
            block_download.clear_download_exchange(
                session, pending_out, "insert_malformed")
        else:
            session.touch()
        return encode_control_error_response(header.pdu_ref)
    session.touch()
    if request == PI_DELETE:
        # _DELE = "clear load memory" (the two-phase STEP 7 download commit).
        # PLCSIM always acks success (param=0x28, no error) regardless of
        # whether the block is present on the CPU — _DELE is not a CPU-block
        # deletion; it is STEP 7 telling the PLC "I'm done with load memory".
        # Returning 0x810a ("object does not exist") here caused 0294:23
        # because STEP 7 read it as "block not activated" and rolled back.
        # Best-effort attempt to remove from CPU; ignore the result.
        block_infos = [identifier.to_block_info()
                       for identifier in request.block_identifiers]
        if hasattr(controller, "delete_blocks"):
            controller.delete_blocks(block_infos)
        elif hasattr(controller, "removeBlock"):
            _remove_blocks_from_cpu(controller, block_infos)
        else:
            _remove_blocks_from_cpu(
                getattr(controller, "cpu", None), block_infos)
    elif request == PI_INSERT:
        identifiers = request.block_identifiers
        cpu = getattr(controller, "cpu", None)
        # SDB activation is a no-op: accept, log, and clear staged state.
        sdb_keys = _collect_sdb_insert_keys(session, identifiers)
        if sdb_keys is not None:
            for sdb_key in sdb_keys:
                session.pending_activations.pop(sdb_key, None)
            block_download.clear_download_exchange(session, pending_out)
            LOG.warning(
                "live_sdb_insert_accepted peer=%r blocks=%d "
                "(SDB hardware config stored but not applied)",
                session.peer_address, len(sdb_keys))
            return encode_control_response(header.pdu_ref)
        targets = _collect_insert_activation_targets(session, identifiers)
        if not targets:
            _log_inse_reject(
                session, identifiers, "insert_rejected",
                pending_out=pending_out)
            return encode_control_error_response(header.pdu_ref)
        if _targets_have_unavailable_replacement_snapshot(cpu, targets):
            block_download.clear_download_exchange(
                session, pending_out, "insert_replacement_snapshot")
            return encode_control_error_response(header.pdu_ref)
        boundary_allowed = None
        if (getattr(controller, "is_running", False)
                and _targets_need_scan_boundary(cpu, targets)):
            boundary_allowed = _controller_allows_scan_boundary(
                controller, cpu, targets)
            if not boundary_allowed:
                block_download.clear_download_exchange(
                    session, pending_out, "insert_stop_required")
                return encode_control_error_response(
                    header.pdu_ref,
                    error_class=S7_ERROR_CLASS_CPU_STATE,
                    error_code=S7_ERROR_CODE_CPU_STATE_CONFLICT)
        defer_rebuild = _targets_can_defer_rebuild(controller, targets)
        try:
            if defer_rebuild:
                shadow_cpu = _build_deferred_activation_commit_shadow(
                    cpu, targets)
            else:
                shadow_cpu = _build_activation_shadow(
                    cpu, targets,
                    include_existing=True,
                    allow_partial=False,
                    allow_unresolved_calls=True)
        except Exception:
            LOG.exception("live_block_download_activation_shadow_failed")
            block_download.clear_download_exchange(
                session, pending_out, "insert_shadow_failed")
            return encode_control_error_response(header.pdu_ref)
        if _targets_require_stop(
                controller, cpu, targets, shadow_cpu,
                boundary_allowed=boundary_allowed):
            block_download.clear_download_exchange(
                session, pending_out, "insert_stop_required")
            return encode_control_error_response(
                header.pdu_ref,
                error_class=S7_ERROR_CLASS_CPU_STATE,
                error_code=S7_ERROR_CODE_CPU_STATE_CONFLICT)
        if not _commit_activation_targets(
                cpu, targets, shadow_cpu,
                rebind_parameters=not defer_rebuild):
            block_download.clear_download_exchange(
                session, pending_out, "insert_commit_failed")
            return encode_control_error_response(header.pdu_ref)
        if defer_rebuild:
            _mark_rebuild_pending(controller)
        LOG.warning(
            "live_block_download_activated peer=%r blocks=%d",
            session.peer_address, len(targets))
        block_download.clear_download_exchange(session, pending_out)
    else:
        action_name = _TAG_ACTION[request]
        getattr(controller, action_name)()
    return encode_control_response(header.pdu_ref)
