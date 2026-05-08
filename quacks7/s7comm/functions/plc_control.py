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
import struct
import time

from awlsim.common.blockinfo import BlockInfo
from awlsim.common.exceptions import AwlSimError
from awlsim.core.datablocks import DB
from awlsim.core.datatypes import AwlDataType
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download


LOG = logging.getLogger(__name__)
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

# Map ASCII tag → PlcRunController method name. Looked up by the
# handler after scanning the PI-service block for one of the known
# strings.
_TAG_ACTION = {
    PI_WARM_RESTART: "warm_start",
    PI_COLD_START: "cold_start",
    PI_MEMORY_RESET: "memory_reset",
}

_DELETE_TYPE_MAP = {
    b"0A": BlockInfo.TYPE_OB,
    b"0B": BlockInfo.TYPE_DB,
    b"0D": BlockInfo.TYPE_FC,
    b"0F": BlockInfo.TYPE_FB,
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

    __slots__ = ("state", "cpu")

    def __init__(self, state=STATE_RUN, cpu=None):
        self.state = state
        self.cpu = cpu

    def stop(self):
        self.state = self.STATE_STOP

    def warm_start(self):
        self.state = self.STATE_RUN

    def cold_start(self):
        self.state = self.STATE_RUN

    def memory_reset(self):
        self.state = self.STATE_MEMRESET

    def delete_blocks(self, block_infos):
        return _remove_blocks_from_cpu(self.cpu, block_infos)

    @property
    def is_running(self):
        return self.state == self.STATE_RUN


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
    """Ack-Data response for PLC Control. Spec says a 1-byte param of
    0x00 follows the function byte; Wireshark and real CPUs both emit
    an empty param block, so we do the same.
    """
    header = s7header.encode_ack_data(pdu_ref, 0, 0)
    return header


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
    if pending is None or pending.pending_activation_state is None:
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
        identifier = _decode_delete_identifier(raw)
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
    type_code = bytes(raw[0:2])
    number_ascii = bytes(raw[2:7])
    filesystem = bytes(raw[7:8])
    if type_code not in _DELETE_TYPE_MAP:
        raise PlcControlError(
            "PLC Control _DELE unsupported block type: %r" % type_code)
    if filesystem not in (b"P", b"A", b"B"):
        raise PlcControlError(
            "PLC Control _DELE unsupported filesystem: %r" % filesystem)
    if not _is_ascii_digits(number_ascii):
        raise PlcControlError(
            "PLC Control _DELE bad block number: %r" % number_ascii)
    return PlcControlBlockIdentifier(
        _DELETE_TYPE_MAP[type_code], int(number_ascii), filesystem)


def _decode_insert_parameter_block(parameter_block):
    if len(parameter_block) < 2:
        raise PlcControlError("PLC Control _INSE parameter block too short")
    count = parameter_block[0]
    if count != 1:
        raise PlcControlError(
            "PLC Control _INSE block count %d != 1" % count)
    if parameter_block[1] != 0x00:
        raise PlcControlError(
            "PLC Control _INSE unknown byte must be 0x00, got 0x%02X"
            % parameter_block[1])
    if len(parameter_block) != 10:
        raise PlcControlError(
            "PLC Control _INSE block list length %d != 10"
            % len(parameter_block))

    identifier = _decode_delete_identifier(parameter_block[2:10])
    if identifier.block_type != BlockInfo.TYPE_DB:
        raise PlcControlError(
            "PLC Control _INSE supports DB identifiers only")
    return (identifier,)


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


def _activate_pending_db_download(session, cpu, identifier, pending_out=None):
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
    if not _install_linear_db(cpu, identifier.block_number, db_image):
        return False
    LOG.warning(
        "live_block_download_activated peer=%r block_type=0x%02X "
        "block_number=%d bytes=%d",
        session.peer_address, staged.block_type, staged.block_number,
        len(db_image))
    block_download.clear_download_exchange(session, pending_out)
    return True


def _pending_db_download_identifier_matches(pending, staged, identifier):
    expected_filenames = _db_download_filenames(
        identifier.block_number, identifier.filesystem)
    return (pending.filesystem == identifier.filesystem
            and pending.filename in expected_filenames
            and staged.filename in expected_filenames)


def _db_download_filenames(block_number, filesystem):
    number = ("%05d" % block_number).encode("ascii")
    base = b"0B" + number + filesystem
    return (base, b"_" + base)


def _install_linear_db(cpu, db_number, image):
    if cpu is None:
        return False
    if _db_exists_for_activation(cpu, db_number):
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
        LOG.exception(
            "live_block_download_activation_failed block_number=%d",
            db_number)
        return False
    return True


def _rollback_partial_db(cpu, db_number):
    block_info = BlockInfo(BlockInfo.TYPE_DB, db_number)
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


def _db_exists_for_activation(cpu, db_number):
    get_db = getattr(cpu, "getDB", None)
    if get_db is not None:
        existing = get_db(db_number)
        if existing is not None:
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


def handle_control(
        session, request_pdu, controller, allow_live_block_download=True,
        pending_out=None):
    """Server-side PLC Control handler (start / cold / memreset)."""
    service_name = None
    try:
        service_name = _decode_control_service_name(request_pdu)
    except PlcControlError:
        pass

    if not allow_live_block_download:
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
        block_infos = [identifier.to_block_info()
                       for identifier in request.block_identifiers]
        if hasattr(controller, "delete_blocks"):
            missing_block = bool(controller.delete_blocks(block_infos))
        elif hasattr(controller, "removeBlock"):
            missing_block = _remove_blocks_from_cpu(controller, block_infos)
        else:
            missing_block = _remove_blocks_from_cpu(
                getattr(controller, "cpu", None), block_infos)
        if missing_block:
            return encode_control_error_response(
                header.pdu_ref,
                error_code=S7_ERROR_CODE_OBJECT_DOES_NOT_EXIST)
    elif request == PI_INSERT:
        if not _activate_pending_db_download(
                session, getattr(controller, "cpu", None),
                request.block_identifiers[0], pending_out=pending_out):
            block_download.clear_download_exchange(
                session, pending_out, "insert_rejected")
            return encode_control_error_response(header.pdu_ref)
    else:
        action_name = _TAG_ACTION[request]
        getattr(controller, action_name)()
    return encode_control_response(header.pdu_ref)
