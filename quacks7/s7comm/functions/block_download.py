# -*- coding: utf-8 -*-
#
# QuackS7 — DB-only Request Download (S7 function 0x1A)
#
# This slice accepts the PG-originated Request Download job and records
# enough per-session state for the later PLC-originated 0x1B/0x1C
# exchange. This slice adds the PLC-originated 0x1B job and PG Ack_Data
# payload accumulation. DB activation intentionally lands later.
#

import struct
import time
import logging

from quacks7.mc7.blockparse import (
    LiveDbLoadMemoryDecodeError,
    decode_live_db_load_memory,
)
from quacks7.mc7.model import BlockType
from quacks7.mc7.pipeline import (
    LiveCodeIngestError,
    validate_live_code_load_memory,
)
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_list
from quacks7.s7comm.session import PendingActivationState


REQUEST_DOWNLOAD_FUNCTION = 0x1A
DOWNLOAD_BLOCK_FUNCTION = 0x1B
DOWNLOAD_ENDED_FUNCTION = 0x1C

BLOCK_TYPE_OB = block_list.BLOCK_TYPE_OB
BLOCK_TYPE_DB = block_list.BLOCK_TYPE_DB
BLOCK_TYPE_SDB = block_list.BLOCK_TYPE_SDB
BLOCK_TYPE_FC = block_list.BLOCK_TYPE_FC
BLOCK_TYPE_SFC = block_list.BLOCK_TYPE_SFC
BLOCK_TYPE_FB = block_list.BLOCK_TYPE_FB
BLOCK_TYPE_SFB = block_list.BLOCK_TYPE_SFB
BLOCK_TYPE_UDT = block_list.BLOCK_TYPE_UDT

S7_ERROR_CLASS_APP = 0x81
S7_ERROR_CODE_UNSUPPORTED = 0x04
S7_ERROR_CLASS_SESSION = 0xD4
S7_ERROR_CODE_INVALID_STATE = 0x01
S7_ERROR_CODE_BLOCK_CONSISTENCY = 0x0A

# S7-300/400 DBs are conventionally capped at 64 KiB minus overhead.
# Keep the default conservative; tests and future config plumbing can
# pass a different ceiling explicitly.
DEFAULT_DOWNLOAD_LOAD_MEMORY_CEILING = 65534
LOG = logging.getLogger(__name__)

_CODE_BLOCK_TYPES = frozenset((
    BLOCK_TYPE_OB,
    BLOCK_TYPE_FC,
    BLOCK_TYPE_FB,
    BLOCK_TYPE_UDT,
))

_CODE_BLOCK_MODEL_TYPES = {
    BLOCK_TYPE_OB: BlockType.OB,
    BLOCK_TYPE_FC: BlockType.FC,
    BLOCK_TYPE_FB: BlockType.FB,
    BLOCK_TYPE_UDT: BlockType.UDT,
}


class BlockDownloadError(Exception):
    """Malformed Request Download PDU."""


class DownloadBlockAckDataError(Exception):
    """Malformed or unexpected Download Block Ack-Data PDU."""


class DownloadEndedAckDataError(Exception):
    """Malformed or unexpected Download Ended Ack-Data PDU."""


class RequestDownloadParam(object):
    __slots__ = (
        "block_type",
        "block_number",
        "filename",
        "filesystem",
        "load_memory_length",
        "mc7_length",
    )

    def __init__(self, block_type, block_number, filename, filesystem,
                 load_memory_length, mc7_length):
        self.block_type = block_type
        self.block_number = block_number
        self.filename = filename
        self.filesystem = filesystem
        self.load_memory_length = load_memory_length
        self.mc7_length = mc7_length


def encode_response(pdu_ref):
    param = bytes((REQUEST_DOWNLOAD_FUNCTION,))
    header = s7header.encode_ack_data(pdu_ref, len(param), 0)
    return header + param


def encode_error_response(pdu_ref, error_class=S7_ERROR_CLASS_APP,
                          error_code=S7_ERROR_CODE_UNSUPPORTED):
    return s7header.encode_ack_data(
        pdu_ref, 0, 0,
        error_class=error_class,
        error_code=error_code)


def encode_invalid_state_response(pdu_ref):
    return encode_error_response(
        pdu_ref,
        error_class=S7_ERROR_CLASS_SESSION,
        error_code=S7_ERROR_CODE_INVALID_STATE)


def encode_block_consistency_response(pdu_ref):
    return encode_error_response(
        pdu_ref,
        error_class=S7_ERROR_CLASS_SESSION,
        error_code=S7_ERROR_CODE_BLOCK_CONSISTENCY)


def encode_download_block_job(session, pdu_ref):
    pending = session.pending_download
    if (pending is None
            or pending.outstanding_download_pdu_ref is not None
            or pending.requested_payload_offset
            >= pending.expected_load_memory_length):
        raise DownloadBlockAckDataError("No pending download chunk to request")

    param = _encode_block_control_param(
        DOWNLOAD_BLOCK_FUNCTION, pending.filename)
    pending.outstanding_download_pdu_ref = pdu_ref
    session.touch()
    return s7header.encode_job(pdu_ref, len(param), 0) + param


def encode_download_ended_job(session, pdu_ref):
    pending = session.pending_download
    if (pending is None
            or pending.outstanding_download_pdu_ref is not None
            or pending.outstanding_download_ended_pdu_ref is not None
            or pending.pending_activation_state is not None
            or len(pending.arrived_bytes)
            != pending.expected_load_memory_length):
        raise DownloadBlockAckDataError("No completed download to end")

    param = _encode_block_control_param(
        DOWNLOAD_ENDED_FUNCTION, pending.filename)
    pending.outstanding_download_ended_pdu_ref = pdu_ref
    session.touch()
    return s7header.encode_job(pdu_ref, len(param), 0) + param


def _encode_block_control_param(function, filename):
    return (struct.pack(">BBHIB", function, 0x00, 0x0000, 0x00000000,
                        len(filename))
            + filename)


def decode_request(request_pdu):
    header, param_bytes, data_bytes = s7header.split(request_pdu)
    if header.msg_type != s7header.S7_TYPE_JOB:
        raise BlockDownloadError(
            "Request Download expects Job msg_type, got 0x%02X"
            % header.msg_type)
    if data_bytes:
        raise BlockDownloadError(
            "Request Download request must have no data section, got %d bytes"
            % len(data_bytes))
    if not param_bytes:
        raise BlockDownloadError("Request Download param empty")
    if param_bytes[0] != REQUEST_DOWNLOAD_FUNCTION:
        raise BlockDownloadError(
            "Request Download function must be 0x1A, got 0x%02X"
            % param_bytes[0])

    request = _decode_block_control_param(param_bytes)
    return header, request


def _decode_block_control_param(param_bytes):
    # STEP7 / Wireshark-shaped block-control parameter:
    #   [func, unk8, unk16, unk32, filename_len, filename, len_len, len_ascii]
    if len(param_bytes) >= 10:
        filename_len = param_bytes[8]
        if filename_len in (8, 9):
            return _decode_with_filename_at(param_bytes, 9, filename_len)

    # python-snap7 minimal shape:
    #   [func, unk8, unk8, unk8, filename_len, filename, len_len, len_ascii]
    if len(param_bytes) >= 6:
        filename_len = param_bytes[4]
        if filename_len in (8, 9):
            return _decode_with_filename_at(param_bytes, 5, filename_len)

    raise BlockDownloadError(
        "Request Download unsupported parameter layout: %d bytes"
        % len(param_bytes))


def _decode_with_filename_at(param_bytes, filename_offset, filename_len):
    filename_end = filename_offset + filename_len
    if filename_end >= len(param_bytes):
        raise BlockDownloadError("Request Download filename truncated")
    filename = bytes(param_bytes[filename_offset:filename_end])
    length_len = param_bytes[filename_end]
    length_start = filename_end + 1
    length_end = length_start + length_len
    if length_end != len(param_bytes):
        raise BlockDownloadError(
            "Request Download length-section mismatch: header %d, buffer %d"
            % (length_len, len(param_bytes) - length_start))

    block_type, block_number, filesystem = _decode_filename(filename)
    load_len, mc7_len = _decode_lengths(param_bytes[length_start:length_end])
    return RequestDownloadParam(
        block_type=block_type,
        block_number=block_number,
        filename=filename,
        filesystem=filesystem,
        load_memory_length=load_len,
        mc7_length=mc7_len)


def _decode_filename(filename):
    if len(filename) == 9 and filename[0:1] == b"_":
        type_code = bytes(filename[1:3]).upper()
        number_ascii = bytes(filename[3:8])
        filesystem = bytes(filename[8:9]).upper()
    elif len(filename) == 8:
        type_code = bytes(filename[0:2]).upper()
        number_ascii = bytes(filename[2:7])
        filesystem = bytes(filename[7:8]).upper()
    else:
        raise BlockDownloadError(
            "Request Download filename wrong size: %d" % len(filename))

    if filesystem not in (b"P", b"A", b"B"):
        raise BlockDownloadError(
            "Request Download unsupported filesystem: %r" % filesystem)
    if not _is_ascii_digits(number_ascii):
        raise BlockDownloadError(
            "Request Download bad block number: %r" % number_ascii)

    if type_code in block_list.ASCII_TYPE_MAP:
        block_type = block_list.ASCII_TYPE_MAP[type_code]
    else:
        # Treat unknown block type codes as unsupported block types, not
        # malformed transport, so the caller can emit the deterministic
        # S7comm application error without allocating state.
        block_type = None

    return block_type, int(number_ascii), filesystem


def _decode_lengths(length_bytes):
    raw = bytes(length_bytes)
    if len(raw) == 13:
        load_ascii = raw[1:7]
        mc7_ascii = raw[7:13]
    elif len(raw) == 6:
        load_ascii = raw
        mc7_ascii = raw
    else:
        raise BlockDownloadError(
            "Request Download length section wrong size: %d" % len(raw))
    if not _is_ascii_digits(load_ascii) or not _is_ascii_digits(mc7_ascii):
        raise BlockDownloadError(
            "Request Download length section is not ASCII decimal: %r" % raw)
    return int(load_ascii), int(mc7_ascii)


def _is_ascii_digits(data):
    return all(0x30 <= b <= 0x39 for b in data)


def clear_download_exchange(session, pending_out=None, reason=None):
    session.clear_pending_download()
    session.clear_pending_activations()
    if pending_out is not None:
        del pending_out[:]
    if reason is not None:
        LOG.warning(
            "live_block_download_rejected peer=%r reason=%s",
            session.peer_address, reason)


def handle(session, request_pdu,
           max_load_memory_bytes=DEFAULT_DOWNLOAD_LOAD_MEMORY_CEILING,
           max_mc7_bytes=None, pending_out=None):
    try:
        header, request = decode_request(request_pdu)
    except BlockDownloadError:
        header = s7header.decode(request_pdu)
        clear_download_exchange(session, pending_out, "malformed_request")
        return encode_error_response(header.pdu_ref)
    if max_mc7_bytes is None:
        max_mc7_bytes = max_load_memory_bytes

    if (request.block_type != BLOCK_TYPE_DB
            and request.block_type not in _CODE_BLOCK_TYPES):
        clear_download_exchange(session, pending_out, "unsupported_block_type")
        return encode_error_response(header.pdu_ref)
    if (request.load_memory_length > max_load_memory_bytes
            or request.mc7_length > max_mc7_bytes):
        clear_download_exchange(session, pending_out, "resource_limit")
        return encode_error_response(header.pdu_ref)
    if session.pending_download is not None:
        clear_download_exchange(session, pending_out, "overlapping_download")
        return encode_error_response(header.pdu_ref)

    session.begin_download(
        block_type=request.block_type,
        block_number=request.block_number,
        filename=request.filename,
        filesystem=request.filesystem,
        expected_load_memory_length=request.load_memory_length,
        expected_mc7_length=request.mc7_length,
        request_pdu_ref=header.pdu_ref)
    return encode_response(header.pdu_ref)


def handle_download_block_ack_data(session, ack_data_pdu, pending_out=None):
    try:
        header, param, data = s7header.split(ack_data_pdu)
        parameter_status, payload = _decode_download_block_ack_data(
            header, param, data)
        pending = _matching_pending_download(session, header.pdu_ref)
        accumulated_length = len(pending.arrived_bytes) + len(payload)
        if accumulated_length > pending.expected_load_memory_length:
            raise DownloadBlockAckDataError("Download block payload too large")
        if accumulated_length == pending.expected_load_memory_length:
            if parameter_status != 0x00:
                raise DownloadBlockAckDataError(
                    "Download block final status malformed")
        elif parameter_status != 0x01:
            raise DownloadBlockAckDataError(
                "Download block nonterminal status malformed")
    except (DownloadBlockAckDataError, s7header.S7HeaderError):
        pdu_ref = _best_effort_pdu_ref(ack_data_pdu)
        clear_download_exchange(session, pending_out, "download_block_ack")
        return encode_invalid_state_response(pdu_ref)

    pending.arrived_bytes.extend(payload)
    pending.requested_payload_offset += len(payload)
    pending.outstanding_download_pdu_ref = None
    session.touch()
    return None


def handle_download_ended_ack_data(session, ack_data_pdu, pending_out=None,
                                   validation_cpu=None):
    try:
        header, param, data = s7header.split(ack_data_pdu)
        pending = _matching_pending_download_ended(session, header.pdu_ref)
        _decode_download_ended_ack_data(header, param, data)
        pending.pending_activation_state = _decode_activation_payload(
            pending, validation_cpu=validation_cpu)
        session.stage_pending_activation(pending.pending_activation_state)
    except (DownloadEndedAckDataError, s7header.S7HeaderError):
        pdu_ref = _best_effort_pdu_ref(ack_data_pdu)
        clear_download_exchange(session, pending_out, "download_ended_ack")
        return encode_block_consistency_response(pdu_ref)

    pending.outstanding_download_ended_pdu_ref = None
    LOG.warning(
        "live_block_download_staged peer=%r block_type=0x%02X "
        "block_number=%d bytes=%d",
        session.peer_address, pending.block_type, pending.block_number,
        len(pending.arrived_bytes))
    session.clear_pending_download()
    session.touch()
    return None


def _decode_download_block_ack_data(header, param, data):
    if header.msg_type != s7header.S7_TYPE_ACK_DATA:
        raise DownloadBlockAckDataError(
            "Download Block response must be Ack-Data")
    if header.error_class or header.error_code:
        raise DownloadBlockAckDataError(
            "Download Block Ack-Data carries error status")
    if (len(param) != 2
            or param[0] != DOWNLOAD_BLOCK_FUNCTION
            or param[1] not in (0x00, 0x01)):
        raise DownloadBlockAckDataError(
            "Download Block Ack-Data parameter malformed")
    if len(data) < 4:
        raise DownloadBlockAckDataError(
            "Download Block Ack-Data envelope truncated")
    payload_len = struct.unpack(">H", data[:2])[0]
    if data[2:4] != b"\x00\xfb":
        raise DownloadBlockAckDataError(
            "Download Block Ack-Data envelope control malformed")
    payload = data[4:]
    if payload_len != len(payload):
        raise DownloadBlockAckDataError(
            "Download Block Ack-Data payload length mismatch")
    return param[1], payload


def _decode_download_ended_ack_data(header, param, data):
    if header.msg_type != s7header.S7_TYPE_ACK_DATA:
        raise DownloadEndedAckDataError(
            "Download Ended response must be Ack-Data")
    if header.error_class or header.error_code:
        raise DownloadEndedAckDataError(
            "Download Ended Ack-Data carries error status")
    if param != bytes((DOWNLOAD_ENDED_FUNCTION,)):
        raise DownloadEndedAckDataError(
            "Download Ended Ack-Data parameter malformed")
    if data:
        raise DownloadEndedAckDataError(
            "Download Ended Ack-Data must not carry data")


def _matching_pending_download(session, pdu_ref):
    pending = session.pending_download
    if pending is None:
        raise DownloadBlockAckDataError("No pending download")
    if pending.deadline is not None and time.monotonic() > pending.deadline:
        raise DownloadBlockAckDataError("Download Block Ack-Data timed out")
    if pending.outstanding_download_pdu_ref != pdu_ref:
        raise DownloadBlockAckDataError("Download Block PDU reference mismatch")
    return pending


def _matching_pending_download_ended(session, pdu_ref):
    pending = session.pending_download
    if pending is None:
        raise DownloadEndedAckDataError("No pending download")
    if pending.deadline is not None and time.monotonic() > pending.deadline:
        raise DownloadEndedAckDataError("Download Ended Ack-Data timed out")
    if pending.outstanding_download_ended_pdu_ref != pdu_ref:
        raise DownloadEndedAckDataError(
            "Download Ended PDU reference mismatch")
    return pending


def _decode_activation_payload(pending, validation_cpu=None):
    if pending.block_type == BLOCK_TYPE_DB:
        return _decode_db_activation_payload(pending)
    if pending.block_type in _CODE_BLOCK_TYPES:
        return _decode_code_activation_payload(
            pending, validation_cpu=validation_cpu)
    raise DownloadEndedAckDataError("Unsupported pending block type")


def _decode_db_activation_payload(pending):
    raw = bytes(pending.arrived_bytes)
    expected_load_length = pending.expected_load_memory_length
    expected_mc7_length = pending.expected_mc7_length
    try:
        decoded = decode_live_db_load_memory(
            raw,
            expected_block_number=pending.block_number,
            expected_load_memory_length=expected_load_length,
            expected_data_length=expected_mc7_length)
    except LiveDbLoadMemoryDecodeError as exc:
        raise DownloadEndedAckDataError(str(exc))
    except Exception as exc:
        raise DownloadEndedAckDataError(str(exc))

    return PendingActivationState(
        block_type=pending.block_type,
        block_number=pending.block_number,
        filename=pending.filename,
        filesystem=pending.filesystem,
        decoded_data_bytes=decoded.data_bytes,
        interface_bytes=decoded.interface_bytes,
        expected_load_memory_length=expected_load_length,
        observed_load_memory_length=decoded.load_memory_length,
        expected_mc7_length=expected_mc7_length,
        observed_mc7_length=decoded.data_length,
        deadline=pending.deadline)


def _decode_code_activation_payload(pending, validation_cpu=None):
    raw = bytes(pending.arrived_bytes)
    expected_load_length = pending.expected_load_memory_length
    expected_mc7_length = pending.expected_mc7_length
    try:
        artifact = validate_live_code_load_memory(
            raw,
            expected_block_type=_CODE_BLOCK_MODEL_TYPES[pending.block_type],
            expected_block_number=pending.block_number,
            expected_load_memory_length=expected_load_length,
            expected_mc7_length=expected_mc7_length,
            validation_cpu=validation_cpu)
    except (KeyError, LiveCodeIngestError) as exc:
        raise DownloadEndedAckDataError(str(exc))
    except Exception as exc:
        raise DownloadEndedAckDataError(str(exc))

    return PendingActivationState(
        block_type=pending.block_type,
        block_number=pending.block_number,
        filename=pending.filename,
        filesystem=pending.filesystem,
        decoded_data_bytes=artifact.mc7_bytes,
        interface_bytes=artifact.interface_bytes,
        expected_load_memory_length=expected_load_length,
        observed_load_memory_length=artifact.load_memory_length,
        expected_mc7_length=expected_mc7_length,
        observed_mc7_length=artifact.mc7_length,
        deadline=pending.deadline,
        parsed_block=artifact.parsed_block,
        awl_text=artifact.awl_text,
        parse_tree=artifact.parse_tree)


def _best_effort_pdu_ref(pdu):
    try:
        return s7header.decode(pdu).pdu_ref
    except s7header.S7HeaderError:
        return 0
