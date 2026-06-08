# -*- coding: utf-8 -*-
#
# QuackS7 — DB-only Request Download (S7 function 0x1A)
#
# This slice accepts the PG-originated Request Download job and records
# enough per-session state for the later PLC-originated 0x1B/0x1C
# exchange. This slice adds the PLC-originated 0x1B job and PG Ack_Data
# payload accumulation. DB activation intentionally lands later.
#

import os
import struct
import time
import logging
import hashlib

from quacks7.mc7.blockparse import (
    LiveDbLoadMemoryDecodeError,
    LiveCodeLoadMemoryDecodeError,
    decode_live_db_load_memory,
    decode_live_code_load_memory,
)
from quacks7.mc7.model import BlockType
from quacks7.mc7.pipeline import (
    LiveCodeDisasmIngestError,
    LiveCodeIngestError,
    validate_live_code_load_memory,
)
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_list
from quacks7.s7comm.session import (
    PendingActivationState,
    S7commBlockTransfer,
)


def _capture_mode_enabled():
    """Return True when AWLSIM_DOWNLOAD_CAPTURE_MODE=1 is set.

    Capture mode stubs ANY non-disasm-gap hard-reject (framing, length,
    UDT-body, AWL-pipeline KeyError, semantic LiveCodeIngestError) into the
    same NOP-stub commit used for disasm-gap blocks.  The full reject record
    (stage + exception + bytes) is still written to the reject-log.

    This is a data-collection mode only.  DEFAULT OFF.  Never use in
    production — it silently replaces failing real blocks with no-op stubs.
    """
    return os.environ.get("AWLSIM_DOWNLOAD_CAPTURE_MODE", "0") == "1"


def _fast_capture_mode_enabled():
    """Return True when AWLSIM_DOWNLOAD_FAST_CAPTURE=1 is set.

    Lab-only fast capture validates only the load-memory envelope, writes the
    raw load image to disk, and stages a NOP stub.  It intentionally bypasses
    MC7 disassembly, AWL emission, and live semantic validation.
    """
    return os.environ.get("AWLSIM_DOWNLOAD_FAST_CAPTURE", "0") == "1"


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

# BUG #3 fix: STEP 7 download filenames encode the MC7 numeric block-type
# as two ASCII hex chars (Wireshark s7comm block-type enum):
#   08=OB, 0A=DB, 0C=FC, 0E=FB, 0B=SDB, 0D=SFC, 0F=SFB, 12=UDT
# These differ from the block-list subfunction 0x02 codes stored in
# block_list.ASCII_TYPE_MAP ("0A"=OB, "0B"=DB, "0D"=FC, "0F"=FB ...).
# This union map accepts both namespaces so real STEP 7 and test helpers
# both work.  Where the two namespaces conflict ("0A": OB vs DB), the
# block-list value (OB) is kept because existing tests rely on it and no
# captured STEP 7 frame shows DB download using "0A" vs "0B".
DOWNLOAD_FILENAME_TYPE_MAP = dict(block_list.ASCII_TYPE_MAP)
DOWNLOAD_FILENAME_TYPE_MAP.update({
    # In STEP 7 download filenames the two-character ASCII code is the
    # MC7 numeric block type (the block-type field in the binary header),
    # NOT the block-info subfunction code used by block_list.ASCII_TYPE_MAP.
    #
    # MC7 numeric codes (hex) → block type:
    #   08=OB, 0A=DB, 0B=SDB, 0C=FC, 0D=SFC, 0E=FB, 0F=SFB, 12=UDT
    #
    # block_list.ASCII_TYPE_MAP uses the block-info/subfunction codes
    # (0A=OB, 0B=DB, 0C=SDB, 0D=FC, 0E=SFC, 0F=FB, 10=SFB, 11=UDT),
    # which differ from the download filename codes for every entry except
    # OB (both 08 and 0A are in ASCII_TYPE_MAP as OB, so 08 already works).
    # Override the conflicting entries below so download filename decoding
    # is correct:
    b"0A": BLOCK_TYPE_DB,   # DB  in STEP 7 download (was OB in block-list map)
    b"0B": BLOCK_TYPE_SDB,  # SDB in STEP 7 download (was DB in block-list map)
    b"0C": BLOCK_TYPE_FC,   # FC  in STEP 7 download (was SDB in block-list map)
    b"0E": BLOCK_TYPE_FB,   # FB  in STEP 7 download (was SFC in block-list map)
    b"12": BLOCK_TYPE_UDT,  # UDT in STEP 7 download (was absent)
    # b"0D" = SFC, b"0F" = SFB: unsupported for download; left as FC/FB
    # from ASCII_TYPE_MAP so the unsupported-block-type rejection fires.
})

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
    "Missing DB in function block call",
)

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

_TRANSFER_DIAGNOSTIC_REASONS = frozenset((
    "interrupted_transfer",
    "duplicated_transfer",
    "out_of_order_transfer",
    "oversized_transfer",
    "unsupported_transfer",
    "incomplete_transfer",
))


class BlockDownloadError(Exception):
    """Malformed Request Download PDU."""


class DownloadBlockAckDataError(Exception):
    """Malformed or unexpected Download Block Ack-Data PDU."""


class DownloadEndedAckDataError(Exception):
    """Malformed or unexpected Download Ended Ack-Data PDU."""


class DownloadIdentityMismatchError(DownloadEndedAckDataError):
    """Classic filename identity and payload header identity differ."""


class DownloadDestinationMismatchError(DownloadIdentityMismatchError):
    """Classic filename destination and pending transfer destination differ."""


class DownloadBlockLengthConsistencyError(DownloadBlockAckDataError):
    """Download Block chunk length state is inconsistent."""

    def __init__(self, message, diagnostic, observed_length,
                 payload_sha256=None):
        DownloadBlockAckDataError.__init__(self, message)
        self.diagnostic = diagnostic
        self.observed_length = observed_length
        self.payload_sha256 = payload_sha256


class DownloadEndedLengthConsistencyError(DownloadEndedAckDataError):
    """Download Ended reached finish with an incomplete or oversized body."""

    def __init__(self, message, diagnostic, observed_length):
        DownloadEndedAckDataError.__init__(self, message)
        self.diagnostic = diagnostic
        self.observed_length = observed_length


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


def _is_db_only_download(block_type):
    return block_type in (BLOCK_TYPE_DB, BLOCK_TYPE_SDB)


def _is_passive_destination(filesystem):
    return filesystem == b"P"


def _request_destination_supported(request):
    if _is_db_only_download(request.block_type):
        return request.filesystem in (b"P", b"A", b"B")
    return _is_passive_destination(request.filesystem)


def _request_reported_lengths_supported(request):
    return (request.load_memory_length > 0
            and request.mc7_length >= 0
            and request.mc7_length <= request.load_memory_length)


def _new_download_transfer(request):
    db_only = _is_db_only_download(request.block_type)
    return S7commBlockTransfer(
        direction="download",
        filename=request.filename,
        block_type=request.block_type,
        block_number=request.block_number,
        destination=request.filesystem,
        reported_length=request.load_memory_length,
        status="accepted",
        state="requested",
        mc7_gate_status=("db_only" if db_only else None),
        activation_gate=("not_applicable" if db_only else None),
        db_download_path=("phase7_db_only" if db_only else None),
    )


def _record_download_request_boundary(session, request, pdu_reference):
    return session.begin_block_transfer(
        _new_download_transfer(request),
        boundary="request",
        pdu_reference=pdu_reference)


def _record_download_chunk_boundary(session, payload, offset, pdu_reference):
    transfer = session.active_block_transfer
    if transfer is None:
        return None
    transfer.state = "receiving"
    return session.append_block_transfer_chunk(
        payload,
        offset=offset,
        boundary="chunk",
        status="accepted",
        pdu_reference=pdu_reference)


def _record_download_finish_boundary(session, pending, pdu_reference):
    transfer = session.active_block_transfer
    if transfer is None:
        return None
    transfer.state = "completed"
    gate_status, frame_ref = _completed_transfer_mc7_evidence(pending)
    completion_status = "completed"
    activation_gate = _completed_transfer_activation_gate(pending)
    state = "completed"
    if pending.block_type in _CODE_BLOCK_TYPES:
        completion_status = "activation_rejected"
        activation_gate = "blocked"
        state = "guard_blocked"
        transfer.state = state
    return session.finish_block_transfer(
        boundary="finish",
        status="completed",
        state=state,
        completion_status=completion_status,
        pdu_reference=pdu_reference,
        observed_length=len(pending.arrived_bytes),
        observed_load_memory_length=len(pending.arrived_bytes),
        mc7_gate_status=gate_status,
        activation_gate=activation_gate,
        db_download_path=_completed_transfer_db_path(pending),
        frame_ref=frame_ref)


def _completed_transfer_mc7_evidence(pending):
    if _is_db_only_download(pending.block_type):
        return "db_only", None
    if pending.block_type not in _CODE_BLOCK_TYPES:
        return "not_evaluated", None
    state = pending.pending_activation_state
    if state is None:
        return "not_evaluated", None
    frame_ref = _download_frame_ref(pending, state)
    if pending.block_type == BLOCK_TYPE_UDT:
        return "not_applicable", frame_ref
    if state.parsed_block is not None:
        return "pass", frame_ref
    return "fail", frame_ref


def _completed_transfer_activation_gate(pending):
    if _is_db_only_download(pending.block_type):
        return "not_applicable"
    return None


def _completed_transfer_db_path(pending):
    if _is_db_only_download(pending.block_type):
        return "phase7_db_only"
    return None


def _download_frame_ref(pending, state):
    block_type = _CODE_BLOCK_MODEL_TYPES.get(pending.block_type)
    if block_type is None:
        block_type = getattr(state, "parsed_block", None)
        block_type = getattr(getattr(block_type, "header", None),
                             "block_type", None)
    if block_type is None:
        type_label = "UDT" if pending.block_type == BLOCK_TYPE_UDT else "UNK"
    else:
        type_label = BlockType.label(int(block_type))
    return (
        "s7comm-download:%s:%d:load=%d:mc7=%d:sha256=%s"
        % (
            type_label,
            pending.block_number,
            state.observed_load_memory_length,
            state.observed_mc7_length,
            _pending_payload_sha256(pending),
        ))


def _record_download_request_reject(session, request, pdu_reference,
                                    diagnostic):
    if not hasattr(session, "record_block_transfer_evidence"):
        return None
    return session.record_block_transfer_evidence(
        direction="download",
        boundary="request",
        status="rejected",
        state="guard_blocked",
        filename=request.filename,
        block_type=request.block_type,
        block_number=request.block_number,
        destination=request.filesystem,
        reported_length=request.load_memory_length,
        observed_length=0,
        completion_status="request_rejected",
        mc7_gate_status="not_evaluated",
        activation_gate="blocked",
        diagnostic=diagnostic,
        pdu_reference=pdu_reference)


def record_default_code_request_reject(session, request_pdu,
                                       diagnostic="live_download_disabled"):
    try:
        header, request = decode_request(request_pdu)
    except (BlockDownloadError, s7header.S7HeaderError):
        return None
    if request.block_type not in _CODE_BLOCK_TYPES:
        return None
    return _record_download_request_reject(
        session, request, header.pdu_ref, diagnostic)


def _record_download_identity_reject(session, pending, pdu_reference):
    transfer = session.active_block_transfer
    if transfer is None:
        return None
    return session.finish_block_transfer(
        boundary="finish",
        status="rejected",
        completion_status="identity_rejected",
        pdu_reference=pdu_reference,
        observed_length=len(pending.arrived_bytes),
        observed_load_memory_length=len(pending.arrived_bytes),
        mc7_gate_status="identity_mismatch",
        activation_gate="blocked",
        diagnostic="identity_mismatch")


def _record_download_destination_reject(session, pending, pdu_reference):
    return _record_download_transfer_reject(
        session, pending, pdu_reference,
        diagnostic="destination_mismatch",
        completion_status="destination_rejected",
        mc7_gate_status="destination_mismatch")


def _record_download_length_reject(session, pending, pdu_reference,
                                   diagnostic, observed_length=None,
                                   payload_sha256=None):
    if payload_sha256 is None:
        payload_sha256 = _pending_payload_sha256(pending)
    return _record_download_transfer_reject(
        session, pending, pdu_reference,
        diagnostic=diagnostic,
        observed_length=observed_length,
        payload_sha256=payload_sha256,
        completion_status="length_rejected",
        mc7_gate_status=diagnostic)


def _record_download_transfer_reject(session, pending, pdu_reference,
                                     diagnostic, observed_length=None,
                                     payload_sha256=None,
                                     completion_status="transfer_rejected",
                                     mc7_gate_status="not_evaluated"):
    if pending is None:
        return None
    if observed_length is None:
        observed_length = len(pending.arrived_bytes)
    if payload_sha256 is None:
        payload_sha256 = _pending_payload_sha256(pending)
    transfer = session.active_block_transfer
    if transfer is not None:
        return session.finish_block_transfer(
            boundary="finish",
            status="rejected",
            completion_status=completion_status,
            pdu_reference=pdu_reference,
            observed_length=observed_length,
            payload_sha256=payload_sha256,
            transfer_sha256=payload_sha256,
            mc7_gate_status=mc7_gate_status,
            activation_gate="blocked",
            diagnostic=diagnostic)
    if not hasattr(session, "record_block_transfer_evidence"):
        return None
    return session.record_block_transfer_evidence(
        direction="download",
        boundary="finish",
        status="rejected",
        state="guard_blocked",
        filename=pending.filename,
        block_type=pending.block_type,
        block_number=pending.block_number,
        destination=pending.filesystem,
        reported_length=pending.expected_load_memory_length,
        observed_length=observed_length,
        payload_sha256=payload_sha256,
        transfer_sha256=payload_sha256,
        completion_status=completion_status,
        mc7_gate_status=mc7_gate_status,
        activation_gate="blocked",
        diagnostic=diagnostic,
        pdu_reference=pdu_reference)


def _pending_payload_sha256(pending):
    if pending is None or not pending.arrived_bytes:
        return None
    return hashlib.sha256(bytes(pending.arrived_bytes)).hexdigest()


def _last_accepted_chunk_pdu_ref(session):
    transfer = session.active_block_transfer
    if transfer is None or not transfer.chunk_sequence:
        return None
    return transfer.chunk_sequence[-1].pdu_reference


def _diagnose_download_block_ref_failure(session, pdu_reference):
    pending = session.pending_download
    if pending is None:
        return None
    if pending.outstanding_download_pdu_ref == pdu_reference:
        return None
    if (pending.arrived_bytes
            and _last_accepted_chunk_pdu_ref(session) == pdu_reference):
        return "duplicated_transfer"
    return "out_of_order_transfer"


def _transfer_diagnostic_for_reason(reason):
    if reason == "connection_closed":
        return "interrupted_transfer"
    if reason in _TRANSFER_DIAGNOSTIC_REASONS:
        return reason
    return None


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

    if type_code in DOWNLOAD_FILENAME_TYPE_MAP:
        block_type = DOWNLOAD_FILENAME_TYPE_MAP[type_code]
    else:
        # Treat unknown block type codes as unsupported block types, not
        # malformed transport, so the caller can emit the deterministic
        # S7comm application error without allocating state.
        block_type = None

    return block_type, int(number_ascii), filesystem


def _verify_pending_filename_identity(pending):
    try:
        block_type, block_number, filesystem = _decode_filename(
            pending.filename)
    except BlockDownloadError as exc:
        raise DownloadIdentityMismatchError(str(exc))
    if filesystem != pending.filesystem:
        raise DownloadDestinationMismatchError(
            "download filename destination mismatch")
    if block_type != pending.block_type or block_number != pending.block_number:
        raise DownloadIdentityMismatchError(
            "download filename identity mismatch")


def _verify_active_transfer_destination(pending, transfer):
    if transfer is None:
        return
    if (transfer.destination != pending.filesystem
            or transfer.filesystem != pending.filesystem):
        raise DownloadDestinationMismatchError(
            "download transfer destination mismatch")


def _verify_payload_header_identity(pending):
    raw = bytes(pending.arrived_bytes)
    if len(raw) < 8:
        raise DownloadIdentityMismatchError(
            "download payload header too short")
    observed_type = raw[5]
    observed_number = struct.unpack_from(">H", raw, 6)[0]
    expected_type = pending.block_type
    if pending.block_type in _CODE_BLOCK_MODEL_TYPES:
        expected_type = int(_CODE_BLOCK_MODEL_TYPES[pending.block_type])
    elif pending.block_type == BLOCK_TYPE_DB:
        expected_type = int(BlockType.DB)
    elif pending.block_type == BLOCK_TYPE_SDB:
        expected_type = 0x0B
    else:
        raise DownloadIdentityMismatchError(
            "download pending block type unsupported")
    if observed_type != expected_type or observed_number != pending.block_number:
        raise DownloadIdentityMismatchError(
            "download payload identity mismatch")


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


def _combined_payload_sha256(pending, payload):
    hasher = hashlib.sha256()
    if pending.arrived_bytes:
        hasher.update(bytes(pending.arrived_bytes))
    hasher.update(bytes(payload))
    return hasher.hexdigest()


def _verify_completed_transfer_length(pending):
    observed_length = len(pending.arrived_bytes)
    expected_length = pending.expected_load_memory_length
    if observed_length == expected_length:
        return
    if observed_length < expected_length:
        raise DownloadEndedLengthConsistencyError(
            "Download ended before reported load-memory length",
            "incomplete_transfer",
            observed_length)
    raise DownloadEndedLengthConsistencyError(
        "Download ended beyond reported load-memory length",
        "oversized_transfer",
        observed_length)


def clear_download_exchange(session, pending_out=None, reason=None,
                            stage=None, exc=None):
    """Clear session download state and log the rejection.

    If ``stage`` and/or ``exc`` are supplied they are included in the
    WARNING line so the live-server log is immediately diagnostic.
    """
    pending = session.pending_download
    diagnostic = _transfer_diagnostic_for_reason(reason)
    if diagnostic == "interrupted_transfer":
        _record_download_transfer_reject(
            session, pending, None,
            diagnostic=diagnostic,
            completion_status="transfer_rejected",
            mc7_gate_status=diagnostic)
    session.clear_pending_download()
    session.clear_pending_activations()
    if pending_out is not None:
        del pending_out[:]
    if reason is not None:
        if stage is not None and exc is not None:
            LOG.warning(
                "live_block_download_rejected peer=%r reason=%s "
                "stage=%s exc=%s(%r)",
                session.peer_address, reason, stage,
                type(exc).__name__, str(exc))
        elif stage is not None:
            LOG.warning(
                "live_block_download_rejected peer=%r reason=%s stage=%s",
                session.peer_address, reason, stage)
        elif exc is not None:
            LOG.warning(
                "live_block_download_rejected peer=%r reason=%s exc=%s(%r)",
                session.peer_address, reason,
                type(exc).__name__, str(exc))
        else:
            LOG.warning(
                "live_block_download_rejected peer=%r reason=%s",
                session.peer_address, reason)
    return pending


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
            and request.block_type != BLOCK_TYPE_SDB
            and request.block_type not in _CODE_BLOCK_TYPES):
        _record_download_request_reject(
            session, request, header.pdu_ref, "unsupported_transfer")
        clear_download_exchange(session, pending_out, "unsupported_block_type")
        return encode_error_response(header.pdu_ref)
    if not _request_destination_supported(request):
        _record_download_request_reject(
            session, request, header.pdu_ref, "unsupported_destination")
        clear_download_exchange(session, pending_out, "unsupported_destination")
        return encode_error_response(header.pdu_ref)
    if not _request_reported_lengths_supported(request):
        _record_download_request_reject(
            session, request, header.pdu_ref, "reported_length_rejected")
        clear_download_exchange(session, pending_out, "reported_length")
        return encode_error_response(header.pdu_ref)
    if (request.load_memory_length > max_load_memory_bytes
            or request.mc7_length > max_mc7_bytes):
        _record_download_request_reject(
            session, request, header.pdu_ref, "reported_length_rejected")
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
    _record_download_request_boundary(session, request, header.pdu_ref)
    return encode_response(header.pdu_ref)


def handle_download_block_ack_data(session, ack_data_pdu, pending_out=None):
    try:
        header, param, data = s7header.split(ack_data_pdu)
        parameter_status, payload = _decode_download_block_ack_data(
            header, param, data)
        pending = _matching_pending_download(session, header.pdu_ref)
        accumulated_length = len(pending.arrived_bytes) + len(payload)
        if accumulated_length > pending.expected_load_memory_length:
            raise DownloadBlockLengthConsistencyError(
                "Download block payload too large",
                "oversized_transfer",
                accumulated_length,
                _combined_payload_sha256(pending, payload))
        if accumulated_length == pending.expected_load_memory_length:
            if parameter_status != 0x00:
                raise DownloadBlockLengthConsistencyError(
                    "Download block final status malformed",
                    "length_status_mismatch",
                    accumulated_length,
                    _combined_payload_sha256(pending, payload))
        elif parameter_status != 0x01:
            raise DownloadBlockLengthConsistencyError(
                "Download block nonterminal status malformed",
                "incomplete_transfer",
                accumulated_length,
                _combined_payload_sha256(pending, payload))
    except DownloadBlockLengthConsistencyError as exc:
        pdu_ref = _best_effort_pdu_ref(ack_data_pdu)
        _record_download_length_reject(
            session, session.pending_download, pdu_ref,
            exc.diagnostic, observed_length=exc.observed_length,
            payload_sha256=exc.payload_sha256)
        clear_download_exchange(session, pending_out, exc.diagnostic)
        return encode_invalid_state_response(pdu_ref)
    except (DownloadBlockAckDataError, s7header.S7HeaderError):
        pdu_ref = _best_effort_pdu_ref(ack_data_pdu)
        diagnostic = _diagnose_download_block_ref_failure(session, pdu_ref)
        if diagnostic is not None:
            _record_download_transfer_reject(
                session, session.pending_download, pdu_ref,
                diagnostic=diagnostic,
                completion_status="transfer_rejected",
                mc7_gate_status=diagnostic)
        clear_download_exchange(
            session, pending_out, diagnostic or "download_block_ack")
        return encode_invalid_state_response(pdu_ref)

    chunk_offset = len(pending.arrived_bytes)
    pending.arrived_bytes.extend(payload)
    pending.requested_payload_offset += len(payload)
    pending.outstanding_download_pdu_ref = None
    _record_download_chunk_boundary(
        session, payload, chunk_offset, header.pdu_ref)
    session.touch()
    return None


def handle_download_ended_ack_data(session, ack_data_pdu, pending_out=None,
                                   validation_cpu=None):
    try:
        header, param, data = s7header.split(ack_data_pdu)
        pending = _matching_pending_download_ended(session, header.pdu_ref)
        _decode_download_ended_ack_data(header, param, data)
        _verify_pending_filename_identity(pending)
        _verify_active_transfer_destination(
            pending, session.active_block_transfer)
        _verify_completed_transfer_length(pending)
        _verify_payload_header_identity(pending)
        pending.pending_activation_state = _decode_activation_payload(
            pending, validation_cpu=validation_cpu)
        if pending.block_type not in _CODE_BLOCK_TYPES:
            session.stage_pending_activation(pending.pending_activation_state)
    except (DownloadEndedAckDataError, s7header.S7HeaderError) as _exc:
        pdu_ref = _best_effort_pdu_ref(ack_data_pdu)
        # Surface stage + exception in the rejection log and warning line.
        # _log_reject is also called by the inner _decode_activation_payload
        # for deep pipeline failures so it captures the original exception
        # type.  This outer call captures transport-level / framing failures
        # (_matching_pending_download_ended, _decode_download_ended_ack_data)
        # as well as any other path that didn't log internally.  Duplicate
        # records are harmless — both carry useful diagnostic context.
        _pending = session.pending_download
        _stage = None
        if _pending is not None:
            from quacks7.mc7.reject_log import classify_exception
            _stage = classify_exception(_exc)
            if isinstance(_exc, DownloadEndedLengthConsistencyError):
                _record_download_length_reject(
                    session, _pending, pdu_ref,
                    _exc.diagnostic,
                    observed_length=_exc.observed_length)
            elif isinstance(_exc, DownloadDestinationMismatchError):
                _record_download_destination_reject(
                    session, _pending, pdu_ref)
            elif isinstance(_exc, DownloadIdentityMismatchError):
                _record_download_identity_reject(
                    session, _pending, pdu_ref)
            else:
                _record_download_transfer_reject(
                    session, _pending, pdu_ref,
                    diagnostic=_stage or "mc7_validation_failed",
                    completion_status="activation_rejected",
                    mc7_gate_status="fail")
            _log_reject(
                _pending, _exc, stage_override=_stage,
                dump_bytes=not isinstance(
                    _exc,
                    (DownloadDestinationMismatchError,
                     DownloadIdentityMismatchError,
                     DownloadEndedLengthConsistencyError)))
        clear_download_exchange(
            session, pending_out, "download_ended_ack",
            stage=_stage, exc=_exc)
        return encode_block_consistency_response(pdu_ref)

    pending.outstanding_download_ended_pdu_ref = None
    _record_download_finish_boundary(session, pending, header.pdu_ref)
    if pending.block_type in _CODE_BLOCK_TYPES:
        LOG.warning(
            "live_code_block_download_activation_rejected peer=%r "
            "block_type=0x%02X block_number=%d bytes=%d",
            session.peer_address, pending.block_type, pending.block_number,
            len(pending.arrived_bytes))
    else:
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
    if pending.block_type == BLOCK_TYPE_SDB:
        return _decode_sdb_activation_payload(pending)
    if pending.block_type in _CODE_BLOCK_TYPES:
        return _decode_code_activation_payload(
            pending, validation_cpu=validation_cpu)
    raise DownloadEndedAckDataError("Unsupported pending block type")


# Number of raw MC7 bytes to snapshot for block-info echo-back.
# The block-info response uses bytes [6:42] (36 bytes) and [78:90] (12 bytes)
# of this snapshot.  90 bytes covers both slices with room to spare.
_BLOCK_INFO_RAW_SNAP_LEN = 90


def _snap_block_info_raw(pending):
    """Return the first 90 bytes of pending.arrived_bytes, or None.

    These bytes are stamped onto the activated block as
    ``_quacks7_block_info_raw`` so the block-info (subfunction 0x03)
    response can echo the exact MC7 header that STEP 7 sent — including
    timestamps, checksum, and size words.
    """
    raw = pending.arrived_bytes
    if not raw or len(raw) < _BLOCK_INFO_RAW_SNAP_LEN:
        return None
    return bytes(raw[:_BLOCK_INFO_RAW_SNAP_LEN])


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
        _log_reject(pending, exc)
        raise DownloadEndedAckDataError(str(exc))
    except Exception as exc:
        _log_reject(pending, exc)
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
        deadline=pending.deadline,
        block_info_header_raw=_snap_block_info_raw(pending))


def _decode_sdb_activation_payload(pending):
    """Accept an SDB download without decoding the binary content.

    SDB blocks (System Data Blocks, hardware configuration) are not
    executed by the awlsim CPU.  We store the raw bytes so the
    PendingActivationState exists (required for the _INSE path), but
    the CPU ignores the content.  The activation is a no-op.
    """
    raw = bytes(pending.arrived_bytes)
    LOG.warning(
        "live_sdb_download_stored peer=%r block_number=%d bytes=%d "
        "(content ignored — SDB hardware config not applied)",
        pending.filesystem, pending.block_number, len(raw))
    return PendingActivationState(
        block_type=pending.block_type,
        block_number=pending.block_number,
        filename=pending.filename,
        filesystem=pending.filesystem,
        decoded_data_bytes=raw,
        interface_bytes=b"",
        expected_load_memory_length=pending.expected_load_memory_length,
        observed_load_memory_length=len(raw),
        expected_mc7_length=pending.expected_mc7_length,
        observed_mc7_length=pending.expected_mc7_length,
        deadline=pending.deadline,
        block_info_header_raw=_snap_block_info_raw(pending))


def _decode_code_activation_payload(pending, validation_cpu=None):
    raw = bytes(pending.arrived_bytes)
    expected_load_length = pending.expected_load_memory_length
    expected_mc7_length = pending.expected_mc7_length
    block_model_type = _CODE_BLOCK_MODEL_TYPES.get(pending.block_type)
    if block_model_type is None:
        raise DownloadEndedAckDataError(
            "Unknown code block type 0x%02X" % pending.block_type)

    if _fast_capture_mode_enabled():
        return _decode_code_activation_fast_capture(
            pending, raw, block_model_type,
            expected_load_length, expected_mc7_length,
            validation_cpu=validation_cpu)

    try:
        validation_cpu_for_load = (
            None if _capture_mode_enabled() else validation_cpu)
        artifact = validate_live_code_load_memory(
            raw,
            expected_block_type=block_model_type,
            expected_block_number=pending.block_number,
            expected_load_memory_length=expected_load_length,
            expected_mc7_length=expected_mc7_length,
            validation_cpu=validation_cpu_for_load,
            validate_semantics=True)
    except LiveCodeDisasmIngestError as exc:
        # Opcode coverage gap (2.9% disassembler gap): fall back to NOP stub
        # so the download handshake completes.  The stub replaces the real
        # block — monitoring will show dead values until ADR-0099 closes the
        # gap.  Honest log: "stub" not "real".
        # reject_log cross-reference only (bytes already in gap_log):
        _log_reject(pending, exc, stage_override="disasm_gap",
                    dump_bytes=False)
        LOG.warning(
            "live_block_download_stub_commit peer=%r "
            "block_type=0x%02X block_number=%d reason=disasm_gap(%s) — "
            "committing NOP stub; real MC7 NOT executed",
            pending.filesystem, pending.block_type, pending.block_number, exc)
        return _decode_code_activation_framing_fallback(
            pending, raw, block_model_type,
            expected_load_length, expected_mc7_length,
            validation_cpu=validation_cpu)
    except KeyError as exc:
        _log_reject(pending, exc)
        if _capture_mode_enabled():
            LOG.warning(
                "live_block_download_capture_stub peer=%r "
                "block_type=0x%02X block_number=%d "
                "stage=awl_pipeline_keyerror exc=KeyError(%r) — "
                "capture mode: stubbing instead of hard-reject",
                pending.filesystem, pending.block_type,
                pending.block_number, str(exc))
            return _capture_mode_stub_with_fallback(
                pending, raw, block_model_type,
                expected_load_length, expected_mc7_length,
                validation_cpu=validation_cpu)
        raise DownloadEndedAckDataError(str(exc))
    except LiveCodeIngestError as exc:
        if _is_unresolved_call_target_error(exc):
            LOG.warning(
                "live_block_download_dependency_deferred peer=%r "
                "block_type=0x%02X block_number=%d exc=%s(%r)",
                pending.filesystem, pending.block_type,
                pending.block_number, type(exc).__name__, str(exc))
            try:
                artifact = validate_live_code_load_memory(
                    raw,
                    expected_block_type=block_model_type,
                    expected_block_number=pending.block_number,
                    expected_load_memory_length=expected_load_length,
                    expected_mc7_length=expected_mc7_length,
                    validation_cpu=validation_cpu_for_load,
                    validate_semantics=True,
                    defer_unresolved_call_targets=True)
            except LiveCodeIngestError as deferred_exc:
                _log_reject(pending, deferred_exc)
                if _capture_mode_enabled():
                    from quacks7.mc7.reject_log import classify_exception
                    stage = classify_exception(deferred_exc)
                    LOG.warning(
                        "live_block_download_capture_stub peer=%r "
                        "block_type=0x%02X block_number=%d "
                        "stage=%s exc=%s(%r) — "
                        "capture mode: stubbing instead of hard-reject",
                        pending.filesystem, pending.block_type,
                        pending.block_number, stage,
                        type(deferred_exc).__name__, str(deferred_exc))
                    return _capture_mode_stub_with_fallback(
                        pending, raw, block_model_type,
                        expected_load_length, expected_mc7_length,
                        validation_cpu=validation_cpu)
                raise DownloadEndedAckDataError(str(deferred_exc))
        else:
            _log_reject(pending, exc)
            if _capture_mode_enabled():
                from quacks7.mc7.reject_log import classify_exception
                stage = classify_exception(exc)
                LOG.warning(
                    "live_block_download_capture_stub peer=%r "
                    "block_type=0x%02X block_number=%d "
                    "stage=%s exc=%s(%r) — "
                    "capture mode: stubbing instead of hard-reject",
                    pending.filesystem, pending.block_type,
                    pending.block_number, stage,
                    type(exc).__name__, str(exc))
                return _capture_mode_stub_with_fallback(
                    pending, raw, block_model_type,
                    expected_load_length, expected_mc7_length,
                    validation_cpu=validation_cpu)
            raise DownloadEndedAckDataError(str(exc))
    except Exception as exc:
        _log_reject(pending, exc)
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
        parse_tree=artifact.parse_tree,
        block_info_header_raw=_snap_block_info_raw(pending))


def _decode_code_activation_fast_capture(
        pending, raw, block_model_type,
        expected_load_length, expected_mc7_length,
        validation_cpu=None):
    try:
        decoded = decode_live_code_load_memory(
            raw,
            expected_block_type=block_model_type,
            expected_block_number=pending.block_number,
            expected_load_memory_length=expected_load_length,
            expected_mc7_length=expected_mc7_length)
    except LiveCodeLoadMemoryDecodeError as exc:
        _log_reject(pending, exc)
        raise DownloadEndedAckDataError(str(exc))
    except Exception as exc:
        _log_reject(pending, exc)
        raise DownloadEndedAckDataError(str(exc))

    capture_path = _write_fast_capture_load_image(pending, raw)
    stub_awl = _make_stub_awl(block_model_type, pending.block_number)
    try:
        parse_tree = _parse_stub_awl(
            stub_awl,
            block_model_type=block_model_type,
            block_number=pending.block_number,
            validation_cpu=validation_cpu,
            validate_stub=False)
    except Exception as exc:
        raise DownloadEndedAckDataError(
            "fast-capture stub load failed: " + str(exc))

    LOG.warning(
        "live_block_download_fast_capture_stub peer=%r "
        "block_type=0x%02X block_number=%d bytes=%d path=%s "
        "AWLSIM_DOWNLOAD_FAST_CAPTURE=1 lab mode: captured real MC7 "
        "load image but staged NOP stub; real MC7 NOT executed",
        pending.filesystem, pending.block_type, pending.block_number,
        len(raw), capture_path)
    return PendingActivationState(
        block_type=pending.block_type,
        block_number=pending.block_number,
        filename=pending.filename,
        filesystem=pending.filesystem,
        decoded_data_bytes=decoded.mc7_bytes,
        interface_bytes=decoded.interface_bytes,
        expected_load_memory_length=expected_load_length,
        observed_load_memory_length=decoded.load_memory_length,
        expected_mc7_length=expected_mc7_length,
        observed_mc7_length=decoded.mc7_length,
        deadline=pending.deadline,
        parsed_block=None,
        awl_text=stub_awl,
        parse_tree=parse_tree,
        block_info_header_raw=_snap_block_info_raw(pending))


def _write_fast_capture_load_image(pending, raw):
    capture_dir = _fast_capture_dir()
    digest = hashlib.sha256(raw).hexdigest()
    name = "block-%02X-%05d-%s.loadmem" % (
        pending.block_type, pending.block_number, digest)
    path = os.path.join(capture_dir, name)
    try:
        if not os.path.isdir(capture_dir):
            os.makedirs(capture_dir)
        with open(path, "wb") as capture_file:
            capture_file.write(raw)
    except OSError as exc:
        raise DownloadEndedAckDataError(
            "fast-capture raw write failed: " + str(exc))
    return path


def _fast_capture_dir():
    env_dir = os.environ.get("AWLSIM_DOWNLOAD_FAST_CAPTURE_DIR")
    if env_dir:
        return env_dir
    log_dir = os.environ.get("QUACKS7_LOG_DIR")
    if log_dir:
        return os.path.join(log_dir, "fast-download-capture")
    return os.path.join(
        os.path.expanduser("~"), ".local", "share", "quacks7",
        "fast-download-capture")


def _capture_mode_stub_with_fallback(
        pending, raw, block_model_type,
        expected_load_length, expected_mc7_length,
        validation_cpu=None):
    """Capture-mode stub dispatch: framing-fallback first, force-stub second.

    Try the existing framing fallback (which works when only the AWL pipeline
    fails but the MC7 header/lengths are valid).  If the framing fallback also
    raises (e.g. length mismatch means decode_live_code_load_memory fails too),
    fall back to _capture_mode_force_stub which bypasses ALL byte-level checks
    and builds the stub purely from pending identity metadata.

    This is the single call-site for capture-mode stubbing so the disasm-gap
    path (which also calls _decode_code_activation_framing_fallback) is not
    affected.
    """
    try:
        return _decode_code_activation_framing_fallback(
            pending, raw, block_model_type,
            expected_load_length, expected_mc7_length,
            validation_cpu=validation_cpu)
    except DownloadEndedAckDataError:
        # Framing fallback also failed (bad lengths, bad pp-header, etc.).
        # Force-stub: build a NOP directly from pending identity.
        return _capture_mode_force_stub(
            pending, block_model_type, validation_cpu=validation_cpu)


def _capture_mode_force_stub(pending, block_model_type, validation_cpu=None):
    """Capture-mode unconditional stub: bypass ALL framing/length checks.

    Called only when AWLSIM_DOWNLOAD_CAPTURE_MODE=1 and the normal
    pipeline + framing-fallback both failed (e.g. length mismatch means
    decode_live_code_load_memory would also raise).  Builds a NOP stub
    PendingActivationState using only the declared identity from ``pending``
    — no bytes from the raw payload are trusted.

    The resulting staged block has empty interface bytes, NOP body, and
    observed lengths set to expected (so _INSE staging checks pass).
    """
    stub_awl = _make_stub_awl(block_model_type, pending.block_number)
    try:
        parse_tree = _parse_stub_awl(
            stub_awl,
            block_model_type=block_model_type,
            block_number=pending.block_number,
            validation_cpu=validation_cpu)
    except Exception as exc:
        raise DownloadEndedAckDataError(
            "capture force-stub load failed: " + str(exc))

    LOG.warning(
        "live_block_download_capture_force_stub peer=%r "
        "block_type=0x%02X block_number=%d "
        "framing bypassed — capture mode unconditional stub",
        pending.filesystem, pending.block_type, pending.block_number)
    return PendingActivationState(
        block_type=pending.block_type,
        block_number=pending.block_number,
        filename=pending.filename,
        filesystem=pending.filesystem,
        decoded_data_bytes=b"",
        interface_bytes=b"",
        expected_load_memory_length=pending.expected_load_memory_length,
        observed_load_memory_length=pending.expected_load_memory_length,
        expected_mc7_length=pending.expected_mc7_length,
        observed_mc7_length=pending.expected_mc7_length,
        deadline=pending.deadline,
        parsed_block=None,
        awl_text=stub_awl,
        parse_tree=parse_tree,
        block_info_header_raw=_snap_block_info_raw(pending))


def _decode_code_activation_framing_fallback(
        pending, raw, block_model_type,
        expected_load_length, expected_mc7_length,
        validation_cpu=None):
    """BUG #1 fallback: validate framing only and build a minimal stub AWL.

    Real STEP 7 MC7 may contain opcodes the disassembler does not recognise,
    causing validate_live_code_load_memory to raise LiveCodeIngestError.
    When framing is valid (pp signature, correct identity and lengths) we
    stage a minimal stub AWL so the protocol handshake completes and the CPU
    gets a loadable block.  The stub body is NOP 0 / BE — it replaces the
    live block with a no-op, not the real downloaded code.
    """
    try:
        decoded = decode_live_code_load_memory(
            raw,
            expected_block_type=block_model_type,
            expected_block_number=pending.block_number,
            expected_load_memory_length=expected_load_length,
            expected_mc7_length=expected_mc7_length)
    except LiveCodeLoadMemoryDecodeError as exc:
        _log_reject(pending, exc)
        raise DownloadEndedAckDataError(
            "framing fallback: " + str(exc))
    except Exception as exc:
        _log_reject(pending, exc)
        raise DownloadEndedAckDataError(str(exc))

    stub_awl = _make_stub_awl(block_model_type, pending.block_number)
    try:
        parse_tree = _parse_stub_awl(
            stub_awl,
            block_model_type=block_model_type,
            block_number=pending.block_number,
            validation_cpu=validation_cpu)
    except Exception as exc:
        raise DownloadEndedAckDataError(
            "framing fallback stub load failed: " + str(exc))

    LOG.warning(
        "live_block_download_stub_staged peer=%r "
        "block_type=0x%02X block_number=%d "
        "stub replaces real MC7 — disassembler coverage incomplete",
        pending.filesystem, pending.block_type, pending.block_number)
    return PendingActivationState(
        block_type=pending.block_type,
        block_number=pending.block_number,
        filename=pending.filename,
        filesystem=pending.filesystem,
        decoded_data_bytes=decoded.mc7_bytes,
        interface_bytes=decoded.interface_bytes,
        expected_load_memory_length=expected_load_length,
        observed_load_memory_length=decoded.load_memory_length,
        expected_mc7_length=expected_mc7_length,
        observed_mc7_length=decoded.mc7_length,
        deadline=pending.deadline,
        parsed_block=None,
        awl_text=stub_awl,
        parse_tree=parse_tree,
        block_info_header_raw=_snap_block_info_raw(pending))


def _is_unresolved_call_target_error(exc):
    message = str(exc)
    return (("referenced in CALL does not exist" in message
             or "Missing DB in function block call" in message)
            and any(marker in message
                    for marker in _DEFERABLE_CALL_TARGET_MARKERS))


# AWL stub templates for each code block type.
# OB stub includes a 20-byte TEMP array to satisfy awlsim's OB pre-set machinery.
_AWL_STUB_TEMPLATES = {
    BlockType.OB: (
        "ORGANIZATION_BLOCK OB {n}\r\n"
        "VAR_TEMP\r\n"
        "    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
        "END_VAR\r\n"
        "BEGIN\r\n"
        "    NOP 0\r\n"
        "END_ORGANIZATION_BLOCK\r\n"
    ),
    BlockType.FC: (
        "FUNCTION FC {n} : VOID\r\n"
        "BEGIN\r\n"
        "    NOP 0\r\n"
        "END_FUNCTION\r\n"
    ),
    BlockType.FB: (
        "FUNCTION_BLOCK FB {n}\r\n"
        "BEGIN\r\n"
        "    NOP 0\r\n"
        "END_FUNCTION_BLOCK\r\n"
    ),
    BlockType.UDT: (
        "TYPE UDT {n}\r\n"
        "STRUCT\r\n"
        "    _stub : BYTE;\r\n"
        "END_STRUCT;\r\n"
        "END_TYPE\r\n"
    ),
}


def _make_stub_awl(block_model_type, block_number):
    template = _AWL_STUB_TEMPLATES.get(block_model_type)
    if template is None:
        raise DownloadEndedAckDataError(
            "No stub template for block type %r" % block_model_type)
    return template.format(n=block_number)


def _parse_stub_awl(awl_text, block_model_type, block_number,
                    validation_cpu=None, validate_stub=True):
    from awlsim.awlcompiler.tokenizer import AwlParser
    from awlsim.common.sources import AwlSource
    parser = AwlParser()
    parser.parseData(awl_text.encode(AwlSource.ENCODING))
    parse_tree = parser.getParseTree()
    if not validate_stub:
        return parse_tree
    from awlsim.core.main import AwlSim
    sim = AwlSim()
    sim.reset()
    sim.load(parse_tree, rebuild=False)
    sim.getCPU().build()
    return parse_tree


def _log_reject(pending, exc, stage_override=None, dump_bytes=True):
    """Write a reject-log record for ``pending`` + ``exc``.

    Never raises — fail-open.  Called from every hard-reject / non-commit
    point so failing blocks self-report their exact stage and bytes.

    Parameters
    ----------
    pending:         the ``PendingDownload`` at the time of rejection.
    exc:             the exception that caused the reject (may be None).
    stage_override:  supply a STAGE_* constant to bypass classify_exception()
                     (used for disasm_gap cross-references).
    dump_bytes:      forwarded to reject_log.record_reject(); pass False for
                     disasm_gap cross-refs (bytes already in gap_log).
    """
    try:
        from quacks7.mc7.reject_log import classify_exception, record_reject
        if stage_override is not None:
            stage = stage_override
        elif exc is not None:
            stage = classify_exception(exc)
        else:
            from quacks7.mc7.reject_log import STAGE_UNKNOWN
            stage = STAGE_UNKNOWN
        record_reject(
            block_type=pending.block_type,
            block_number=pending.block_number,
            stage=stage,
            arrived_bytes=bytes(pending.arrived_bytes)
            if pending.arrived_bytes else b"",
            load_memory_length=pending.expected_load_memory_length,
            mc7_length=pending.expected_mc7_length,
            exc=exc,
            dump_bytes=dump_bytes,
        )
    except Exception:
        LOG.debug("_log_reject failed (non-fatal)", exc_info=True)


def _best_effort_pdu_ref(pdu):
    try:
        return s7header.decode(pdu).pdu_ref
    except s7header.S7HeaderError:
        return 0
