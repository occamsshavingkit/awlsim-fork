# -*- coding: utf-8 -*-
#
# QuackS7 — per-connection S7 session state
#
# Tracks the protocol phase a single TCP connection is in. The server
# advances these fields as it processes CR, CC, Setup-Communication,
# and subsequent jobs. See docs/architecture/05_S7COMM_SERVER.md
# §"Per-connection state".
#

import hashlib
import time

from quacks7.s7comm.errors import ProtocolResult


# COTP lifecycle.
COTP_DISCONNECTED = "disconnected"
COTP_CONNECTED = "connected"

# S7 lifecycle (inside an established COTP connection).
S7_UNAUTHENTICATED = "unauthenticated"
S7_READY = "ready"

# Normalized full-stack session lifecycle.
TRANSPORT_DISCONNECTED = "disconnected"
TRANSPORT_TCP_CONNECTED = "tcp_connected"
TRANSPORT_COTP_CONNECTED = "cotp_connected"
TRANSPORT_SETUP_NEGOTIATED = "setup_negotiated"
TRANSPORT_READY = "ready"
TRANSPORT_CLOSING = "closing"
TRANSPORT_CLOSED = "closed"

CONNECTION_ROLE_CLIENT = "client"
CONNECTION_ROLE_SERVER = "server"
DEFAULT_CONNECTION_ROLE = CONNECTION_ROLE_SERVER

CLIENT_CREDENTIAL_NOT_CONFIGURED = "not_configured"


# PDU length 480 (0x01E0) matches PLCSIM (S7-400 class).
# 240 (0x00F0) is the S7-300 limit and was the last "S7-300 tells" divergence
# in the Setup Communication handshake.
# STEP 7 proposes 480 and PLCSIM grants 480; we must match.
# Source: plcsim-selective-download.pcap proxy log b4fsw5v9x.output line 7.
DEFAULT_PDU_LENGTH = 480
DEFAULT_MAX_AMQ_CALLING = 1
DEFAULT_MAX_AMQ_CALLED = 1


class OutstandingJob(object):
    """Per-session JOB awaiting an ACK or ACK_DATA response."""

    __slots__ = (
        "pdu_reference",
        "operation",
        "expected_msg_types",
        "expected_param_length",
        "expected_data_length",
        "created_at",
        "deadline",
        "direction",
    )

    def __init__(self, pdu_reference, operation, expected_msg_types,
                 expected_param_length, expected_data_length, created_at,
                 deadline, direction):
        self.pdu_reference = pdu_reference
        self.operation = operation
        self.expected_msg_types = tuple(expected_msg_types)
        self.expected_param_length = expected_param_length
        self.expected_data_length = expected_data_length
        self.created_at = created_at
        self.deadline = deadline
        self.direction = direction


class PendingActivationState(object):
    """Decoded block material awaiting activation."""

    __slots__ = (
        "block_type",
        "block_number",
        "filename",
        "filesystem",
        "decoded_data_bytes",
        "interface_bytes",
        "expected_load_memory_length",
        "observed_load_memory_length",
        "expected_mc7_length",
        "observed_mc7_length",
        "deadline",
        "parsed_block",
        "awl_text",
        "parse_tree",
        # First 90 bytes of the raw MC7 load-memory payload as received from
        # STEP 7 in the Download-Block Ack-Data exchange.  Used by the
        # block-info (subfunction 0x03) response to echo the exact timestamps,
        # sizes, and checksum that STEP 7 wrote into the block header.
        # None when the raw bytes are unavailable (legacy path).
        "block_info_header_raw",
    )

    def __init__(self, block_type, block_number, filename,
                 decoded_data_bytes, interface_bytes,
                 expected_load_memory_length, observed_load_memory_length,
                 expected_mc7_length, observed_mc7_length,
                 filesystem=b"P", deadline=None,
                 parsed_block=None, awl_text=None, parse_tree=None,
                 block_info_header_raw=None):
        self.block_type = block_type
        self.block_number = block_number
        self.filename = filename
        self.filesystem = filesystem
        self.decoded_data_bytes = decoded_data_bytes
        self.interface_bytes = interface_bytes
        self.expected_load_memory_length = expected_load_memory_length
        self.observed_load_memory_length = observed_load_memory_length
        self.expected_mc7_length = expected_mc7_length
        self.observed_mc7_length = observed_mc7_length
        self.deadline = deadline
        self.parsed_block = parsed_block
        self.awl_text = awl_text
        self.parse_tree = parse_tree
        self.block_info_header_raw = block_info_header_raw


class PendingDownload(object):
    """Per-session live block-download state.

    0x1B / 0x1C slices append to ``arrived_bytes`` and fill the
    outstanding PDU references.
    """
    __slots__ = (
        "block_type",
        "block_number",
        "filename",
        "filesystem",
        "request_pdu_ref",
        "expected_load_memory_length",
        "expected_mc7_length",
        "requested_payload_offset",
        "arrived_bytes",
        "outstanding_download_pdu_ref",
        "outstanding_download_ended_pdu_ref",
        "pending_activation_state",
        "deadline",
    )

    def __init__(self, block_type, block_number, filename, filesystem,
                 request_pdu_ref,
                 expected_load_memory_length, expected_mc7_length,
                 deadline=None):
        self.block_type = block_type
        self.block_number = block_number
        self.filename = filename
        self.filesystem = filesystem
        self.request_pdu_ref = request_pdu_ref
        self.expected_load_memory_length = expected_load_memory_length
        self.expected_mc7_length = expected_mc7_length
        self.requested_payload_offset = 0
        self.arrived_bytes = bytearray()
        self.outstanding_download_pdu_ref = None
        self.outstanding_download_ended_pdu_ref = None
        self.pending_activation_state = None
        self.deadline = deadline


class S7commTransferChunkEvidence(object):
    """Public-safe evidence for one transfer chunk boundary."""

    __slots__ = (
        "boundary",
        "status",
        "offset",
        "length",
        "sha256",
        "chunk_index",
        "chunk_length",
        "chunk_sha256",
        "pdu_reference",
    )

    def __init__(self, offset=0, length=0, sha256=None, chunk_index=None,
                 pdu_reference=None, boundary="chunk", status="accepted"):
        self.boundary = boundary
        self.status = status
        self.offset = offset
        self.length = length
        self.sha256 = sha256
        self.chunk_index = chunk_index
        self.chunk_length = length
        self.chunk_sha256 = sha256
        self.pdu_reference = pdu_reference

    def as_public_dict(self):
        return _public_dict_from_slots(self)

    to_public_dict = as_public_dict
    to_dict = as_public_dict


class S7commTransferEvidenceRecord(object):
    """Public-safe retained S7comm block transfer evidence."""

    __slots__ = (
        "direction",
        "boundary",
        "status",
        "state",
        "filename",
        "block_type",
        "block_number",
        "destination",
        "filesystem",
        "reported_length",
        "expected_load_memory_length",
        "observed_length",
        "observed_load_memory_length",
        "arrived_length",
        "offset",
        "chunk_index",
        "chunk_length",
        "payload_sha256",
        "chunk_sha256",
        "transfer_sha256",
        "diagnostic",
        "failure_category",
        "category",
        "diagnostic_category",
        "classification",
        "failure_classification",
        "transfer_classification",
        "transfer_failure_category",
        "reason",
        "transaction_boundaries",
        "boundaries",
        "boundary_records",
        "events",
        "chunk_sequence",
        "completion_status",
        "mc7_gate_status",
        "transfer_gate_status",
        "activation_gate",
        "code_activation_gate",
        "activation_gate_status",
        "mc7_code_gate_status",
        "db_download_path",
        "phase7_path",
        "frame_ref",
        "pdu_reference",
        "created_at",
    )

    def __init__(self, **kwargs):
        for name in self.__slots__:
            setattr(self, name, kwargs.get(name))
        if self.filesystem is None:
            self.filesystem = self.destination
        if self.expected_load_memory_length is None:
            self.expected_load_memory_length = self.reported_length
        if self.observed_load_memory_length is None:
            self.observed_load_memory_length = self.observed_length
        if self.arrived_length is None:
            self.arrived_length = self.observed_length
        if self.failure_category is None:
            self.failure_category = self.diagnostic
        if self.category is None:
            self.category = self.diagnostic
        if self.diagnostic_category is None:
            self.diagnostic_category = self.diagnostic
        if self.classification is None:
            self.classification = self.diagnostic
        if self.failure_classification is None:
            self.failure_classification = self.diagnostic
        if self.transfer_classification is None:
            self.transfer_classification = self.diagnostic
        if self.transfer_failure_category is None:
            self.transfer_failure_category = self.diagnostic
        if self.reason is None:
            self.reason = self.diagnostic
        if self.boundaries is None:
            self.boundaries = ()
        if self.boundary_records is None:
            self.boundary_records = self.boundaries
        if self.events is None:
            self.events = self.boundaries
        if self.transaction_boundaries is None:
            if self.boundary is None:
                self.transaction_boundaries = ()
            else:
                self.transaction_boundaries = (self.boundary,)
        if self.chunk_sequence is None:
            self.chunk_sequence = ()
        if self.transfer_sha256 is None:
            self.transfer_sha256 = self.payload_sha256
        if self.transfer_gate_status is None:
            self.transfer_gate_status = self.mc7_gate_status
        if self.activation_gate_status is None:
            self.activation_gate_status = self.code_activation_gate
        if self.mc7_code_gate_status is None:
            self.mc7_code_gate_status = self.code_activation_gate
        if self.phase7_path is None:
            self.phase7_path = self.db_download_path

    def as_public_dict(self):
        return _public_dict_from_slots(self)

    to_public_dict = as_public_dict
    to_dict = as_public_dict


class S7commBlockTransfer(object):
    """In-progress S7comm block transfer state without raw payload retention."""

    __slots__ = (
        "direction",
        "filename",
        "block_type",
        "block_number",
        "destination",
        "filesystem",
        "reported_length",
        "expected_load_memory_length",
        "observed_length",
        "observed_load_memory_length",
        "arrived_length",
        "status",
        "state",
        "completion_status",
        "mc7_gate_status",
        "transfer_gate_status",
        "activation_gate",
        "code_activation_gate",
        "activation_gate_status",
        "mc7_code_gate_status",
        "db_download_path",
        "phase7_path",
        "frame_ref",
        "diagnostic",
        "transaction_boundaries",
        "boundaries",
        "boundary_records",
        "events",
        "chunk_sequence",
        "payload_sha256",
        "transfer_sha256",
        "created_at",
        "updated_at",
        "_payload_hasher",
    )

    def __init__(self, direction, filename, block_type, block_number,
                 destination, reported_length, status="pending",
                 state=None, observed_length=0, completion_status=None,
                 mc7_gate_status=None, activation_gate=None,
                 db_download_path=None, frame_ref=None,
                 diagnostic=None, created_at=None):
        self.direction = direction
        self.filename = filename
        self.block_type = block_type
        self.block_number = block_number
        self.destination = destination
        self.filesystem = destination
        self.reported_length = reported_length
        self.expected_load_memory_length = reported_length
        self.observed_length = observed_length
        self.observed_load_memory_length = observed_length
        self.arrived_length = observed_length
        self.status = status
        self.state = state
        self.completion_status = completion_status
        self.mc7_gate_status = mc7_gate_status
        self.transfer_gate_status = mc7_gate_status
        self.activation_gate = activation_gate
        self.code_activation_gate = activation_gate
        self.activation_gate_status = activation_gate
        self.mc7_code_gate_status = activation_gate
        self.db_download_path = db_download_path
        self.phase7_path = db_download_path
        self.frame_ref = frame_ref
        self.diagnostic = diagnostic
        self.transaction_boundaries = ()
        self.boundaries = ()
        self.boundary_records = ()
        self.events = ()
        self.chunk_sequence = ()
        self.payload_sha256 = None
        self.transfer_sha256 = None
        self.created_at = created_at
        self.updated_at = created_at
        self._payload_hasher = hashlib.sha256()

    def append_chunk_evidence(self, chunk, offset=None, pdu_reference=None,
                              status="accepted"):
        if offset is None:
            offset = self.observed_length
        chunk_bytes = bytes(chunk)
        chunk_hash = hashlib.sha256(chunk_bytes).hexdigest()
        self._payload_hasher.update(chunk_bytes)
        chunk_evidence = S7commTransferChunkEvidence(
            offset=offset,
            length=len(chunk_bytes),
            sha256=chunk_hash,
            chunk_index=len(self.chunk_sequence),
            pdu_reference=pdu_reference,
            status=status,
        )
        self.chunk_sequence = self.chunk_sequence + (chunk_evidence,)
        self.observed_length += len(chunk_bytes)
        self.observed_load_memory_length = self.observed_length
        self.arrived_length = self.observed_length
        self.payload_sha256 = self._payload_hasher.hexdigest()
        self.transfer_sha256 = self.payload_sha256
        return chunk_evidence

    def add_boundary(self, boundary, status=None, pdu_reference=None,
                     observed_length=None, chunk=None, offset=None,
                     diagnostic=None, **kwargs):
        if chunk is not None:
            chunk_evidence = self.append_chunk_evidence(
                chunk, offset=offset, pdu_reference=pdu_reference,
                status=status or "accepted")
            offset = chunk_evidence.offset
            chunk_length = chunk_evidence.length
            chunk_sha256 = chunk_evidence.sha256
            chunk_index = chunk_evidence.chunk_index
        else:
            chunk_length = kwargs.pop("chunk_length", None)
            chunk_sha256 = kwargs.pop("chunk_sha256", None)
            chunk_index = kwargs.pop("chunk_index", None)
        if observed_length is not None:
            self.observed_length = observed_length
            self.observed_load_memory_length = observed_length
            self.arrived_length = observed_length
        if diagnostic is not None:
            self.diagnostic = diagnostic
        if status is not None:
            self.status = status

        record_kwargs = dict(
            direction=self.direction,
            boundary=boundary,
            status=self.status,
            state=self.state,
            filename=self.filename,
            block_type=self.block_type,
            block_number=self.block_number,
            destination=self.destination,
            reported_length=self.reported_length,
            observed_length=self.observed_length,
            offset=offset,
            chunk_index=chunk_index,
            chunk_length=chunk_length,
            chunk_sha256=chunk_sha256,
            payload_sha256=self.payload_sha256,
            transfer_sha256=self.transfer_sha256,
            diagnostic=self.diagnostic,
            transaction_boundaries=self.transaction_boundaries + (boundary,),
            chunk_sequence=self.chunk_sequence,
            completion_status=self.completion_status,
            mc7_gate_status=self.mc7_gate_status,
            activation_gate=self.activation_gate,
            code_activation_gate=self.code_activation_gate,
            db_download_path=self.db_download_path,
            frame_ref=self.frame_ref,
            pdu_reference=pdu_reference,
        )
        record_kwargs.update(kwargs)
        record_kwargs = _sanitize_transfer_record_kwargs(record_kwargs)
        record = S7commTransferEvidenceRecord(**record_kwargs)
        self.transaction_boundaries = record.transaction_boundaries
        self.boundaries = self.boundaries + (record,)
        self.boundary_records = self.boundaries
        self.events = self.boundaries
        return record

    def as_public_dict(self):
        return _public_dict_from_slots(self)

    to_public_dict = as_public_dict
    to_dict = as_public_dict


def _public_dict_from_slots(obj):
    public = {}
    for name in getattr(obj, "__slots__", ()):
        if name.startswith("_"):
            continue
        value = getattr(obj, name)
        if value is not None:
            public[name] = value
    return public


_DROP_TRANSFER_EVIDENCE_VALUE = object()

_TRANSFER_EVIDENCE_COLLECTION_FIELDS = frozenset((
    "transaction_boundaries",
    "boundaries",
    "boundary_records",
    "events",
    "chunk_sequence",
))

_TRANSFER_EVIDENCE_BYTES_FIELDS = frozenset((
    "filename",
    "destination",
    "filesystem",
))

_TRANSFER_RECORD_RAW_PAYLOAD_FIELDS = frozenset((
    "body_bytes",
    "chunk_bytes",
    "mc7_bytes",
    "payload",
    "payload_bytes",
    "raw_bytes",
    "raw_payload",
))

_TRANSFER_EVIDENCE_RAW_FIELD_NAMES = (
    _TRANSFER_RECORD_RAW_PAYLOAD_FIELDS
    | frozenset((
        "arrived_bytes",
        "body",
        "chunk",
        "chunks",
        "data",
        "decoded_data_bytes",
        "interface_bytes",
    ))
)

_TRANSFER_RECORD_FIELDS = frozenset(S7commTransferEvidenceRecord.__slots__)
_TRANSFER_CHUNK_FIELDS = frozenset(S7commTransferChunkEvidence.__slots__)
_TRANSFER_UPDATE_FIELDS = (
    frozenset(S7commBlockTransfer.__slots__)
    - frozenset(("_payload_hasher",))
    - _TRANSFER_EVIDENCE_COLLECTION_FIELDS
)


def _sanitize_transfer_record_kwargs(kwargs, allow_collections=True,
                                     depth=0):
    sanitized = {}
    for name, value in kwargs.items():
        if name not in _TRANSFER_RECORD_FIELDS:
            continue
        if name in _TRANSFER_RECORD_RAW_PAYLOAD_FIELDS:
            continue
        if name in _TRANSFER_EVIDENCE_COLLECTION_FIELDS:
            if not allow_collections:
                continue
            value = _sanitize_transfer_evidence_collection(
                name, value, depth=depth)
        else:
            value = _sanitize_transfer_public_value(name, value)
        if value is not _DROP_TRANSFER_EVIDENCE_VALUE:
            sanitized[name] = value
    return sanitized


def _sanitize_transfer_update_kwargs(kwargs):
    sanitized = {}
    for name, value in kwargs.items():
        if name not in _TRANSFER_UPDATE_FIELDS:
            continue
        if name in _TRANSFER_EVIDENCE_RAW_FIELD_NAMES:
            continue
        value = _sanitize_transfer_public_value(name, value)
        if value is not _DROP_TRANSFER_EVIDENCE_VALUE:
            sanitized[name] = value
    return sanitized


def _sanitize_transfer_public_value(name, value):
    if value is None:
        return None
    if name in _TRANSFER_EVIDENCE_BYTES_FIELDS:
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        if isinstance(value, (str, int, float, bool)):
            return value
        return _DROP_TRANSFER_EVIDENCE_VALUE
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _DROP_TRANSFER_EVIDENCE_VALUE
    if isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (tuple, list)):
        public_items = []
        for item in value:
            item = _sanitize_transfer_scalar_item(item)
            if item is not _DROP_TRANSFER_EVIDENCE_VALUE:
                public_items.append(item)
        return tuple(public_items)
    return _DROP_TRANSFER_EVIDENCE_VALUE


def _sanitize_transfer_scalar_item(value):
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _DROP_TRANSFER_EVIDENCE_VALUE
    if isinstance(value, (str, int, float, bool)):
        return value
    return _DROP_TRANSFER_EVIDENCE_VALUE


def _sanitize_transfer_evidence_collection(name, value, depth=0):
    if value is None:
        return ()
    if isinstance(value, (bytes, bytearray, memoryview, str)):
        return ()
    try:
        iterator = iter(value)
    except TypeError:
        return ()

    sanitized = []
    for item in iterator:
        if name == "chunk_sequence":
            item = _coerce_transfer_chunk_evidence(item)
        elif name == "transaction_boundaries":
            item = _sanitize_transfer_scalar_item(item)
        else:
            item = _coerce_transfer_record_collection_item(
                item, depth=depth)
        if item is not _DROP_TRANSFER_EVIDENCE_VALUE:
            sanitized.append(item)
    return tuple(sanitized)


def _coerce_transfer_chunk_evidence(item):
    if isinstance(item, S7commTransferChunkEvidence):
        data = _public_dict_from_slots(item)
    elif isinstance(item, dict):
        data = dict(item)
    else:
        data = {}
        for name in _TRANSFER_CHUNK_FIELDS:
            if hasattr(item, name):
                data[name] = getattr(item, name)
    if not data:
        return _DROP_TRANSFER_EVIDENCE_VALUE

    length = data.get("length", data.get("chunk_length"))
    sha256 = data.get("sha256", data.get("chunk_sha256"))
    kwargs = {}
    for name, value in (
            ("offset", data.get("offset")),
            ("length", length),
            ("sha256", sha256),
            ("chunk_index", data.get("chunk_index")),
            ("pdu_reference", data.get("pdu_reference")),
            ("boundary", data.get("boundary")),
            ("status", data.get("status"))):
        value = _sanitize_transfer_public_value(name, value)
        if value is not _DROP_TRANSFER_EVIDENCE_VALUE:
            kwargs[name] = value
    return S7commTransferChunkEvidence(**kwargs)


def _coerce_transfer_record_collection_item(item, depth=0):
    if depth >= 2:
        return _DROP_TRANSFER_EVIDENCE_VALUE
    if isinstance(item, (S7commTransferEvidenceRecord, dict)):
        return _coerce_transfer_evidence_record(item, depth=depth + 1)
    item = _sanitize_transfer_scalar_item(item)
    if item is not _DROP_TRANSFER_EVIDENCE_VALUE:
        return item
    return _DROP_TRANSFER_EVIDENCE_VALUE


def _coerce_transfer_evidence_record(record=None, extra_kwargs=None, depth=0):
    if isinstance(record, S7commBlockTransfer):
        data = _transfer_evidence_from_block_transfer(record)
    elif isinstance(record, S7commTransferEvidenceRecord):
        data = _public_dict_from_slots(record)
    elif isinstance(record, dict):
        data = dict(record)
    elif record is None:
        data = {}
    else:
        data = {}
        for name in _TRANSFER_RECORD_FIELDS:
            if hasattr(record, name):
                data[name] = getattr(record, name)
    if extra_kwargs:
        data.update(extra_kwargs)
    return S7commTransferEvidenceRecord(
        **_sanitize_transfer_record_kwargs(data, depth=depth))


def _transfer_evidence_from_block_transfer(record):
    return dict(
        direction=record.direction,
        boundary=None,
        status=record.status,
        state=record.state,
        filename=record.filename,
        block_type=record.block_type,
        block_number=record.block_number,
        destination=record.destination,
        filesystem=record.filesystem,
        reported_length=record.reported_length,
        expected_load_memory_length=record.expected_load_memory_length,
        observed_length=record.observed_length,
        observed_load_memory_length=record.observed_load_memory_length,
        arrived_length=record.arrived_length,
        payload_sha256=record.payload_sha256,
        transfer_sha256=record.transfer_sha256,
        diagnostic=record.diagnostic,
        transaction_boundaries=record.transaction_boundaries,
        boundaries=record.boundaries,
        boundary_records=record.boundary_records,
        events=record.events,
        chunk_sequence=record.chunk_sequence,
        completion_status=record.completion_status,
        mc7_gate_status=record.mc7_gate_status,
        transfer_gate_status=record.transfer_gate_status,
        activation_gate=record.activation_gate,
        code_activation_gate=record.code_activation_gate,
        activation_gate_status=record.activation_gate_status,
        mc7_code_gate_status=record.mc7_code_gate_status,
        db_download_path=record.db_download_path,
        phase7_path=record.phase7_path,
        frame_ref=record.frame_ref,
        created_at=record.created_at,
    )


class RedundantRouteConfig(object):
    """Configured S7-400H route expectation for a session."""

    __slots__ = (
        "expected_role",
        "active_tsap",
        "standby_tsap",
        "evidence_ref",
    )

    def __init__(self, expected_role, active_tsap, standby_tsap,
                 evidence_ref=None):
        self.expected_role = expected_role
        self.active_tsap = active_tsap
        self.standby_tsap = standby_tsap
        self.evidence_ref = evidence_ref


class RedundantRouteState(object):
    """Observed S7-400H route validation state."""

    __slots__ = (
        "configured_expectation",
        "observed_role",
        "redundancy_id",
        "route_source",
        "validated_at",
    )

    def __init__(self, configured_expectation, observed_role,
                 redundancy_id, route_source, validated_at):
        self.configured_expectation = configured_expectation
        self.observed_role = observed_role
        self.redundancy_id = redundancy_id
        self.route_source = route_source
        self.validated_at = validated_at


class AcceptedRoute(object):
    """Route evidence accepted for this session."""

    __slots__ = (
        "role",
        "local_tsap",
        "remote_tsap",
        "redundancy_id",
        "route_source",
    )

    def __init__(self, role, local_tsap, remote_tsap, redundancy_id,
                 route_source):
        self.role = role
        self.local_tsap = local_tsap
        self.remote_tsap = remote_tsap
        self.redundancy_id = redundancy_id
        self.route_source = route_source


class S7Session(object):
    __slots__ = (
        "peer_address",
        "connection_role",
        "transport_state",
        "cotp_state",
        "s7_state",
        "negotiated_pdu_size",
        "max_amq_calling",
        "max_amq_called",
        "tsap_local",
        "tsap_remote",
        "cotp_src_ref",
        "cotp_dst_ref",
        "accepted_route",
        "redundant_route_config",
        "redundant_route_state",
        "outstanding_jobs",
        "completed_job_references",
        "expired_job_references",
        "client_credential_state",
        "enabled_dangerous_categories",
        "pending_download",
        "pending_activations",
        "active_block_transfer",
        "_transfer_evidence_records",
        "server_pdu_reference",
        "last_activity",
    )

    def __init__(self, peer_address=None, connection_role=None):
        self.peer_address = peer_address
        self.connection_role = (
            connection_role
            if connection_role is not None else DEFAULT_CONNECTION_ROLE)
        self.transport_state = (
            TRANSPORT_TCP_CONNECTED
            if peer_address is not None else TRANSPORT_DISCONNECTED)
        self.cotp_state = COTP_DISCONNECTED
        self.s7_state = S7_UNAUTHENTICATED
        self.negotiated_pdu_size = None
        self.max_amq_calling = None
        self.max_amq_called = None
        self.tsap_local = None
        self.tsap_remote = None
        self.cotp_src_ref = None
        self.cotp_dst_ref = None
        self.accepted_route = None
        self.redundant_route_config = None
        self.redundant_route_state = None
        self.outstanding_jobs = {}
        self.completed_job_references = set()
        self.expired_job_references = set()
        self.client_credential_state = CLIENT_CREDENTIAL_NOT_CONFIGURED
        self.enabled_dangerous_categories = set()
        self.pending_download = None
        self.pending_activations = {}
        self.active_block_transfer = None
        self._transfer_evidence_records = []
        self.server_pdu_reference = 0x4000
        self.last_activity = time.monotonic()

    def touch(self):
        self.last_activity = time.monotonic()

    def on_cotp_connected(self, local_ref, remote_ref, local_tsap, remote_tsap):
        self.cotp_state = COTP_CONNECTED
        self.transport_state = TRANSPORT_COTP_CONNECTED
        self.cotp_src_ref = local_ref
        self.cotp_dst_ref = remote_ref
        self.tsap_local = local_tsap
        self.tsap_remote = remote_tsap
        self.touch()

    def on_setup_comm(self, pdu_size, max_amq_calling, max_amq_called):
        self.negotiated_pdu_size = pdu_size
        self.max_amq_calling = max_amq_calling
        self.max_amq_called = max_amq_called
        self.transport_state = TRANSPORT_READY
        self.s7_state = S7_READY
        self.touch()

    def _outstanding_job_capacity(self, direction):
        if direction == "client_outbound":
            return (self.max_amq_calling
                    if self.max_amq_calling is not None
                    else DEFAULT_MAX_AMQ_CALLING)
        return (self.max_amq_called
                if self.max_amq_called is not None
                else DEFAULT_MAX_AMQ_CALLED)

    def _protocol_result(self, kind, operation, pdu_reference, message,
                         evidence_ref=None):
        return ProtocolResult(
            kind=kind,
            operation=operation,
            pdu_reference=pdu_reference,
            wire_error_class=None,
            wire_error_code=None,
            item_return_code=None,
            message=message,
            evidence_ref=evidence_ref,
        )

    def configure_redundant_routes(self, expected_role, active_tsap,
                                   standby_tsap, evidence_ref=None):
        self.redundant_route_config = RedundantRouteConfig(
            expected_role=expected_role,
            active_tsap=active_tsap,
            standby_tsap=standby_tsap,
            evidence_ref=evidence_ref,
        )
        self.redundant_route_state = None
        self.accepted_route = None
        self.touch()
        return self.redundant_route_config

    def validate_redundant_route(self, route_source, redundancy_id,
                                 now=None):
        if now is None:
            now = time.monotonic()
        config = self.redundant_route_config
        expected = (
            config.expected_role
            if config is not None else "none")
        observed = self._observed_redundant_route_role(config)
        state = RedundantRouteState(
            configured_expectation=expected,
            observed_role=observed,
            redundancy_id=redundancy_id,
            route_source=route_source,
            validated_at=now,
        )
        self.redundant_route_state = state

        if expected in ("none", "either_with_report"):
            if observed in ("active", "standby"):
                self.accepted_route = AcceptedRoute(
                    role=observed,
                    local_tsap=self.tsap_local,
                    remote_tsap=self.tsap_remote,
                    redundancy_id=redundancy_id,
                    route_source=route_source,
                )
            self.touch()
            return state

        if observed == expected:
            self.accepted_route = AcceptedRoute(
                role=observed,
                local_tsap=self.tsap_local,
                remote_tsap=self.tsap_remote,
                redundancy_id=redundancy_id,
                route_source=route_source,
            )
            self.touch()
            return state

        state.observed_role = "conflict"
        self.accepted_route = None
        self.touch()
        return self._protocol_result(
            kind="route_validation_failed",
            operation="validate_redundant_route",
            pdu_reference=None,
            message=("expected S7-400H %s route but observed local TSAP %s"
                     % (expected, self._format_tsap(self.tsap_local))),
            evidence_ref=(
                config.evidence_ref
                if config is not None else None),
        )

    def _observed_redundant_route_role(self, config):
        if config is None:
            return "not_applicable"
        if self.tsap_local == config.active_tsap:
            return "active"
        if self.tsap_local == config.standby_tsap:
            return "standby"
        if self.tsap_local is None:
            return "unknown"
        return "conflict"

    def _format_tsap(self, tsap):
        if tsap is None:
            return "none"
        return tsap.hex()

    def register_outstanding_job(self, pdu_ref, operation,
                                 expected_msg_types,
                                 expected_param_length=None,
                                 expected_data_length=None,
                                 timeout_s=30.0,
                                 now=None,
                                 direction="server_inbound"):
        if pdu_ref in self.outstanding_jobs:
            return self._protocol_result(
                kind="duplicate_pdu_reference",
                operation="register_outstanding_job",
                pdu_reference=pdu_ref,
                message=("PDU reference 0x%04X is already outstanding"
                         % pdu_ref),
            )

        capacity = self._outstanding_job_capacity(direction)
        if len(self.outstanding_jobs) >= capacity:
            queue_name = (
                "max_amq_calling"
                if direction == "client_outbound" else "max_amq_called")
            return self._protocol_result(
                kind="queue_overflow",
                operation="register_outstanding_job",
                pdu_reference=pdu_ref,
                message=("outstanding JOB queue would exceed %s=%d"
                         % (queue_name, capacity)),
                evidence_ref="EV-006:queue-overflow",
            )

        if now is None:
            now = time.monotonic()
        job = OutstandingJob(
            pdu_reference=pdu_ref,
            operation=operation,
            expected_msg_types=expected_msg_types,
            expected_param_length=expected_param_length,
            expected_data_length=expected_data_length,
            created_at=now,
            deadline=now + timeout_s,
            direction=direction,
        )
        self.outstanding_jobs[pdu_ref] = job
        self.touch()
        return job

    def complete_outstanding_job(self, header):
        pdu_ref = header.pdu_ref
        job = self.outstanding_jobs.get(pdu_ref)
        if job is None:
            if pdu_ref in self.completed_job_references:
                return self._protocol_result(
                    kind="duplicate_pdu_reference",
                    operation="complete_outstanding_job",
                    pdu_reference=pdu_ref,
                    message=("PDU reference 0x%04X was already completed"
                             % pdu_ref),
                )
            if pdu_ref in self.expired_job_references:
                return self._protocol_result(
                    kind="expired_pdu_reference",
                    operation="complete_outstanding_job",
                    pdu_reference=pdu_ref,
                    message=("PDU reference 0x%04X expired before completion"
                             % pdu_ref),
                )
            return self._protocol_result(
                kind="unknown_pdu_reference",
                operation="complete_outstanding_job",
                pdu_reference=pdu_ref,
                message=("no outstanding JOB for PDU reference 0x%04X"
                         % pdu_ref),
            )

        mismatch = self._job_response_mismatch(job, header)
        if mismatch is not None:
            return self._protocol_result(
                kind="mismatched_response",
                operation="complete_outstanding_job",
                pdu_reference=pdu_ref,
                message=mismatch,
            )

        del self.outstanding_jobs[pdu_ref]
        self.completed_job_references.add(pdu_ref)
        self.touch()
        return job

    def _job_response_mismatch(self, job, header):
        if header.msg_type not in job.expected_msg_types:
            return ("msg_type 0x%02X does not match expected %s for "
                    "PDU reference 0x%04X"
                    % (header.msg_type,
                       ", ".join("0x%02X" % msg_type
                                 for msg_type in job.expected_msg_types),
                       job.pdu_reference))
        if (job.expected_param_length is not None
                and header.param_length != job.expected_param_length):
            return ("param_length %d does not match expected %d for "
                    "PDU reference 0x%04X"
                    % (header.param_length, job.expected_param_length,
                       job.pdu_reference))
        if (job.expected_data_length is not None
                and header.data_length != job.expected_data_length):
            return ("data_length %d does not match expected %d for "
                    "PDU reference 0x%04X"
                    % (header.data_length, job.expected_data_length,
                       job.pdu_reference))
        return None

    def expire_outstanding_jobs(self, now=None):
        if now is None:
            now = time.monotonic()
        expired = []
        for pdu_ref, job in list(self.outstanding_jobs.items()):
            if job.deadline > now:
                continue
            del self.outstanding_jobs[pdu_ref]
            self.expired_job_references.add(pdu_ref)
            expired.append(self._protocol_result(
                kind="job_timeout",
                operation=job.operation,
                pdu_reference=pdu_ref,
                message=("JOB %s for PDU reference 0x%04X timed out"
                         % (job.operation, pdu_ref)),
            ))
        if expired:
            self.touch()
        return expired

    def begin_download(self, block_type, block_number, filename, filesystem,
                       expected_load_memory_length, expected_mc7_length,
                       timeout_s=30.0, request_pdu_ref=None):
        self.pending_download = PendingDownload(
            block_type=block_type,
            block_number=block_number,
            filename=filename,
            filesystem=filesystem,
            request_pdu_ref=request_pdu_ref,
            expected_load_memory_length=expected_load_memory_length,
            expected_mc7_length=expected_mc7_length,
            deadline=time.monotonic() + timeout_s)
        self.touch()
        return self.pending_download

    def clear_pending_download(self):
        self.pending_download = None
        self.touch()

    def begin_block_transfer(self, metadata, boundary="start",
                             pdu_reference=None, now=None):
        if now is None:
            now = time.monotonic()
        transfer = self._coerce_block_transfer(metadata, now=now)
        transfer.status = "started"
        transfer.updated_at = now
        self.active_block_transfer = transfer
        record = transfer.add_boundary(
            boundary, status=transfer.status, pdu_reference=pdu_reference,
            observed_length=transfer.observed_length)
        self._transfer_evidence_records.append(record)
        self.touch()
        return record

    def append_block_transfer_chunk(self, chunk, offset=None,
                                    pdu_reference=None, boundary="chunk",
                                    status="accepted", now=None):
        transfer = self.active_block_transfer
        if transfer is None:
            raise ValueError("no active S7comm block transfer")
        if now is None:
            now = time.monotonic()
        transfer.updated_at = now
        record = transfer.add_boundary(
            boundary, status=status, pdu_reference=pdu_reference,
            chunk=chunk, offset=offset)
        self._transfer_evidence_records.append(record)
        self.touch()
        return record

    def finish_block_transfer(self, boundary="end", status="completed",
                              completion_status="completed",
                              pdu_reference=None, now=None, **kwargs):
        transfer = self.active_block_transfer
        if transfer is None:
            raise ValueError("no active S7comm block transfer")
        if now is None:
            now = time.monotonic()
        transfer.status = status
        transfer.completion_status = completion_status
        transfer.updated_at = now
        observed_length = kwargs.pop("observed_length", None)
        if observed_length is not None:
            observed_length = _sanitize_transfer_public_value(
                "observed_length", observed_length)
            if observed_length is not _DROP_TRANSFER_EVIDENCE_VALUE:
                transfer.observed_length = observed_length
                transfer.observed_load_memory_length = observed_length
                transfer.arrived_length = observed_length
        transfer_updates = _sanitize_transfer_update_kwargs(kwargs)
        for name, value in transfer_updates.items():
            setattr(transfer, name, value)
        record_kwargs = _sanitize_transfer_record_kwargs(
            kwargs, allow_collections=False)
        record = transfer.add_boundary(
            boundary, status=status, pdu_reference=pdu_reference,
            observed_length=transfer.observed_length, **record_kwargs)
        self._transfer_evidence_records.append(record)
        self.active_block_transfer = None
        self.touch()
        return record

    def record_block_transfer_evidence(self, record=None, **kwargs):
        record = _coerce_transfer_evidence_record(
            record, extra_kwargs=kwargs)
        self._transfer_evidence_records.append(record)
        self.touch()
        return record

    record_transfer_evidence = record_block_transfer_evidence
    add_transfer_evidence_record = record_block_transfer_evidence

    start_transfer = begin_block_transfer
    append_transfer_chunk = append_block_transfer_chunk
    finish_transfer = finish_block_transfer

    def clear_transfer_evidence_records(self):
        self._transfer_evidence_records = []
        self.active_block_transfer = None
        self.touch()

    def get_transfer_evidence_records(self):
        return tuple(self._transfer_evidence_records)

    def _coerce_block_transfer(self, metadata, now=None):
        if isinstance(metadata, S7commBlockTransfer):
            if metadata.created_at is None:
                metadata.created_at = now
            return metadata
        if isinstance(metadata, dict):
            return S7commBlockTransfer(
                direction=metadata["direction"],
                filename=metadata["filename"],
                block_type=metadata["block_type"],
                block_number=metadata["block_number"],
                destination=metadata["destination"],
                reported_length=metadata["reported_length"],
                created_at=now)
        return S7commBlockTransfer(
            direction=getattr(metadata, "direction"),
            filename=getattr(metadata, "filename"),
            block_type=getattr(metadata, "block_type"),
            block_number=getattr(metadata, "block_number"),
            destination=getattr(metadata, "destination"),
            reported_length=getattr(metadata, "reported_length"),
            created_at=now)

    def pending_activation_key(self, block_type, block_number):
        return (block_type, block_number)

    def stage_pending_activation(self, staged):
        key = self.pending_activation_key(
            staged.block_type, staged.block_number)
        self.pending_activations[key] = staged
        self.touch()

    def clear_pending_activations(self):
        self.pending_activations.clear()
        self.touch()

    def has_pending_activations(self):
        return bool(self.pending_activations)

    def next_pdu_reference(self, avoid=None):
        if avoid is None:
            avoid = ()
        elif isinstance(avoid, int):
            avoid = (avoid,)
        pdu_ref = self.server_pdu_reference
        while pdu_ref in avoid:
            pdu_ref += 1
            if pdu_ref > 0xFFFF:
                pdu_ref = 0x4000
        self.server_pdu_reference += 1
        if self.server_pdu_reference <= pdu_ref:
            self.server_pdu_reference = pdu_ref + 1
        if self.server_pdu_reference > 0xFFFF:
            self.server_pdu_reference = 0x4000
        self.touch()
        return pdu_ref

    @property
    def is_ready(self):
        return (self.cotp_state == COTP_CONNECTED
                and self.s7_state == S7_READY)

    @property
    def negotiated_pdu_length(self):
        return self.negotiated_pdu_size

    @negotiated_pdu_length.setter
    def negotiated_pdu_length(self, value):
        self.negotiated_pdu_size = value

    @property
    def source_tsap(self):
        return self.tsap_remote

    @source_tsap.setter
    def source_tsap(self, value):
        self.tsap_remote = value

    @property
    def destination_tsap(self):
        return self.tsap_local

    @destination_tsap.setter
    def destination_tsap(self, value):
        self.tsap_local = value

    @property
    def transfer_evidence_records(self):
        return self.get_transfer_evidence_records()

    @property
    def transfer_gate_evidence_records(self):
        return self.get_transfer_evidence_records()

    @property
    def s7comm_transfer_evidence(self):
        return self.get_transfer_evidence_records()

    @property
    def block_transfer_evidence(self):
        return self.get_transfer_evidence_records()

    @property
    def block_transfer_records(self):
        return self.get_transfer_evidence_records()

    @property
    def transfer_evidence(self):
        return self.get_transfer_evidence_records()
