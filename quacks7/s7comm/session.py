# -*- coding: utf-8 -*-
#
# QuackS7 — per-connection S7 session state
#
# Tracks the protocol phase a single TCP connection is in. The server
# advances these fields as it processes CR, CC, Setup-Communication,
# and subsequent jobs. See docs/architecture/05_S7COMM_SERVER.md
# §"Per-connection state".
#

import time


# COTP lifecycle.
COTP_DISCONNECTED = "disconnected"
COTP_CONNECTED = "connected"

# S7 lifecycle (inside an established COTP connection).
S7_UNAUTHENTICATED = "unauthenticated"
S7_READY = "ready"


# PDU length 480 (0x01E0) matches PLCSIM (S7-400 class).
# 240 (0x00F0) is the S7-300 limit and was the last "S7-300 tells" divergence
# in the Setup Communication handshake.
# STEP 7 proposes 480 and PLCSIM grants 480; we must match.
# Source: plcsim-selective-download.pcap proxy log b4fsw5v9x.output line 7.
DEFAULT_PDU_LENGTH = 480
DEFAULT_MAX_AMQ_CALLING = 1
DEFAULT_MAX_AMQ_CALLED = 1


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


class S7Session(object):
    __slots__ = (
        "peer_address",
        "cotp_state",
        "s7_state",
        "negotiated_pdu_size",
        "max_amq_calling",
        "max_amq_called",
        "tsap_local",
        "tsap_remote",
        "cotp_src_ref",
        "cotp_dst_ref",
        "pending_download",
        "pending_activations",
        "server_pdu_reference",
        "last_activity",
    )

    def __init__(self, peer_address=None):
        self.peer_address = peer_address
        self.cotp_state = COTP_DISCONNECTED
        self.s7_state = S7_UNAUTHENTICATED
        self.negotiated_pdu_size = None
        self.max_amq_calling = None
        self.max_amq_called = None
        self.tsap_local = None
        self.tsap_remote = None
        self.cotp_src_ref = None
        self.cotp_dst_ref = None
        self.pending_download = None
        self.pending_activations = {}
        self.server_pdu_reference = 0x4000
        self.last_activity = time.monotonic()

    def touch(self):
        self.last_activity = time.monotonic()

    def on_cotp_connected(self, local_ref, remote_ref, local_tsap, remote_tsap):
        self.cotp_state = COTP_CONNECTED
        self.cotp_src_ref = local_ref
        self.cotp_dst_ref = remote_ref
        self.tsap_local = local_tsap
        self.tsap_remote = remote_tsap
        self.touch()

    def on_setup_comm(self, pdu_size, max_amq_calling, max_amq_called):
        self.negotiated_pdu_size = pdu_size
        self.max_amq_calling = max_amq_calling
        self.max_amq_called = max_amq_called
        self.s7_state = S7_READY
        self.touch()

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
