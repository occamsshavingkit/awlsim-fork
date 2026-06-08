# -*- coding: utf-8 -*-
#
# QuackS7 - S7comm MC7 upload identity and transfer evidence tests.
#

import hashlib
import struct
import unittest

from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_list
from quacks7.s7comm.functions.block_list import (
    BLOCK_INFO_RECORD_SIZE,
    BLOCK_TYPE_FB,
    RETURN_CODE_SUCCESS,
    encode_block_info_request,
    handle_block_info,
)
from quacks7.s7comm.session import S7Session
from quacks7.s7comm import session as session_mod


def _synthetic_load_memory_header(block_number=41, block_kind=0x0E):
    raw = bytearray(96)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = block_kind
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", len(raw))
    raw[9] = block_kind
    raw[10:12] = struct.pack(">H", block_number)
    raw[16:18] = struct.pack(">H", 24)
    raw[28:30] = struct.pack(">H", 14)
    raw[32:36] = struct.pack(">I", 16)
    raw[78:80] = b"\x01\x00"
    raw[80:82] = b"\x12\x34"
    return bytes(raw)


class _FakeBlock(object):
    def __init__(self, index, raw_header):
        self.index = index
        self.insns = [None] * 4
        self._quacks7_block_info_raw = raw_header
        self._quacks7_mc7_length = 16


class _FakeCpu(object):
    def __init__(self, block):
        self._block = block

    def allFBs(self):
        return iter((self._block,))


class S7commUploadMc7EvidenceTest(unittest.TestCase):

    def _session(self):
        return S7Session(peer_address=("127.0.0.1", 0))

    def _required_attr(self, obj, name):
        if not hasattr(obj, name):
            self.fail("missing required S7comm upload API: %s.%s"
                      % (obj.__name__, name))
        return getattr(obj, name)

    def _evidence_records(self, s7_session):
        getter = getattr(s7_session, "get_transfer_evidence_records", None)
        if getter is None:
            self.fail("S7Session must expose get_transfer_evidence_records()")
        return tuple(getter())

    def _public_mapping(self, evidence):
        for name in ("as_public_dict", "to_public_dict", "to_dict"):
            method = getattr(evidence, name, None)
            if method is not None:
                return dict(method())
        if hasattr(evidence, "__dict__"):
            return dict(evidence.__dict__)

        field_names = (
            "direction", "boundary", "status", "filename", "block_type",
            "block_number", "destination", "reported_length",
            "observed_length", "offset", "chunk_index", "chunk_length",
            "payload_sha256", "chunk_sha256", "transfer_sha256",
            "diagnostic",
        )
        mapping = {}
        for name in field_names:
            if hasattr(evidence, name):
                mapping[name] = getattr(evidence, name)
        if mapping:
            return mapping
        self.fail("transfer evidence must expose public fields or dict form")

    def _assert_no_raw_payload_exposure(self, evidence, forbidden_payloads):
        mapping = self._public_mapping(evidence)
        forbidden_names = set((
            "raw_payload", "payload", "payload_bytes", "raw_bytes",
            "chunk_bytes", "chunks", "body_bytes", "mc7_bytes",
        ))
        self.assertTrue(forbidden_names.isdisjoint(set(mapping)))
        for value in mapping.values():
            if isinstance(value, (bytes, bytearray, memoryview)):
                public_bytes = bytes(value)
                for payload in forbidden_payloads:
                    self.assertNotEqual(public_bytes, payload)

    def test_block_info_upload_records_classic_identity_without_payload(self):
        raw_header = _synthetic_load_memory_header(block_number=41)
        cpu = _FakeCpu(_FakeBlock(41, raw_header))
        s7_session = self._session()
        request = encode_block_info_request(
            pdu_ref=0x4100,
            type_byte=BLOCK_TYPE_FB,
            block_number=41,
            filesystem=b"B")

        response = handle_block_info(s7_session, request, cpu)

        _header, _param, data = s7header.split(response)
        self.assertEqual(data[0], RETURN_CODE_SUCCESS)
        self.assertEqual(struct.unpack(">H", data[2:4])[0],
                         BLOCK_INFO_RECORD_SIZE)
        block_info_record = data[4:]
        self.assertEqual(len(block_info_record), BLOCK_INFO_RECORD_SIZE)
        self.assertEqual(block_info_record[11], 0x0E)
        self.assertEqual(struct.unpack(">H", block_info_record[12:14])[0],
                         41)

        evidence = self._evidence_records(s7_session)[-1]
        self.assertEqual(evidence.direction, "upload")
        self.assertEqual(evidence.boundary, "block_info")
        self.assertEqual(evidence.filename, b"_0E00041B")
        self.assertEqual(evidence.block_type, BLOCK_TYPE_FB)
        self.assertEqual(evidence.block_number, 41)
        self.assertEqual(evidence.destination, b"B")
        self.assertEqual(evidence.reported_length, BLOCK_INFO_RECORD_SIZE)
        self.assertEqual(evidence.observed_length, BLOCK_INFO_RECORD_SIZE)
        self.assertEqual(
            evidence.payload_sha256,
            hashlib.sha256(block_info_record).hexdigest())
        self._assert_no_raw_payload_exposure(
            evidence, (raw_header, block_info_record))

    def test_upload_start_chunk_end_records_hashes_and_boundaries(self):
        metadata_cls = self._required_attr(
            session_mod, "S7commBlockTransfer")
        start_upload = self._required_attr(
            block_list, "start_upload_transfer")
        append_chunk = self._required_attr(
            block_list, "append_upload_chunk")
        finish_upload = self._required_attr(
            block_list, "finish_upload_transfer")

        first_chunk = b"\x70\x70\x01\x01\x05\x0e\x00\x29"
        second_chunk = b"\x00\x00\x00\x18\x00\x10\x12\x34"
        payload = first_chunk + second_chunk
        metadata = metadata_cls(
            direction="upload",
            filename=b"_0E00041B",
            block_type=BLOCK_TYPE_FB,
            block_number=41,
            destination=b"B",
            reported_length=len(payload))
        s7_session = self._session()

        start = start_upload(s7_session, metadata, pdu_ref=0x4200)
        chunk_0 = append_chunk(
            s7_session, first_chunk, offset=0, pdu_ref=0x4201)
        chunk_1 = append_chunk(
            s7_session, second_chunk, offset=len(first_chunk),
            pdu_ref=0x4202)
        finished = finish_upload(s7_session, pdu_ref=0x4203)

        self.assertEqual(start.boundary, "start")
        self.assertEqual(chunk_0.boundary, "chunk")
        self.assertEqual(chunk_1.boundary, "chunk")
        self.assertEqual(finished.boundary, "end")
        self.assertEqual(finished.status, "completed")

        records = self._evidence_records(s7_session)
        self.assertEqual([record.boundary for record in records],
                         ["start", "chunk", "chunk", "end"])
        self.assertEqual(records[0].filename, b"_0E00041B")
        self.assertEqual(records[0].block_type, BLOCK_TYPE_FB)
        self.assertEqual(records[0].block_number, 41)
        self.assertEqual(records[0].destination, b"B")
        self.assertEqual(records[0].reported_length, len(payload))

        self.assertEqual(records[1].chunk_index, 0)
        self.assertEqual(records[1].offset, 0)
        self.assertEqual(records[1].chunk_length, len(first_chunk))
        self.assertEqual(records[1].chunk_sha256,
                         hashlib.sha256(first_chunk).hexdigest())
        self.assertEqual(records[2].chunk_index, 1)
        self.assertEqual(records[2].offset, len(first_chunk))
        self.assertEqual(records[2].chunk_length, len(second_chunk))
        self.assertEqual(records[2].chunk_sha256,
                         hashlib.sha256(second_chunk).hexdigest())

        self.assertEqual(records[3].observed_length, len(payload))
        self.assertEqual(records[3].payload_sha256,
                         hashlib.sha256(payload).hexdigest())
        for record in records:
            self._assert_no_raw_payload_exposure(
                record, (first_chunk, second_chunk, payload))


if __name__ == "__main__":
    unittest.main()
