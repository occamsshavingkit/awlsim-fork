# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for Read SZL (userdata 0x04/0x01)
#
# Covers the full stack: userdata subheader + data-section wrapper +
# SZL catalog + SZL 0x0011 record builder + the handler.
#

import struct
import unittest

from quacks7.s7comm import s7header, userdata
from quacks7.s7comm.functions import read_szl
from quacks7.s7comm.functions.read_szl import (
    READ_SZL_FG,
    READ_SZL_SUBFUNC,
    RETURN_CODE_ITEM_NOT_AVAILABLE,
    RETURN_CODE_SUCCESS,
    SZL_ERROR_NONE,
    SZL_ERROR_FUNCTION_NOT_SUPPORTED,
    TRANSPORT_OCTET_STRING,
    ReadSzlError,
    decode_request,
    encode_request,
    encode_response,
    handle,
)
from quacks7.s7comm.session import S7Session
from quacks7.s7comm.szl.catalog import (
    SzlCatalog,
    SzlNotSupportedError,
    default_catalog,
)
from quacks7.s7comm.szl.identification import (
    DEFAULT_ORDER_NUMBER,
    MLFB_SIZE,
    SZL_0011_RECORD_SIZE,
    SZL_ID_MODULE_IDENT,
    build_0011_record,
)


class FakeCpuConfig(object):
    """Minimal stand-in for CpuConfig — identification.py only uses
    getattr(config, 'order_number') and getattr(config, 'firmware_version').
    """

    def __init__(self, order_number=None, firmware_version=None):
        self.order_number = order_number
        self.firmware_version = firmware_version


class SzlCatalogTest(unittest.TestCase):

    def test_register_and_lookup(self):
        cat = SzlCatalog()
        cat.register(0x0042, 8, lambda cfg, idx: b"\x00" * 8 if idx == 1 else None)
        self.assertTrue(cat.has(0x0042))
        self.assertEqual(cat.record_length(0x0042), 8)
        self.assertEqual(cat.read(None, 0x0042, 1), b"\x00" * 8)
        self.assertIsNone(cat.read(None, 0x0042, 9))

    def test_duplicate_register_rejected(self):
        cat = SzlCatalog()
        cat.register(0x0042, 4, lambda c, i: b"\x00" * 4)
        with self.assertRaises(ValueError):
            cat.register(0x0042, 4, lambda c, i: b"\x00" * 4)

    def test_unknown_szl_raises(self):
        cat = SzlCatalog()
        with self.assertRaises(SzlNotSupportedError):
            cat.read(None, 0xBEEF, 0)

    def test_handler_wrong_length_rejected(self):
        cat = SzlCatalog()
        cat.register(0x0042, 8, lambda c, i: b"\x00" * 7)
        with self.assertRaises(ValueError):
            cat.read(None, 0x0042, 0)

    def test_default_catalog_has_0011(self):
        cat = default_catalog()
        self.assertTrue(cat.has(SZL_ID_MODULE_IDENT))
        self.assertEqual(cat.record_length(SZL_ID_MODULE_IDENT),
                         SZL_0011_RECORD_SIZE)


class Szl0011RecordTest(unittest.TestCase):

    def test_record_length(self):
        cfg = FakeCpuConfig()
        rec = build_0011_record(cfg, 0x0001)
        self.assertEqual(len(rec), SZL_0011_RECORD_SIZE)

    def test_record_index_is_first_two_bytes(self):
        # idx=0x0006 removed (not returned by real CPUs or PLCSIM); use idx=0x0007.
        cfg = FakeCpuConfig()
        rec = build_0011_record(cfg, 0x0007)
        self.assertEqual(rec[:2], b"\x00\x07")

    def test_mlfb_is_plcsim_verbatim(self):
        # Identity is static; config order_number is ignored.
        # PLCSIM MLFB = "6ES7 841-0CC05-0YA5 "
        cfg = FakeCpuConfig(order_number="6ES7 416-3ER05-0AB0")
        rec = build_0011_record(cfg, 0x0001)
        mlfb = rec[2:2 + MLFB_SIZE]
        self.assertTrue(mlfb.startswith(DEFAULT_ORDER_NUMBER.encode("ascii")))

    def test_mlfb_is_always_plcsim_regardless_of_config(self):
        # Short config values do NOT appear; static PLCSIM bytes are returned.
        cfg = FakeCpuConfig(order_number="SHORT")
        rec = build_0011_record(cfg, 0x0001)
        mlfb = rec[2:2 + MLFB_SIZE]
        self.assertTrue(mlfb.startswith(DEFAULT_ORDER_NUMBER.encode("ascii")))

    def test_default_order_number_when_unset(self):
        cfg = FakeCpuConfig()
        rec = build_0011_record(cfg, 0x0001)
        mlfb = rec[2:2 + MLFB_SIZE]
        self.assertTrue(mlfb.startswith(DEFAULT_ORDER_NUMBER.encode("ascii")))

    def test_firmware_version_is_plcsim_verbatim(self):
        # Identity is static; config firmware_version is ignored.
        # PLCSIM idx=0x0007: Ausbg1=0x5605, Ausbg2=0x0408
        cfg = FakeCpuConfig(firmware_version="V2.5.1")
        rec = build_0011_record(cfg, 0x0007)
        ausbg1 = struct.unpack(">H", rec[24:26])[0]
        ausbg2 = struct.unpack(">H", rec[26:28])[0]
        self.assertEqual(ausbg1, 0x5605)
        self.assertEqual(ausbg2, 0x0408)

    def test_index_0007_mlfb_is_plcsim_verbatim(self):
        # PLCSIM: idx=0x0007 MLFB = "6ES7 841-0CC05-0YA5 "
        cfg = FakeCpuConfig(order_number="6ES7 416-3ES07-0AB0",
                            firmware_version="V1.0.0")
        rec = build_0011_record(cfg, 0x0007)
        mlfb = rec[2:2 + MLFB_SIZE]
        self.assertTrue(mlfb.startswith(DEFAULT_ORDER_NUMBER.encode("ascii")))

    def test_unknown_index_returns_none(self):
        cfg = FakeCpuConfig()
        self.assertIsNone(build_0011_record(cfg, 0x0099))

    def test_malformed_firmware_no_effect_on_static_record(self):
        # Config values don't affect static records; Ausbg1=0x5605 always.
        cfg = FakeCpuConfig(firmware_version="not-a-version")
        rec = build_0011_record(cfg, 0x0007)
        ausbg1 = struct.unpack(">H", rec[24:26])[0]
        ausbg2 = struct.unpack(">H", rec[26:28])[0]
        # Static PLCSIM bytes: Ausbg1=0x5605, Ausbg2=0x0408 always
        self.assertEqual(ausbg1, 0x5605)
        self.assertEqual(ausbg2, 0x0408)


class ReadSzlRequestTest(unittest.TestCase):

    def test_request_is_userdata(self):
        pdu = encode_request(pdu_ref=0x1234, szl_id=0x0011, szl_index=1)
        header = s7header.decode(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_USERDATA)
        self.assertEqual(header.pdu_ref, 0x1234)

    def test_request_decode_round_trip(self):
        pdu = encode_request(pdu_ref=0x42, szl_id=0x0011, szl_index=6,
                             sequence=3)
        header, sub, szl_id, szl_index = decode_request(pdu)
        self.assertEqual(header.pdu_ref, 0x42)
        self.assertEqual(sub.function_group, READ_SZL_FG)
        self.assertEqual(sub.subfunction, READ_SZL_SUBFUNC)
        self.assertEqual(sub.method, userdata.METHOD_REQUEST)
        self.assertEqual(sub.sequence, 3)
        self.assertEqual(szl_id, 0x0011)
        self.assertEqual(szl_index, 6)

    def test_request_data_section_layout(self):
        pdu = encode_request(pdu_ref=1, szl_id=0x0011, szl_index=1)
        _, _, data = s7header.split(pdu)
        # [return_code(1)=0xFF | transport(1)=0x09 | length(2) | payload(4)]
        self.assertEqual(data[0], RETURN_CODE_SUCCESS)
        self.assertEqual(data[1], TRANSPORT_OCTET_STRING)
        self.assertEqual(struct.unpack(">H", data[2:4])[0], 4)
        self.assertEqual(data[4:8], b"\x00\x11\x00\x01")

    def test_decode_rejects_non_userdata(self):
        # Construct a Job PDU instead of Userdata.
        sub = userdata.build_request_subheader(
            function_group=READ_SZL_FG, subfunction=READ_SZL_SUBFUNC)
        param = userdata.encode(sub)
        payload = struct.pack(">HH", 0x0011, 1)
        data = (bytes([RETURN_CODE_SUCCESS, TRANSPORT_OCTET_STRING])
                + struct.pack(">H", len(payload)) + payload)
        header = s7header.encode_job(
            pdu_ref=0, param_length=len(param), data_length=len(data),
            msg_type=s7header.S7_TYPE_JOB)
        with self.assertRaises(ReadSzlError):
            decode_request(header + param + data)

    def test_decode_rejects_wrong_function_group(self):
        sub = userdata.build_request_subheader(
            function_group=userdata.FG_TIME,
            subfunction=READ_SZL_SUBFUNC)
        param = userdata.encode(sub)
        payload = struct.pack(">HH", 0x0011, 1)
        data = (bytes([RETURN_CODE_SUCCESS, TRANSPORT_OCTET_STRING])
                + struct.pack(">H", len(payload)) + payload)
        header = s7header.encode_job(
            pdu_ref=0, param_length=len(param), data_length=len(data),
            msg_type=s7header.S7_TYPE_USERDATA)
        with self.assertRaises(ReadSzlError):
            decode_request(header + param + data)


class ReadSzlResponseTest(unittest.TestCase):

    def test_response_is_ack_data(self):
        rec = b"\x00\x01" + b"\x00" * 26
        pdu = encode_response(
            pdu_ref=0x42, szl_id=0x0011, szl_index=1,
            lenthdr=28, records=[rec])
        header = s7header.decode(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x42)

    def test_response_payload_contains_header_and_record(self):
        rec = b"\x00\x01" + b"A" * 26
        pdu = encode_response(
            pdu_ref=1, szl_id=0x0011, szl_index=1,
            lenthdr=28, records=[rec])
        _, _, data = s7header.split(pdu)
        # Skip [return_code(1) | transport(1) | length(2)]
        payload = data[4:]
        szl_id, szl_index, lenthdr, n_dr = struct.unpack(">HHHH", payload[:8])
        self.assertEqual(szl_id, 0x0011)
        self.assertEqual(szl_index, 1)
        self.assertEqual(lenthdr, 28)
        self.assertEqual(n_dr, 1)
        self.assertEqual(payload[8:8 + 28], rec)

    def test_response_wrong_record_length_rejected(self):
        with self.assertRaises(ValueError):
            encode_response(
                pdu_ref=0, szl_id=0x0011, szl_index=1,
                lenthdr=28, records=[b"\x00" * 10])

    def test_response_with_error_uses_item_not_available(self):
        pdu = encode_response(
            pdu_ref=0, szl_id=0x99FF, szl_index=0,
            lenthdr=0, records=[],
            error_code=SZL_ERROR_FUNCTION_NOT_SUPPORTED)
        _, _, data = s7header.split(pdu)
        self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)
        self.assertEqual(data[1], TRANSPORT_OCTET_STRING)

    def test_response_with_no_records(self):
        # Valid: SZL_ID known, INDEX unsupported -> N_DR = 0.
        pdu = encode_response(
            pdu_ref=0, szl_id=0x0011, szl_index=0x0099,
            lenthdr=28, records=[])
        _, _, data = s7header.split(pdu)
        payload = data[4:]
        n_dr = struct.unpack(">H", payload[6:8])[0]
        self.assertEqual(n_dr, 0)


class ReadSzlHandleTest(unittest.TestCase):

    def _fresh(self):
        return S7Session(peer_address=("127.0.0.1", 40000)), default_catalog()

    def test_handle_success_roundtrip(self):
        sess, cat = self._fresh()
        cfg = FakeCpuConfig(order_number="6ES7 416-3ER05-0AB0",
                            firmware_version="V6.0.3")
        req = encode_request(pdu_ref=0x4242, szl_id=0x0011, szl_index=1)
        resp = handle(sess, req, cat, cfg)

        header = s7header.decode(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x4242)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)

        _, _, data = s7header.split(resp)
        self.assertEqual(data[0], RETURN_CODE_SUCCESS)
        payload = data[4:]
        szl_id, szl_index, lenthdr, n_dr = struct.unpack(
            ">HHHH", payload[:8])
        self.assertEqual(szl_id, 0x0011)
        self.assertEqual(szl_index, 1)
        self.assertEqual(lenthdr, SZL_0011_RECORD_SIZE)
        self.assertEqual(n_dr, 1)
        record = payload[8:8 + SZL_0011_RECORD_SIZE]
        self.assertEqual(len(record), SZL_0011_RECORD_SIZE)
        # MLFB is PLCSIM verbatim (config order_number ignored)
        mlfb = record[2:2 + MLFB_SIZE]
        self.assertTrue(mlfb.startswith(DEFAULT_ORDER_NUMBER.encode("ascii")))

    def test_handle_touches_session(self):
        sess, cat = self._fresh()
        sess.last_activity = 0.0
        req = encode_request(pdu_ref=1, szl_id=0x0011, szl_index=1)
        handle(sess, req, cat, FakeCpuConfig())
        self.assertGreater(sess.last_activity, 0.0)

    def test_handle_unknown_szl_returns_function_not_supported(self):
        # Per ADR-0085 common error codes: unknown SZL ID must yield
        # class 0xD2 / code 0x02 (function not supported), not 0xD4/0x01
        # (address out of range). Closes UB-0031.
        sess, cat = self._fresh()
        req = encode_request(pdu_ref=1, szl_id=0xFFFF, szl_index=0x0001)
        resp = handle(sess, req, cat, FakeCpuConfig())

        _, sub_bytes, data = s7header.split(resp)
        sub = userdata.decode(sub_bytes)
        self.assertEqual(sub.error_code, SZL_ERROR_FUNCTION_NOT_SUPPORTED)
        self.assertEqual(sub.error_code, 0xD202)
        # Class byte (high) = 0xD2, code byte (low) = 0x02.
        self.assertEqual((sub.error_code >> 8) & 0xFF, 0xD2)
        self.assertEqual(sub.error_code & 0xFF, 0x02)
        self.assertEqual(data[0], RETURN_CODE_ITEM_NOT_AVAILABLE)
        # Response must still echo the requested SZL_ID/INDEX, with N_DR = 0.
        payload = data[4:]
        szl_id, szl_index, _, n_dr = struct.unpack(">HHHH", payload[:8])
        self.assertEqual(szl_id, 0xFFFF)
        self.assertEqual(szl_index, 0x0001)
        self.assertEqual(n_dr, 0)

    def test_handle_known_szl_unsupported_index_returns_zero_records(self):
        sess, cat = self._fresh()
        req = encode_request(pdu_ref=1, szl_id=0x0011, szl_index=0x00FF)
        resp = handle(sess, req, cat, FakeCpuConfig())

        _, sub_bytes, data = s7header.split(resp)
        sub = userdata.decode(sub_bytes)
        self.assertEqual(sub.error_code, SZL_ERROR_NONE)
        self.assertEqual(data[0], RETURN_CODE_SUCCESS)
        payload = data[4:]
        n_dr = struct.unpack(">H", payload[6:8])[0]
        self.assertEqual(n_dr, 0)

    def test_handle_echoes_sequence(self):
        sess, cat = self._fresh()
        req = encode_request(pdu_ref=1, szl_id=0x0011, szl_index=1,
                             sequence=9)
        resp = handle(sess, req, cat, FakeCpuConfig())
        _, sub_bytes, _ = s7header.split(resp)
        sub = userdata.decode(sub_bytes)
        self.assertEqual(sub.sequence, 9)
        self.assertEqual(sub.method, userdata.METHOD_RESPONSE)


if __name__ == "__main__":
    unittest.main()
