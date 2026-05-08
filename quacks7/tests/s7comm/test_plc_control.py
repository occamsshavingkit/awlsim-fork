# -*- coding: utf-8 -*-
#
# QuackS7 — Tests for PLC Stop (0x29) and PLC Control (0x28).
#
# Covers Phase 3 acceptance criterion 11: a Stop PDU flips the CPU
# run-state tracker to "stop"; a warm-restart Control PDU flips it
# back to "run". The same controller also drives cold restart and
# memory reset. S4 wires PlcRunController into awlsim-server's
# setRunState; here we only prove the handler → controller glue.
#

import struct
import time
import unittest

from awlsim.common.blockinfo import BlockInfo
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download
from quacks7.s7comm.functions.plc_control import (
    CONTROL_FUNCTION,
    PI_COLD_START,
    PI_DELETE,
    PI_INSERT,
    PI_MEMORY_RESET,
    PI_WARM_RESTART,
    PlcControlError,
    PlcRunController,
    STOP_FUNCTION,
    STOP_TAG,
    STOP_TAG_LENGTH,
    decode_control_request,
    decode_stop_request,
    encode_control_request,
    encode_control_response,
    encode_stop_request,
    encode_stop_response,
    handle_control,
    handle_stop,
)
from quacks7.s7comm.server import S7commServer
from quacks7.s7comm.session import PendingActivationState, S7Session


def _control_pi_request(pdu_ref, service_name, parameter_block):
    tag = service_name.encode("ascii")
    param = (
        struct.pack(">B6xBH", CONTROL_FUNCTION, 0xFD, len(parameter_block))
        + parameter_block
        + bytes((len(tag),))
        + tag)
    header = s7header.encode_job(pdu_ref, len(param), 0)
    return header + param


def _delete_id(type_code, block_number, filesystem=b"P"):
    return type_code + ("%05d" % block_number).encode("ascii") + filesystem


def _delete_request(pdu_ref, identifiers):
    parameter_block = bytes((len(identifiers), 0x00)) + b"".join(identifiers)
    return _control_pi_request(pdu_ref, PI_DELETE, parameter_block)


def _insert_request(pdu_ref, identifiers):
    parameter_block = bytes((len(identifiers), 0x00)) + b"".join(identifiers)
    return _control_pi_request(pdu_ref, PI_INSERT, parameter_block)


def _ready_session():
    session = S7Session(peer_address=("127.0.0.1", 12000))
    session.on_cotp_connected(
        local_ref=0x0100, remote_ref=1,
        local_tsap=b"\x01\x02", remote_tsap=b"\x01\x00")
    session.on_setup_comm(
        pdu_size=240, max_amq_calling=1, max_amq_called=1)
    return session


def _raw_db_payload(block_number=999, payload=b"\xa5\x5a",
                    interface=b"\x5a\x00\x05\xe7\x03\x05\x00\x01"
                              b"\x00\x11\x04\x01\x02\x0c"):
    raw = bytearray(88)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = 0x0A
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", len(raw))
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", len(payload))
    data_start = 36 + len(interface)
    raw[36:data_start] = interface
    raw[data_start:data_start + len(payload)] = payload
    return bytes(raw)


def _stage_pending_db(session, block_number=999, raw=None, deadline=None,
                      staged_block_type=block_download.BLOCK_TYPE_DB,
                      decoded_data=b"\xa5\x5a"):
    if raw is None:
        raw = _raw_db_payload(
            block_number=block_number, payload=decoded_data)
    pending = session.begin_download(
        block_type=block_download.BLOCK_TYPE_DB,
        block_number=block_number,
        filename=(b"_0B" + ("%05d" % block_number).encode("ascii") + b"P"),
        filesystem=b"P",
        expected_load_memory_length=len(raw),
        expected_mc7_length=len(decoded_data))
    if deadline is not None:
        pending.deadline = deadline
    pending.pending_activation_state = PendingActivationState(
        block_type=staged_block_type,
        block_number=block_number,
        filename=pending.filename,
        decoded_data_bytes=decoded_data,
        interface_bytes=raw[36:50],
        expected_load_memory_length=len(raw),
        observed_load_memory_length=len(raw),
        expected_mc7_length=len(decoded_data),
        observed_mc7_length=len(decoded_data))
    return pending


class FakeDeleteCpu(object):

    def __init__(self, blocks):
        self.blocks = set(blocks)
        self.removed = []

    def getBlockInfos(self, getOBInfo=False, getFCInfo=False,
                      getFBInfo=False, getDBInfo=False, getUDTInfo=False):
        wants = set()
        if getOBInfo:
            wants.add(BlockInfo.TYPE_OB)
        if getFCInfo:
            wants.add(BlockInfo.TYPE_FC)
        if getFBInfo:
            wants.add(BlockInfo.TYPE_FB)
        if getDBInfo:
            wants.add(BlockInfo.TYPE_DB)
        if getUDTInfo:
            wants.add(BlockInfo.TYPE_UDT)
        return [BlockInfo(block_type, block_number)
                for block_type, block_number in sorted(self.blocks)
                if block_type in wants]

    def removeBlock(self, block_info, sanityChecks=True):
        key = (block_info.blockType, block_info.blockIndex)
        if key not in self.blocks:
            raise KeyError(key)
        self.blocks.remove(key)
        self.removed.append((key, sanityChecks))


class FakeActivationCpu(object):

    def __init__(self):
        self._dbs = {}

    def addDB(self, db):
        self._dbs[db.index] = db

    def getDB(self, number):
        return self._dbs.get(number)


class FakeFailingActivationCpu(FakeActivationCpu):

    def addDB(self, db):
        self._dbs[db.index] = db
        raise RuntimeError("simulated addDB failure")

    def removeBlock(self, block_info, sanityChecks=True):
        self._dbs.pop(block_info.blockIndex, None)


class PlcRunControllerTest(unittest.TestCase):

    def test_default_state_is_run(self):
        c = PlcRunController()
        self.assertEqual(c.state, PlcRunController.STATE_RUN)
        self.assertTrue(c.is_running)

    def test_stop_transitions_to_stop(self):
        c = PlcRunController()
        c.stop()
        self.assertEqual(c.state, PlcRunController.STATE_STOP)
        self.assertFalse(c.is_running)

    def test_warm_start_returns_to_run(self):
        c = PlcRunController(state=PlcRunController.STATE_STOP)
        c.warm_start()
        self.assertEqual(c.state, PlcRunController.STATE_RUN)

    def test_cold_start_returns_to_run(self):
        c = PlcRunController(state=PlcRunController.STATE_STOP)
        c.cold_start()
        self.assertEqual(c.state, PlcRunController.STATE_RUN)

    def test_memory_reset_sets_memreset(self):
        c = PlcRunController()
        c.memory_reset()
        self.assertEqual(c.state, PlcRunController.STATE_MEMRESET)
        self.assertFalse(c.is_running)

    def test_delete_blocks_routes_to_cpu(self):
        cpu = FakeDeleteCpu({(BlockInfo.TYPE_DB, 7)})
        c = PlcRunController(cpu=cpu)
        c.delete_blocks([BlockInfo(BlockInfo.TYPE_DB, 7)])
        self.assertEqual(cpu.removed,
                         [((BlockInfo.TYPE_DB, 7), False)])


class ServerLiveBlockDownloadPlcControlGateTest(unittest.TestCase):

    def test_server_default_rejects_insert_and_clears_pending_download(self):
        cpu = FakeActivationCpu()
        server = S7commServer(cpu=cpu)
        session = _ready_session()
        _stage_pending_db(session, block_number=999)
        pdu = _insert_request(0x0E20, [_delete_id(b"0B", 999)])

        resp = server._dispatch_s7(session, pdu)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(session.pending_download)
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0x81)
        self.assertEqual(header.error_code, 0x04)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_server_default_rejects_delete_before_cpu_mutation(self):
        cpu = FakeDeleteCpu({(BlockInfo.TYPE_DB, 7)})
        server = S7commServer(cpu=cpu)
        session = _ready_session()
        pdu = _delete_request(0x0E21, [_delete_id(b"0B", 7)])

        resp = server._dispatch_s7(session, pdu)

        self.assertEqual(cpu.blocks, {(BlockInfo.TYPE_DB, 7)})
        self.assertEqual(cpu.removed, [])
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0x81)
        self.assertEqual(header.error_code, 0x04)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")


# ---------------------------------------------------------------------------
# PLC Stop (0x29)
# ---------------------------------------------------------------------------

class EncodeStopRequestTest(unittest.TestCase):

    def test_stop_pdu_has_fixed_shape(self):
        pdu = encode_stop_request(pdu_ref=0x1234)
        header, param, data = s7header.split(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(header.pdu_ref, 0x1234)
        self.assertEqual(len(param), 16)
        self.assertEqual(param[0], STOP_FUNCTION)
        self.assertEqual(param[6], STOP_TAG_LENGTH)
        self.assertEqual(param[7:], STOP_TAG)
        self.assertEqual(data, b"")


class DecodeStopRequestTest(unittest.TestCase):

    def test_roundtrip_stop_request(self):
        pdu = encode_stop_request(pdu_ref=0x9ABC)
        header = decode_stop_request(pdu)
        self.assertEqual(header.pdu_ref, 0x9ABC)

    def test_wrong_function_rejected(self):
        pdu = bytearray(encode_stop_request(0))
        pdu[10] = 0x28  # swap 0x29 → 0x28
        with self.assertRaises(PlcControlError):
            decode_stop_request(bytes(pdu))

    def test_bad_tag_rejected(self):
        pdu = bytearray(encode_stop_request(0))
        pdu[-1] = ord("X")  # corrupt last byte of P_PROGRAM
        with self.assertRaises(PlcControlError):
            decode_stop_request(bytes(pdu))

    def test_bad_tag_length_byte_rejected(self):
        pdu = bytearray(encode_stop_request(0))
        pdu[16] = 0x08  # tag-length byte at offset 6 of param (= 10+6)
        with self.assertRaises(PlcControlError):
            decode_stop_request(bytes(pdu))

    def test_ack_not_accepted_as_request(self):
        # Stop responses are Ack-Data, not Job — decoder must reject.
        resp = encode_stop_response(0)
        with self.assertRaises(PlcControlError):
            decode_stop_request(resp)


class EncodeStopResponseTest(unittest.TestCase):

    def test_response_is_empty_ack_data(self):
        pdu = encode_stop_response(pdu_ref=0x42)
        header, param, data = s7header.split(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x42)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")


class HandleStopTest(unittest.TestCase):
    """Phase 3 acceptance criterion 11, part A: Stop PDU flips state."""

    def setUp(self):
        self.controller = PlcRunController()
        self.session = S7Session()

    def test_stop_flips_controller_state(self):
        self.assertTrue(self.controller.is_running)
        pdu = encode_stop_request(pdu_ref=0x0007)
        resp = handle_stop(self.session, pdu, self.controller)
        self.assertEqual(self.controller.state, PlcRunController.STATE_STOP)
        header, _, _ = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x0007)

    def test_stop_touches_session(self):
        before = self.session.last_activity
        pdu = encode_stop_request(pdu_ref=1)
        handle_stop(self.session, pdu, self.controller)
        self.assertGreaterEqual(self.session.last_activity, before)

    def test_stop_on_already_stopped_is_idempotent(self):
        self.controller.stop()
        pdu = encode_stop_request(pdu_ref=0)
        handle_stop(self.session, pdu, self.controller)
        self.assertEqual(self.controller.state, PlcRunController.STATE_STOP)


# ---------------------------------------------------------------------------
# PLC Control (0x28)
# ---------------------------------------------------------------------------

class EncodeControlRequestTest(unittest.TestCase):

    def test_warm_restart_shape(self):
        pdu = encode_control_request(pdu_ref=0x55AA,
                                     pi_service=PI_WARM_RESTART)
        header, param, data = s7header.split(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(header.pdu_ref, 0x55AA)
        self.assertEqual(param[0], CONTROL_FUNCTION)
        # PI block ends with the ASCII tag.
        self.assertIn(b"P_PROGRAM", param)
        self.assertEqual(data, b"")

    def test_cold_start_shape(self):
        pdu = encode_control_request(0, PI_COLD_START)
        _, param, _ = s7header.split(pdu)
        self.assertIn(b"_GARB", param)

    def test_memory_reset_shape(self):
        pdu = encode_control_request(0, PI_MEMORY_RESET)
        _, param, _ = s7header.split(pdu)
        self.assertIn(b"_MRES", param)

    def test_oversized_tag_rejected(self):
        with self.assertRaises(PlcControlError):
            encode_control_request(0, "X" * 300)


class DecodeControlRequestTest(unittest.TestCase):

    def test_warm_restart_roundtrip(self):
        pdu = encode_control_request(pdu_ref=0x11, pi_service=PI_WARM_RESTART)
        header, tag = decode_control_request(pdu)
        self.assertEqual(header.pdu_ref, 0x11)
        self.assertEqual(tag, PI_WARM_RESTART)

    def test_cold_start_roundtrip(self):
        pdu = encode_control_request(0, PI_COLD_START)
        _, tag = decode_control_request(pdu)
        self.assertEqual(tag, PI_COLD_START)

    def test_memory_reset_roundtrip(self):
        pdu = encode_control_request(0, PI_MEMORY_RESET)
        _, tag = decode_control_request(pdu)
        self.assertEqual(tag, PI_MEMORY_RESET)

    def test_wrong_function_rejected(self):
        pdu = bytearray(encode_control_request(0, PI_WARM_RESTART))
        pdu[10] = 0x29
        with self.assertRaises(PlcControlError):
            decode_control_request(bytes(pdu))

    def test_truncated_param_rejected(self):
        pdu = encode_control_request(0, PI_WARM_RESTART)
        # Chop off the whole PI block.
        header, param, _ = s7header.split(pdu)
        short_param = param[:5]
        short_pdu = s7header.encode_job(0, len(short_param), 0) + short_param
        with self.assertRaises(PlcControlError):
            decode_control_request(short_pdu)

    def test_unknown_tag_rejected(self):
        pdu = encode_control_request(0, "P_PROGRAM")
        bad = bytearray(pdu)
        # Overwrite the trailing tag bytes with something unknown.
        for i, ch in enumerate(b"XXXXXXXXX"):
            bad[-(9 - i)] = ch
        with self.assertRaises(PlcControlError):
            decode_control_request(bytes(bad))

    def test_delete_db_only_request_decodes_block_identifier(self):
        pdu = _delete_request(0x0D01, [_delete_id(b"0B", 123)])

        header, request = decode_control_request(pdu)

        self.assertEqual(header.pdu_ref, 0x0D01)
        self.assertEqual(request, PI_DELETE)
        self.assertEqual(len(request.block_identifiers), 1)
        self.assertEqual(request.block_identifiers[0].block_type,
                         BlockInfo.TYPE_DB)
        self.assertEqual(request.block_identifiers[0].block_number, 123)
        self.assertEqual(request.block_identifiers[0].filesystem, b"P")

    def test_delete_mixed_type_request_decodes_all_identifiers(self):
        pdu = _delete_request(0, [
            _delete_id(b"0A", 1),
            _delete_id(b"0B", 2),
            _delete_id(b"0D", 3),
            _delete_id(b"0F", 4),
        ])

        _header, request = decode_control_request(pdu)

        self.assertEqual(
            [(ident.block_type, ident.block_number)
             for ident in request.block_identifiers],
            [(BlockInfo.TYPE_OB, 1),
             (BlockInfo.TYPE_DB, 2),
             (BlockInfo.TYPE_FC, 3),
             (BlockInfo.TYPE_FB, 4)])

    def test_delete_request_with_count_mismatch_is_rejected(self):
        parameter_block = (
            bytes((2, 0x00))
            + _delete_id(b"0B", 1))
        pdu = _control_pi_request(0, PI_DELETE, parameter_block)

        with self.assertRaises(PlcControlError):
            decode_control_request(pdu)

    def test_delete_request_with_empty_list_is_rejected(self):
        pdu = _delete_request(0, [])

        with self.assertRaises(PlcControlError):
            decode_control_request(pdu)

    def test_delete_request_with_duplicate_identifier_is_rejected(self):
        pdu = _delete_request(0, [
            _delete_id(b"0B", 1),
            _delete_id(b"0B", 1),
        ])

        with self.assertRaises(PlcControlError):
            decode_control_request(pdu)

    def test_delete_request_with_noncanonical_identifier_is_rejected(self):
        pdu = _delete_request(0, [_delete_id(b"0b", 1, filesystem=b"p")])

        with self.assertRaises(PlcControlError):
            decode_control_request(pdu)

    def test_delete_request_over_sixteen_blocks_is_rejected(self):
        parameter_block = (
            bytes((17, 0x00))
            + b"".join(_delete_id(b"0B", i) for i in range(17)))
        pdu = _control_pi_request(0, PI_DELETE, parameter_block)

        with self.assertRaises(PlcControlError):
            decode_control_request(pdu)

    def test_delete_request_accepts_sixteen_blocks(self):
        pdu = _delete_request(
            0, [_delete_id(b"0B", i) for i in range(16)])

        _header, request = decode_control_request(pdu)

        self.assertEqual(len(request.block_identifiers), 16)

    def test_insert_db_request_decodes_single_block_identifier(self):
        pdu = _insert_request(0x0E01, [_delete_id(b"0B", 999)])

        header, request = decode_control_request(pdu)

        self.assertEqual(header.pdu_ref, 0x0E01)
        self.assertEqual(request, PI_INSERT)
        self.assertEqual(len(request.block_identifiers), 1)
        self.assertEqual(request.block_identifiers[0].block_type,
                         BlockInfo.TYPE_DB)
        self.assertEqual(request.block_identifiers[0].block_number, 999)

    def test_insert_requires_exactly_one_identifier(self):
        with self.assertRaises(PlcControlError):
            decode_control_request(_insert_request(0, []))
        with self.assertRaises(PlcControlError):
            decode_control_request(_insert_request(0, [
                _delete_id(b"0B", 1),
                _delete_id(b"0B", 2),
            ]))

    def test_insert_rejects_non_db_identifier(self):
        pdu = _insert_request(0, [_delete_id(b"0A", 1)])

        with self.assertRaises(PlcControlError):
            decode_control_request(pdu)


class EncodeControlResponseTest(unittest.TestCase):

    def test_response_is_empty_ack_data(self):
        pdu = encode_control_response(pdu_ref=0x99)
        header, param, data = s7header.split(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x99)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")


class HandleControlTest(unittest.TestCase):
    """Phase 3 acceptance criterion 11, part B: warm-restart returns RUN."""

    def setUp(self):
        self.controller = PlcRunController(state=PlcRunController.STATE_STOP)
        self.session = S7Session()

    def test_warm_restart_flips_to_run(self):
        pdu = encode_control_request(0x0100, PI_WARM_RESTART)
        resp = handle_control(self.session, pdu, self.controller)
        self.assertEqual(self.controller.state, PlcRunController.STATE_RUN)
        header, _, _ = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x0100)

    def test_cold_start_flips_to_run(self):
        pdu = encode_control_request(0, PI_COLD_START)
        handle_control(self.session, pdu, self.controller)
        self.assertEqual(self.controller.state, PlcRunController.STATE_RUN)

    def test_memory_reset_flips_to_memreset(self):
        pdu = encode_control_request(0, PI_MEMORY_RESET)
        handle_control(self.session, pdu, self.controller)
        self.assertEqual(self.controller.state,
                         PlcRunController.STATE_MEMRESET)

    def test_control_touches_session(self):
        before = self.session.last_activity
        pdu = encode_control_request(0, PI_WARM_RESTART)
        handle_control(self.session, pdu, self.controller)
        self.assertGreaterEqual(self.session.last_activity, before)

    def test_delete_db_only_request_removes_db(self):
        cpu = FakeDeleteCpu({(BlockInfo.TYPE_DB, 12)})
        controller = PlcRunController(cpu=cpu)
        pdu = _delete_request(0x0D10, [_delete_id(b"0B", 12)])

        resp = handle_control(self.session, pdu, controller)

        self.assertEqual(cpu.removed,
                         [((BlockInfo.TYPE_DB, 12), False)])
        header, _, _ = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x0D10)

    def test_delete_ob_only_request_removes_ob(self):
        cpu = FakeDeleteCpu({(BlockInfo.TYPE_OB, 1)})
        controller = PlcRunController(cpu=cpu)
        pdu = _delete_request(0, [_delete_id(b"0A", 1)])

        handle_control(self.session, pdu, controller)

        self.assertEqual(cpu.removed,
                         [((BlockInfo.TYPE_OB, 1), False)])

    def test_delete_mixed_type_request_removes_each_existing_block(self):
        blocks = {
            (BlockInfo.TYPE_OB, 1),
            (BlockInfo.TYPE_DB, 2),
            (BlockInfo.TYPE_FC, 3),
            (BlockInfo.TYPE_FB, 4),
        }
        cpu = FakeDeleteCpu(blocks)
        controller = PlcRunController(cpu=cpu)
        pdu = _delete_request(0, [
            _delete_id(b"0A", 1),
            _delete_id(b"0B", 2),
            _delete_id(b"0D", 3),
            _delete_id(b"0F", 4),
        ])

        handle_control(self.session, pdu, controller)

        self.assertEqual(
            [item[0] for item in cpu.removed],
            [(BlockInfo.TYPE_OB, 1),
             (BlockInfo.TYPE_DB, 2),
             (BlockInfo.TYPE_FC, 3),
             (BlockInfo.TYPE_FB, 4)])

    def test_delete_missing_block_reports_error_and_removes_existing_blocks(self):
        cpu = FakeDeleteCpu({
            (BlockInfo.TYPE_DB, 1),
            (BlockInfo.TYPE_DB, 2),
        })
        controller = PlcRunController(cpu=cpu)
        pdu = _delete_request(0, [
            _delete_id(b"0B", 1),
            _delete_id(b"0B", 99),
            _delete_id(b"0B", 2),
        ])

        resp = handle_control(self.session, pdu, controller)

        self.assertEqual(
            cpu.removed,
            [((BlockInfo.TYPE_DB, 1), False),
             ((BlockInfo.TYPE_DB, 2), False)])
        self.assertEqual(cpu.blocks, set())
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)
        self.assertNotEqual(header.error_code, 0)

    def test_insert_activates_staged_db_from_decoded_bytes(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E10, [_delete_id(b"0B", 999)])

        resp = handle_control(self.session, pdu, controller)

        db = cpu.getDB(999)
        self.assertIsNotNone(db)
        self.assertEqual(
            bytes(db.structInstance.memory.getDataBytes()[:2]),
            b"\x11\x22")
        self.assertIsNone(self.session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.pdu_ref, 0x0E10)

    def test_insert_rejects_existing_db_without_overwriting_and_clears_staged_db(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999,
            raw=_raw_db_payload(block_number=999, payload=b"\x11\x22"),
            decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E1B, [_delete_id(b"0B", 999)])
        handle_control(self.session, pdu, controller)
        self.assertIsNone(self.session.pending_download)

        _stage_pending_db(
            self.session, block_number=999,
            raw=_raw_db_payload(block_number=999, payload=b"\xa5\x5a"),
            decoded_data=b"\xa5\x5a")
        pending_out = bytearray(b"queued-job")

        resp = handle_control(
            self.session, pdu, controller, pending_out=pending_out)

        db = cpu.getDB(999)
        self.assertEqual(
            bytes(db.structInstance.memory.getDataBytes()[:2]),
            b"\x11\x22")
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(pending_out, bytearray())
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)
        self.assertNotEqual(header.error_code, 0)

    def test_insert_rejects_malformed_decoded_state_and_clears_staged_db(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        staged = self.session.pending_download.pending_activation_state
        staged.decoded_data_bytes = None
        pdu = _insert_request(0x0E21, [_delete_id(b"0B", 999)])
        pending_out = bytearray(b"queued-job")

        resp = handle_control(
            self.session, pdu, controller, pending_out=pending_out)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(pending_out, bytearray())
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_catches_install_exception_and_clears_staged_db(self):
        cpu = FakeFailingActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E23, [_delete_id(b"0B", 999)])
        pending_out = bytearray(b"queued-job")

        resp = handle_control(
            self.session, pdu, controller, pending_out=pending_out)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(pending_out, bytearray())
        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertNotEqual(header.error_class, 0)
        self.assertNotEqual(header.error_code, 0)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_insert_does_not_activate_staged_db_from_another_session(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        other_session = _ready_session()
        _stage_pending_db(other_session, block_number=999)
        pdu = _insert_request(0x0E22, [_delete_id(b"0B", 999)])

        resp = handle_control(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNotNone(other_session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_rejects_missing_staged_activation(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        pdu = _insert_request(0x0E11, [_delete_id(b"0B", 999)])

        resp = handle_control(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)
        self.assertNotEqual(header.error_code, 0)

    def test_insert_rejects_mismatched_block_number(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        pdu = _insert_request(0x0E12, [_delete_id(b"0B", 998)])
        pending_out = bytearray(b"queued-job")

        resp = handle_control(
            self.session, pdu, controller, pending_out=pending_out)

        self.assertIsNone(cpu.getDB(998))
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(pending_out, bytearray())
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_rejects_mismatched_filesystem_and_clears_staged_db(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        pdu = _insert_request(0x0E19, [_delete_id(b"0B", 999, b"A")])

        resp = handle_control(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_rejects_mismatched_staged_block_type(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999,
            staged_block_type=block_download.BLOCK_TYPE_FC)
        pdu = _insert_request(0x0E13, [_delete_id(b"0B", 999)])

        resp = handle_control(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_rejects_expired_pending_download(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999,
            deadline=time.monotonic() - 1.0)
        pdu = _insert_request(0x0E14, [_delete_id(b"0B", 999)])

        resp = handle_control(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_duplicate_after_activation_is_rejected(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        pdu = _insert_request(0x0E15, [_delete_id(b"0B", 999)])
        handle_control(self.session, pdu, controller)

        resp = handle_control(self.session, pdu, controller)

        self.assertIsNotNone(cpu.getDB(999))
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_malformed_insert_returns_error_ack(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        malformed = _insert_request(0x0E16, [
            _delete_id(b"0B", 999),
            _delete_id(b"0B", 999),
        ])
        pending_out = bytearray(b"queued-job")

        resp = handle_control(
            self.session, malformed, controller, pending_out=pending_out)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertNotEqual(header.error_class, 0)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(pending_out, bytearray())

    def test_malformed_insert_corrupt_length_clears_staged_download(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        pdu = _insert_request(0x0E1C, [_delete_id(b"0B", 999)])
        header, param, data = s7header.split(pdu)
        malformed_param = bytearray(param)
        malformed_param[8:10] = struct.pack(">H", len(param) + 1)
        malformed = (
            s7header.encode_job(
                header.pdu_ref, len(malformed_param), len(data))
            + bytes(malformed_param)
            + data)
        pending_out = bytearray(b"queued-job")

        resp = handle_control(
            self.session, malformed, controller, pending_out=pending_out)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertNotEqual(header.error_class, 0)
        self.assertEqual(header.pdu_ref, 0x0E1C)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(pending_out, bytearray())

    def test_malformed_insert_with_data_clears_staged_download(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        valid_insert = _insert_request(0x0E1D, [_delete_id(b"0B", 999)])
        header, param, _data = s7header.split(valid_insert)
        malformed_data = b"\x00\x01"
        malformed = (
            s7header.encode_job(
                header.pdu_ref, len(param), len(malformed_data))
            + param
            + malformed_data)
        pending_out = bytearray(b"queued-job")

        resp = handle_control(
            self.session, malformed, controller, pending_out=pending_out)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertNotEqual(header.error_class, 0)
        self.assertEqual(header.pdu_ref, 0x0E1D)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")
        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(pending_out, bytearray())

        resp = handle_control(self.session, valid_insert, controller)

        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)
        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)

    def test_legacy_control_does_not_clear_staged_activation(self):
        _stage_pending_db(self.session, block_number=999)
        pdu = encode_control_request(0x0E17, PI_WARM_RESTART)

        handle_control(self.session, pdu, self.controller)

        self.assertIsNotNone(self.session.pending_download)
        self.assertIsNotNone(
            self.session.pending_download.pending_activation_state)

    def test_malformed_legacy_control_clears_staged_activation(self):
        _stage_pending_db(self.session, block_number=999)
        malformed = bytearray(encode_control_request(0x0E18, PI_WARM_RESTART))
        malformed[-1] = ord("X")
        pending_out = bytearray(b"queued-job")

        resp = handle_control(
            self.session, bytes(malformed), self.controller,
            pending_out=pending_out)

        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(pending_out, bytearray())

    def test_malformed_legacy_control_prevents_later_stale_insert(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        malformed = bytearray(encode_control_request(0x0E24, PI_WARM_RESTART))
        malformed[-1] = ord("X")
        handle_control(self.session, bytes(malformed), controller)

        resp = handle_control(
            self.session,
            _insert_request(0x0E25, [_delete_id(b"0B", 999)]),
            controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)


class StopThenWarmRestartRoundTripTest(unittest.TestCase):
    """Phase 3 acceptance criterion 11, full round-trip."""

    def test_full_cycle(self):
        controller = PlcRunController()
        session = S7Session()

        # Start running.
        self.assertEqual(controller.state, PlcRunController.STATE_RUN)

        # Stop.
        stop = encode_stop_request(1)
        handle_stop(session, stop, controller)
        self.assertEqual(controller.state, PlcRunController.STATE_STOP)

        # Warm restart.
        warm = encode_control_request(2, PI_WARM_RESTART)
        handle_control(session, warm, controller)
        self.assertEqual(controller.state, PlcRunController.STATE_RUN)


if __name__ == "__main__":
    unittest.main()
