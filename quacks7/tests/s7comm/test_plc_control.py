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
from unittest.mock import patch

from awlsim.awlcompiler.tokenizer import AwlParser
from awlsim.common.blockinfo import BlockInfo
from awlsim.common.sources import AwlSource
from awlsim.core.main import AwlSim
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download, plc_control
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
    handle_control as _handle_control,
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


def _handle_control_live(session, request_pdu, controller, pending_out=None):
    return _handle_control(
        session, request_pdu, controller,
        allow_live_block_download=True, pending_out=pending_out)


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


def _stage_pending_code(session, block_type, block_number=1, filesystem=b"P",
                        deadline=None, parse_tree=None, awl_text=None):
    type_code = {
        block_download.BLOCK_TYPE_OB: b"0A",
        block_download.BLOCK_TYPE_FC: b"0D",
        block_download.BLOCK_TYPE_FB: b"0F",
        block_download.BLOCK_TYPE_UDT: b"11",
    }[block_type]
    filename = (
        b"_" + type_code + ("%05d" % block_number).encode("ascii")
        + filesystem)
    pending = session.begin_download(
        block_type=block_type,
        block_number=block_number,
        filename=filename,
        filesystem=filesystem,
        expected_load_memory_length=76,
        expected_mc7_length=4)
    if deadline is not None:
        pending.deadline = deadline
    if parse_tree is None:
        parse_tree = object()
    pending.pending_activation_state = PendingActivationState(
        block_type=block_type,
        block_number=block_number,
        filename=filename,
        decoded_data_bytes=b"\x00\x00\x65\x00",
        interface_bytes=b"",
        expected_load_memory_length=76,
        observed_load_memory_length=76,
        expected_mc7_length=4,
        observed_mc7_length=4,
        awl_text=awl_text,
        parse_tree=parse_tree)
    return pending


def _complete_staged_activation(session):
    staged = session.pending_download.pending_activation_state
    session.stage_pending_activation(staged)
    session.clear_pending_download()
    return staged


def _parse_awl(awl):
    parser = AwlParser()
    parser.parseData(awl.encode(AwlSource.ENCODING))
    return parser.getParseTree()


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


class FakeCodeActivationCpu(object):

    def __init__(self):
        self.loads = []

    def load(self, parse_tree, rebuild=False):
        self.loads.append((parse_tree, rebuild))


class FakeFailingCodeActivationCpu(FakeCodeActivationCpu):

    def load(self, parse_tree, rebuild=False):
        self.loads.append((parse_tree, rebuild))
        raise RuntimeError("simulated code load failure")


class FakeFailingActivationCpu(FakeActivationCpu):

    def addDB(self, db):
        self._dbs[db.index] = db
        raise RuntimeError("simulated addDB failure")

    def removeBlock(self, block_info, sanityChecks=True):
        self._dbs.pop(block_info.blockIndex, None)


class FakeFailingReplacementCpu(FakeActivationCpu):

    def __init__(self):
        super(FakeFailingReplacementCpu, self).__init__()
        self.fail_add = False

    def addDB(self, db):
        self._dbs[db.index] = db
        if self.fail_add:
            raise RuntimeError("simulated replacement addDB failure")

    def removeBlock(self, block_info, sanityChecks=True):
        self._dbs.pop(block_info.blockIndex, None)


class FakeInfoOnlyExistingDbCpu(object):

    def __init__(self):
        self.removed = []
        self.added = []

    def getBlockInfos(self, getDBInfo=False):
        if not getDBInfo:
            return []
        return [BlockInfo(BlockInfo.TYPE_DB, 999)]

    def addDB(self, db):
        self.added.append(db)

    def removeBlock(self, block_info, sanityChecks=True):
        self.removed.append((block_info.blockType, block_info.blockIndex))


class FakeBlock(object):

    def __init__(self, index, label=None, interface_fingerprint=None):
        self.index = index
        self.label = label
        self.interface_fingerprint = interface_fingerprint


class FakeMultiActivationCpu(object):

    _GETTERS = {
        BlockInfo.TYPE_OB: "getOB",
        BlockInfo.TYPE_DB: "getDB",
        BlockInfo.TYPE_FC: "getFC",
        BlockInfo.TYPE_FB: "getFB",
        BlockInfo.TYPE_UDT: "getUDT",
    }
    _ADDERS = {
        BlockInfo.TYPE_OB: "addOB",
        BlockInfo.TYPE_DB: "addDB",
        BlockInfo.TYPE_FC: "addFC",
        BlockInfo.TYPE_FB: "addFB",
        BlockInfo.TYPE_UDT: "addUDT",
    }
    _REMOVERS = {
        BlockInfo.TYPE_OB: "removeOB",
        BlockInfo.TYPE_DB: "removeDB",
        BlockInfo.TYPE_FC: "removeFC",
        BlockInfo.TYPE_FB: "removeFB",
        BlockInfo.TYPE_UDT: "removeUDT",
    }

    def __init__(self):
        self.blocks = {}
        self.fail_add = set()
        self.load_calls = []

    def load(self, parse_tree, rebuild=False):
        self.load_calls.append((parse_tree, rebuild))
        raise AssertionError("live CPU load must not be used for activation")

    def _get(self, block_type, index):
        return self.blocks.get((block_type, index))

    def _add(self, block_type, block):
        if block_type in self.fail_add:
            raise RuntimeError("simulated add failure")
        self.blocks[(block_type, block.index)] = block

    def _remove(self, block_type, index):
        return self.blocks.pop((block_type, index), None)

    def getOB(self, index):
        return self._get(BlockInfo.TYPE_OB, index)

    def getDB(self, index):
        return self._get(BlockInfo.TYPE_DB, index)

    def getFC(self, index):
        return self._get(BlockInfo.TYPE_FC, index)

    def getFB(self, index):
        return self._get(BlockInfo.TYPE_FB, index)

    def getUDT(self, index):
        return self._get(BlockInfo.TYPE_UDT, index)

    def addOB(self, block):
        self._add(BlockInfo.TYPE_OB, block)

    def addDB(self, block):
        self._add(BlockInfo.TYPE_DB, block)

    def addFC(self, block):
        self._add(BlockInfo.TYPE_FC, block)

    def addFB(self, block):
        self._add(BlockInfo.TYPE_FB, block)

    def addUDT(self, block):
        self._add(BlockInfo.TYPE_UDT, block)

    def removeOB(self, index):
        return self._remove(BlockInfo.TYPE_OB, index)

    def removeDB(self, index):
        return self._remove(BlockInfo.TYPE_DB, index)

    def removeFC(self, index):
        return self._remove(BlockInfo.TYPE_FC, index)

    def removeFB(self, index):
        return self._remove(BlockInfo.TYPE_FB, index)

    def removeUDT(self, index):
        return self._remove(BlockInfo.TYPE_UDT, index)


class FakeShadowCpu(FakeMultiActivationCpu):
    pass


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

    def test_warm_start_rebuilds_pending_deferred_activation_once(self):
        class Cpu(object):

            def __init__(self):
                self.build_calls = 0

            def build(self):
                self.build_calls += 1

        cpu = Cpu()
        c = PlcRunController(state=PlcRunController.STATE_STOP, cpu=cpu)
        c.mark_rebuild_pending()

        c.warm_start()
        c.warm_start()

        self.assertEqual(cpu.build_calls, 1)
        self.assertFalse(c.has_pending_rebuild)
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

    def test_default_scan_boundary_activation_is_not_allowed(self):
        c = PlcRunController()
        self.assertTrue(hasattr(c, "can_activate_at_scan_boundary"))
        self.assertFalse(c.can_activate_at_scan_boundary([], c.cpu))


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

    def test_insert_request_decodes_canonical_block_identifiers(self):
        pdu = _insert_request(0x0E01, [_delete_id(b"0B", 999)])

        header, request = decode_control_request(pdu)

        self.assertEqual(header.pdu_ref, 0x0E01)
        self.assertEqual(request, PI_INSERT)
        self.assertEqual(len(request.block_identifiers), 1)
        self.assertEqual(request.block_identifiers[0].block_type,
                         BlockInfo.TYPE_DB)
        self.assertEqual(request.block_identifiers[0].block_number, 999)

    def test_insert_request_decodes_multi_code_and_db_identifiers(self):
        pdu = _insert_request(0x0E02, [
            _delete_id(b"0A", 1),
            _delete_id(b"0D", 2),
            _delete_id(b"0F", 3),
            _delete_id(b"11", 4),
            _delete_id(b"0B", 5),
        ])

        _header, request = decode_control_request(pdu)

        self.assertEqual(
            [(ident.block_type, ident.block_number)
             for ident in request.block_identifiers],
            [(BlockInfo.TYPE_OB, 1),
             (BlockInfo.TYPE_FC, 2),
             (BlockInfo.TYPE_FB, 3),
             (BlockInfo.TYPE_UDT, 4),
             (BlockInfo.TYPE_DB, 5)])

    def test_insert_rejects_empty_and_duplicate_identifiers(self):
        with self.assertRaises(PlcControlError):
            decode_control_request(_insert_request(0, []))
        with self.assertRaises(PlcControlError):
            decode_control_request(_insert_request(0, [
                _delete_id(b"0B", 1),
                _delete_id(b"0B", 1),
            ]))

    def test_insert_request_rejects_unsupported_identifier_type(self):
        pdu = _insert_request(0, [_delete_id(b"10", 1)])

        with self.assertRaises(PlcControlError):
            decode_control_request(pdu)


class EncodeControlResponseTest(unittest.TestCase):

    def test_response_has_0x28_param(self):
        # PLCSIM ground truth: PI-service success ack includes param=0x28.
        # Empty param caused STEP 7 to reject blocks with 0294:23.
        pdu = encode_control_response(pdu_ref=0x99)
        header, param, data = s7header.split(pdu)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x99)
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")


class HandleControlTest(unittest.TestCase):
    """Phase 3 acceptance criterion 11, part B: warm-restart returns RUN."""

    def setUp(self):
        self.controller = PlcRunController(state=PlcRunController.STATE_STOP)
        self.session = S7Session()

    def test_warm_restart_flips_to_run(self):
        pdu = encode_control_request(0x0100, PI_WARM_RESTART)
        resp = _handle_control_live(self.session, pdu, self.controller)
        self.assertEqual(self.controller.state, PlcRunController.STATE_RUN)
        header, _, _ = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x0100)

    def test_cold_start_flips_to_run(self):
        pdu = encode_control_request(0, PI_COLD_START)
        _handle_control_live(self.session, pdu, self.controller)
        self.assertEqual(self.controller.state, PlcRunController.STATE_RUN)

    def test_memory_reset_flips_to_memreset(self):
        pdu = encode_control_request(0, PI_MEMORY_RESET)
        _handle_control_live(self.session, pdu, self.controller)
        self.assertEqual(self.controller.state,
                         PlcRunController.STATE_MEMRESET)

    def test_control_touches_session(self):
        before = self.session.last_activity
        pdu = encode_control_request(0, PI_WARM_RESTART)
        _handle_control_live(self.session, pdu, self.controller)
        self.assertGreaterEqual(self.session.last_activity, before)

    def test_delete_db_only_request_removes_db(self):
        cpu = FakeDeleteCpu({(BlockInfo.TYPE_DB, 12)})
        controller = PlcRunController(cpu=cpu)
        pdu = _delete_request(0x0D10, [_delete_id(b"0B", 12)])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertEqual(cpu.removed,
                         [((BlockInfo.TYPE_DB, 12), False)])
        header, _, _ = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.pdu_ref, 0x0D10)

    def test_delete_ob_only_request_removes_ob(self):
        cpu = FakeDeleteCpu({(BlockInfo.TYPE_OB, 1)})
        controller = PlcRunController(cpu=cpu)
        pdu = _delete_request(0, [_delete_id(b"0A", 1)])

        _handle_control_live(self.session, pdu, controller)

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

        _handle_control_live(self.session, pdu, controller)

        self.assertEqual(
            [item[0] for item in cpu.removed],
            [(BlockInfo.TYPE_OB, 1),
             (BlockInfo.TYPE_DB, 2),
             (BlockInfo.TYPE_FC, 3),
             (BlockInfo.TYPE_FB, 4)])

    def test_delete_missing_block_still_succeeds(self):
        # _DELE = "clear load memory": STEP 7 signals it is done with the
        # transfer, not requesting a CPU block removal.  PLCSIM always acks
        # success (param=0x28, errclass=0) regardless of whether a block
        # is absent — returning 0x810a caused STEP 7 0294:23 + rollback.
        # Best-effort removal still runs; missing blocks are silently ignored.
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

        resp = _handle_control_live(self.session, pdu, controller)

        # Existing blocks were attempted for removal (best effort).
        self.assertEqual(
            cpu.removed,
            [((BlockInfo.TYPE_DB, 1), False),
             ((BlockInfo.TYPE_DB, 2), False)])
        self.assertEqual(cpu.blocks, set())
        # Response is always success with 0x28 param (PLCSIM ground truth).
        header, param, _ = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))

    def test_insert_activates_staged_db_from_decoded_bytes(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E10, [_delete_id(b"0B", 999)])

        resp = _handle_control_live(self.session, pdu, controller)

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

    def test_insert_defaults_to_disabled_and_clears_staged_activation(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E33, [_delete_id(b"0B", 999)])

        resp = _handle_control(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0x81)
        self.assertEqual(header.error_code, 0x04)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_insert_rejects_truthy_nonliteral_live_download_flag(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E34, [_delete_id(b"0B", 999)])

        resp = _handle_control(
            self.session, pdu, controller,
            allow_live_block_download=1)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0x81)
        self.assertEqual(header.error_code, 0x04)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_insert_rejects_existing_db_without_overwriting_and_clears_staged_db(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999,
            raw=_raw_db_payload(block_number=999, payload=b"\x11\x22"),
            decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E1B, [_delete_id(b"0B", 999)])
        _handle_control_live(self.session, pdu, controller)
        self.assertIsNone(self.session.pending_download)

        _stage_pending_db(
            self.session, block_number=999,
            raw=_raw_db_payload(block_number=999, payload=b"\xa5\x5a"),
            decoded_data=b"\xa5\x5a")
        pending_out = bytearray(b"queued-job")

        resp = _handle_control_live(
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

        resp = _handle_control_live(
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

        resp = _handle_control_live(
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

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNotNone(other_session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_rejects_single_staged_code_block_without_cpu_load(self):
        cases = [
            (block_download.BLOCK_TYPE_OB, b"0A"),
            (block_download.BLOCK_TYPE_FC, b"0D"),
            (block_download.BLOCK_TYPE_FB, b"0F"),
            (block_download.BLOCK_TYPE_UDT, b"11"),
        ]
        for pending_type, type_code in cases:
            with self.subTest(type_code=type_code):
                session = S7Session()
                parse_tree = object()
                _stage_pending_code(
                    session, pending_type, block_number=7,
                    parse_tree=parse_tree)
                cpu = FakeCodeActivationCpu()
                controller = PlcRunController(cpu=cpu)
                pdu = _insert_request(0x0E26, [_delete_id(type_code, 7)])

                resp = _handle_control_live(session, pdu, controller)

                self.assertEqual(cpu.loads, [])
                self.assertIsNone(session.pending_download)
                header, _, _ = s7header.split(resp)
                self.assertNotEqual(header.error_class, 0)

    def test_insert_rejects_multi_identifier_without_partial_activation(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        pdu = _insert_request(0x0E27, [
            _delete_id(b"0B", 999),
            _delete_id(b"0A", 1),
        ])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_multi_pending_in_stop_activates_all_after_full_validation(self):
        cpu = FakeMultiActivationCpu()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        shadow = FakeShadowCpu()
        shadow.addDB(FakeBlock(10, "new-db"))
        shadow.addOB(FakeBlock(1, "new-ob"))
        shadow.addFC(FakeBlock(2, "new-fc"))
        shadow.addFB(FakeBlock(3, "new-fb"))
        shadow.addUDT(FakeBlock(4, "new-udt"))
        _stage_pending_db(self.session, block_number=10)
        _complete_staged_activation(self.session)
        for pending_type, number in (
                (block_download.BLOCK_TYPE_OB, 1),
                (block_download.BLOCK_TYPE_FC, 2),
                (block_download.BLOCK_TYPE_FB, 3),
                (block_download.BLOCK_TYPE_UDT, 4)):
            _stage_pending_code(self.session, pending_type, block_number=number)
            _complete_staged_activation(self.session)
        self.assertIsNone(cpu.getDB(10))
        self.assertIsNone(cpu.getOB(1))
        pdu = _insert_request(0x0E2B, [
            _delete_id(b"0B", 10),
            _delete_id(b"0A", 1),
            _delete_id(b"0D", 2),
            _delete_id(b"0F", 3),
            _delete_id(b"11", 4),
        ])

        with patch.object(plc_control, "_build_deferred_activation_commit_shadow",
                          return_value=shadow):
            resp = _handle_control_live(self.session, pdu, controller)

        self.assertEqual(cpu.getDB(10).label, "new-db")
        self.assertEqual(cpu.getOB(1).label, "new-ob")
        self.assertEqual(cpu.getFC(2).label, "new-fc")
        self.assertEqual(cpu.getFB(3).label, "new-fb")
        self.assertEqual(cpu.getUDT(4).label, "new-udt")
        self.assertEqual(cpu.load_calls, [])
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))  # PLCSIM: success acks echo 0x28
        self.assertEqual(data, b"")

    def test_insert_stopped_stub_download_512_blocks_keeps_commit_time_flat(self):
        build_sizes = []

        class StubParseTree(object):

            def __init__(self, block_number):
                self.block_number = block_number

        class ScalingShadowCpu(FakeMultiActivationCpu):

            def load(self, parse_tree, rebuild=False):
                if rebuild:
                    raise AssertionError("stub activation must defer rebuild")
                self.addOB(FakeBlock(
                    parse_tree.block_number,
                    "stub-ob-%d" % parse_tree.block_number))

            def build(self):
                size = len(self.blocks)
                build_sizes.append(size)
                time.sleep(size * 0.000002)

        class ScalingAwlSim(object):

            def __init__(self):
                self.cpu = ScalingShadowCpu()

            def reset(self):
                pass

            def getCPU(self):
                return self.cpu

        class ScalingLiveCpu(FakeMultiActivationCpu):

            def allOBs(self):
                return [
                    block for (block_type, _number), block
                    in sorted(self.blocks.items())
                    if block_type == BlockInfo.TYPE_OB
                ]

        cpu = ScalingLiveCpu()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        timings = []

        with patch.object(plc_control, "AwlSim", ScalingAwlSim):
            for block_number in range(1, 513):
                _stage_pending_code(
                    self.session,
                    block_download.BLOCK_TYPE_OB,
                    block_number=block_number,
                    parse_tree=StubParseTree(block_number),
                    awl_text="ORGANIZATION_BLOCK OB %d\r\n" % block_number)
                _complete_staged_activation(self.session)
                pdu = _insert_request(
                    0x2000 + block_number,
                    [_delete_id(b"0A", block_number)])

                start = time.perf_counter()
                resp = _handle_control_live(self.session, pdu, controller)
                timings.append(time.perf_counter() - start)

                header, param, data = s7header.split(resp)
                self.assertEqual(header.error_class, 0)
                self.assertEqual(header.error_code, 0)
                self.assertEqual(param, bytes([0x28]))
                self.assertEqual(data, b"")
                self.assertIsNotNone(cpu.getOB(block_number))

        self.assertEqual(set(build_sizes), {1})
        first = max(timings[:32])
        last = max(timings[-32:])
        self.assertLessEqual(
            last,
            first + 0.004,
            "first=%0.6f last=%0.6f build_sizes=%r"
            % (first, last, build_sizes[:3] + build_sizes[-3:]))
        self.assertTrue(controller.has_pending_rebuild)

    def test_insert_later_block_with_many_live_unresolved_blocks_skips_full_shadow_and_rebind(self):
        class StubParseTree(object):

            def __init__(self, block_type, block_number):
                self.block_type = block_type
                self.block_number = block_number

        class CommitShadowCpu(FakeMultiActivationCpu):

            def load(self, parse_tree, rebuild=False):
                if rebuild:
                    raise AssertionError("deferred insert must not rebuild")
                block = FakeBlock(
                    parse_tree.block_number,
                    "staged-%d" % parse_tree.block_number)
                if parse_tree.block_type == BlockInfo.TYPE_FC:
                    self.addFC(block)
                    return
                if parse_tree.block_type == BlockInfo.TYPE_FB:
                    self.addFB(block)
                    return
                if parse_tree.block_type == BlockInfo.TYPE_OB:
                    self.addOB(block)
                    return
                raise AssertionError("unexpected staged block type")

            def build(self):
                pass

        class CommitAwlSim(object):

            def __init__(self):
                self.cpu = CommitShadowCpu()

            def reset(self):
                pass

            def getCPU(self):
                return self.cpu

        class LiveCpu(FakeMultiActivationCpu):

            def allOBs(self):
                raise AssertionError("deferred insert must not enumerate OBs")

            def allFCs(self):
                raise AssertionError("deferred insert must not enumerate FCs")

            def allFBs(self):
                raise AssertionError("deferred insert must not enumerate FBs")

        cpu = LiveCpu()
        for block_number in range(1, 129):
            block = FakeBlock(block_number, "live-fb-%d" % block_number)
            block._quacks7_awl_text = (
                "FUNCTION_BLOCK FB %d\r\n"
                "BEGIN\r\n"
                "    CALL FB %d\r\n"
                "END_FUNCTION_BLOCK\r\n"
                % (block_number, 10000 + block_number))
            cpu.addFB(block)
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        _stage_pending_code(
            self.session,
            block_download.BLOCK_TYPE_FC,
            block_number=999,
            parse_tree=StubParseTree(BlockInfo.TYPE_FC, 999),
            awl_text=(
                "FUNCTION FC 999 : VOID\r\n"
                "BEGIN\r\n"
                "    NOP 0\r\n"
                "END_FUNCTION\r\n"))
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E42, [_delete_id(b"0D", 999)])

        with patch.object(plc_control, "AwlSim", CommitAwlSim), \
                patch.object(
                    plc_control, "_build_activation_shadow",
                    side_effect=AssertionError(
                        "deferred insert must not build full shadow")), \
                patch.object(
                    plc_control, "_rebind_activation_call_parameters",
                    side_effect=AssertionError(
                        "deferred insert must not rebind calls")):
            resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNotNone(cpu.getFC(999))
        self.assertEqual(cpu.getFB(1).label, "live-fb-1")
        self.assertEqual(cpu.getFB(128).label, "live-fb-128")
        self.assertTrue(controller.has_pending_rebuild)
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")

    def test_insert_deferred_call_with_db_reference_commits_staged_code(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        awl_text = (
            "FUNCTION FC 99 : VOID\r\n"
            "BEGIN\r\n"
            "    CALL FB 41\r\n"
            "    AUF DB 99\r\n"
            "    L DBB 0\r\n"
            "END_FUNCTION\r\n")
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FC, block_number=99,
            parse_tree=_parse_awl(awl_text),
            awl_text=awl_text)
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E3A, [_delete_id(b"0D", 99)])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNotNone(cpu.getFC(99))
        self.assertTrue(controller.has_pending_rebuild)
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")

    def test_warm_start_after_deferred_missing_fb_call_does_not_reject_start(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        awl_text = (
            "FUNCTION FC 99 : VOID\r\n"
            "BEGIN\r\n"
            "    CALL FB 41\r\n"
            "END_FUNCTION\r\n")
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FC, block_number=99,
            parse_tree=_parse_awl(awl_text),
            awl_text=awl_text)
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E3D, [_delete_id(b"0D", 99)])
        resp = _handle_control_live(self.session, pdu, controller)
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")
        self.assertTrue(controller.has_pending_rebuild)
        self.assertIsNone(cpu.getFB(41))

        controller.warm_start()

        self.assertEqual(controller.state, PlcRunController.STATE_RUN)
        self.assertFalse(controller.has_pending_rebuild)
        self.assertIsNotNone(cpu.getFC(99))

    def test_insert_deferred_call_with_missing_instance_db_commits_staged_code(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        awl_text = (
            "FUNCTION FC 99 : VOID\r\n"
            "BEGIN\r\n"
            "    CALL FB 41, DB 99\r\n"
            "END_FUNCTION\r\n")
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FC, block_number=99,
            parse_tree=_parse_awl(awl_text),
            awl_text=awl_text)
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E3B, [_delete_id(b"0D", 99)])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNotNone(cpu.getFC(99))
        self.assertTrue(controller.has_pending_rebuild)
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")

    def test_insert_batch_defers_missing_fb_call_and_commits_other_staged_block(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        awl_text = (
            "FUNCTION FC 99 : VOID\r\n"
            "BEGIN\r\n"
            "    CALL FB 41\r\n"
            "END_FUNCTION\r\n")
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FC, block_number=99,
            parse_tree=_parse_awl(awl_text),
            awl_text=awl_text)
        _complete_staged_activation(self.session)
        _stage_pending_db(
            self.session, block_number=10, decoded_data=b"\x11\x22")
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E3C, [
            _delete_id(b"0D", 99),
            _delete_id(b"0B", 10),
        ])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNotNone(cpu.getFC(99))
        self.assertIsNotNone(cpu.getDB(10))
        self.assertIsNone(cpu.getFB(41))
        self.assertTrue(controller.has_pending_rebuild)
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")

    def test_insert_later_block_when_existing_live_fb_has_unresolved_call(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        fb41_awl = (
            "FUNCTION_BLOCK FB 41\r\n"
            "BEGIN\r\n"
            "    CALL FB 47\r\n"
            "END_FUNCTION_BLOCK\r\n")
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FB, block_number=41,
            parse_tree=_parse_awl(fb41_awl), awl_text=fb41_awl)
        _complete_staged_activation(self.session)
        first_resp = _handle_control_live(
            self.session,
            _insert_request(0x0E3E, [_delete_id(b"0F", 41)]),
            controller)
        first_header, _param, _data = s7header.split(first_resp)
        self.assertEqual(first_header.error_class, 0)
        self.assertEqual(first_header.error_code, 0)
        self.assertIsNotNone(cpu.getFB(41))
        self.assertIsNone(cpu.getFB(47))

        fc63_awl = (
            "FUNCTION FC 63 : VOID\r\n"
            "BEGIN\r\n"
            "    NOP 0\r\n"
            "END_FUNCTION\r\n")
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FC, block_number=63,
            parse_tree=_parse_awl(fc63_awl), awl_text=fc63_awl)
        _complete_staged_activation(self.session)

        resp = _handle_control_live(
            self.session,
            _insert_request(0x0E3F, [_delete_id(b"0D", 63)]),
            controller)

        self.assertIsNotNone(cpu.getFB(41))
        self.assertIsNone(cpu.getFB(47))
        self.assertIsNotNone(cpu.getFC(63))
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")

    def test_insert_db_only_when_existing_live_fb_has_unresolved_call(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        fb41_awl = (
            "FUNCTION_BLOCK FB 41\r\n"
            "BEGIN\r\n"
            "    CALL FB 47\r\n"
            "END_FUNCTION_BLOCK\r\n")
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FB, block_number=41,
            parse_tree=_parse_awl(fb41_awl), awl_text=fb41_awl)
        _complete_staged_activation(self.session)
        first_resp = _handle_control_live(
            self.session,
            _insert_request(0x0E40, [_delete_id(b"0F", 41)]),
            controller)
        first_header, _param, _data = s7header.split(first_resp)
        self.assertEqual(first_header.error_class, 0)
        self.assertEqual(first_header.error_code, 0)
        self.assertIsNotNone(cpu.getFB(41))
        self.assertIsNone(cpu.getFB(47))
        controller.state = PlcRunController.STATE_RUN
        _stage_pending_db(
            self.session, block_number=10, decoded_data=b"\x11\x22")
        _complete_staged_activation(self.session)

        resp = _handle_control_live(
            self.session,
            _insert_request(0x0E41, [_delete_id(b"0B", 10)]),
            controller)

        self.assertIsNotNone(cpu.getFB(41))
        self.assertIsNone(cpu.getFB(47))
        self.assertIsNotNone(cpu.getDB(10))
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")

    def test_insert_multi_pending_stop_smoke_builds_shadow_and_commits_real_code_blocks_with_live_cpu(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        cpu.load(_parse_awl(
            "FUNCTION FC 1 : VOID\r\n"
            "BEGIN\r\n"
            "    NOP 0\r\n"
            "END_FUNCTION\r\n"), rebuild=False)
        cpu.build()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        _stage_pending_db(
            self.session, block_number=10, decoded_data=b"\x11\x22")
        _complete_staged_activation(self.session)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_OB, block_number=2,
            parse_tree=_parse_awl(
                "ORGANIZATION_BLOCK OB 2\r\n"
                "VAR_TEMP\r\n"
                "    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
                "END_VAR\r\n"
                "BEGIN\r\n"
                "    CALL FC 1\r\n"
                "END_ORGANIZATION_BLOCK\r\n"))
        _complete_staged_activation(self.session)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FC, block_number=2,
            parse_tree=_parse_awl(
                "FUNCTION FC 2 : VOID\r\n"
                "BEGIN\r\n"
                "    NOP 0\r\n"
                "END_FUNCTION\r\n"))
        _complete_staged_activation(self.session)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FB, block_number=3,
            parse_tree=_parse_awl(
                "FUNCTION_BLOCK FB 3\r\n"
                "BEGIN\r\n"
                "    NOP 0\r\n"
                "END_FUNCTION_BLOCK\r\n"))
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E2F, [
            _delete_id(b"0B", 10),
            _delete_id(b"0A", 2),
            _delete_id(b"0D", 2),
            _delete_id(b"0F", 3),
        ])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNotNone(cpu.getDB(10))
        self.assertIsNotNone(cpu.getFC(1))
        self.assertIsNotNone(cpu.getOB(2))
        self.assertIsNotNone(cpu.getFC(2))
        self.assertIsNotNone(cpu.getFB(3))
        for block in (cpu.getOB(2), cpu.getFC(2), cpu.getFB(3)):
            for insn in block.insns:
                self.assertIs(insn.cpu, cpu)
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))  # PLCSIM: success acks echo 0x28
        self.assertEqual(data, b"")

    def test_insert_stop_rebinds_committed_call_params_to_live_callee_interface(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FC, block_number=1,
            parse_tree=_parse_awl(
                "FUNCTION FC 1 : VOID\r\n"
                "VAR_INPUT\r\n"
                "    IN_BYTE : BYTE;\r\n"
                "END_VAR\r\n"
                "BEGIN\r\n"
                "    NOP 0\r\n"
                "END_FUNCTION\r\n"))
        _complete_staged_activation(self.session)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_OB, block_number=2,
            parse_tree=_parse_awl(
                "ORGANIZATION_BLOCK OB 2\r\n"
                "VAR_TEMP\r\n"
                "    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
                "END_VAR\r\n"
                "BEGIN\r\n"
                "    CALL FC 1 ( IN_BYTE := MB 0, )\r\n"
                "END_ORGANIZATION_BLOCK\r\n"))
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E37, [
            _delete_id(b"0D", 1),
            _delete_id(b"0A", 2),
        ])

        resp = _handle_control_live(self.session, pdu, controller)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))  # PLCSIM: success acks echo 0x28
        self.assertEqual(data, b"")
        self.assertTrue(controller.has_pending_rebuild)
        controller.warm_start()

        live_fc = cpu.getFC(1)
        live_ob = cpu.getOB(2)
        call_params = [
            param
            for insn in live_ob.insns
            for param in getattr(insn, "params", ())
        ]
        self.assertEqual(len(call_params), 1)
        self.assertIs(call_params[0].interface, live_fc.interface)
        self.assertEqual(
            call_params[0].interfaceFieldIndex,
            live_fc.interface.getFieldByName("IN_BYTE").fieldIndex)
        self.assertTrue(call_params[0].isInbound)

    def test_insert_stop_rebinds_existing_live_caller_after_callee_only_replacement(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        cpu.load(_parse_awl(
            "FUNCTION FC 1 : VOID\r\n"
            "VAR_INPUT\r\n"
            "    IN_BYTE : BYTE;\r\n"
            "    LEADING : BYTE;\r\n"
            "END_VAR\r\n"
            "BEGIN\r\n"
            "    NOP 0\r\n"
            "END_FUNCTION\r\n"
            "ORGANIZATION_BLOCK OB 2\r\n"
            "VAR_TEMP\r\n"
            "    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
            "END_VAR\r\n"
            "BEGIN\r\n"
            "    CALL FC 1 ( IN_BYTE := MB 0, LEADING := MB 1, )\r\n"
            "END_ORGANIZATION_BLOCK\r\n"), rebuild=True)
        old_fc = cpu.getFC(1)
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FC, block_number=1,
            parse_tree=_parse_awl(
                "FUNCTION FC 1 : VOID\r\n"
                "VAR_INPUT\r\n"
                "    LEADING : BYTE;\r\n"
                "    IN_BYTE : BYTE;\r\n"
                "END_VAR\r\n"
                "BEGIN\r\n"
                "    NOP 0\r\n"
                "END_FUNCTION\r\n"))
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E38, [_delete_id(b"0D", 1)])

        resp = _handle_control_live(self.session, pdu, controller)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))  # PLCSIM: 0x28 on success
        self.assertEqual(data, b"")
        self.assertTrue(controller.has_pending_rebuild)
        controller.warm_start()

        live_fc = cpu.getFC(1)
        live_ob = cpu.getOB(2)
        call_params = {
            param.lvalueName: param
            for insn in live_ob.insns
            for param in getattr(insn, "params", ())
        }
        self.assertIsNot(live_fc, old_fc)
        self.assertIs(call_params["IN_BYTE"].interface, live_fc.interface)
        self.assertEqual(
            call_params["IN_BYTE"].interfaceFieldIndex,
            live_fc.interface.getFieldByName("IN_BYTE").fieldIndex)
        self.assertNotEqual(
            call_params["IN_BYTE"].interfaceFieldIndex,
            old_fc.interface.getFieldByName("IN_BYTE").fieldIndex)

    def test_insert_instance_db_before_fb_rebinds_db_to_new_live_fb(self):
        sim = AwlSim()
        sim.reset()
        cpu = sim.getCPU()
        cpu.load(_parse_awl(
            "FUNCTION_BLOCK FB 3\r\n"
            "VAR\r\n"
            "    var_0000 : BYTE;\r\n"
            "END_VAR\r\n"
            "BEGIN\r\n"
            "    NOP 0\r\n"
            "END_FUNCTION_BLOCK\r\n"
            "DATA_BLOCK DB 3\r\n"
            "    FB 3\r\n"
            "BEGIN\r\n"
            "    var_0000 := B#16#11;\r\n"
            "END_DATA_BLOCK\r\n"), rebuild=True)
        old_fb = cpu.getFB(3)
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        _stage_pending_db(
            self.session, block_number=3, decoded_data=b"\x22")
        _complete_staged_activation(self.session)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FB, block_number=3,
            parse_tree=_parse_awl(
                "FUNCTION_BLOCK FB 3\r\n"
                "VAR\r\n"
                "    var_0000 : BYTE;\r\n"
                "END_VAR\r\n"
                "BEGIN\r\n"
                "    NOP 0\r\n"
                "END_FUNCTION_BLOCK\r\n"))
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E36, [
            _delete_id(b"0B", 3),
            _delete_id(b"0F", 3),
        ])

        resp = _handle_control_live(self.session, pdu, controller)

        new_fb = cpu.getFB(3)
        new_db = cpu.getDB(3)
        self.assertIsNot(new_fb, old_fb)
        self.assertIs(new_db.codeBlock, new_fb)
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))  # PLCSIM: success acks echo 0x28
        self.assertEqual(data, b"")

    def test_insert_multi_pending_missing_id_activates_nothing(self):
        cpu = FakeMultiActivationCpu()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        _stage_pending_db(self.session, block_number=10)
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E2C, [
            _delete_id(b"0B", 10),
            _delete_id(b"0A", 1),
        ])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(10))
        self.assertIsNone(cpu.getOB(1))
        self.assertEqual(self.session.pending_activations, {})
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_rejects_older_staged_activation_while_newer_same_key_download_in_progress(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x11\x22")
        _complete_staged_activation(self.session)
        self.session.begin_download(
            block_type=block_download.BLOCK_TYPE_DB,
            block_number=999,
            filename=b"_0B00999P",
            filesystem=b"P",
            expected_load_memory_length=88,
            expected_mc7_length=2)
        pdu = _insert_request(0x0E30, [_delete_id(b"0B", 999)])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)
        self.assertNotEqual(header.error_code, 0)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_insert_multi_pending_commit_failure_restores_all_old_blocks(self):
        cpu = FakeMultiActivationCpu()
        old_db = FakeBlock(10, "old-db")
        old_ob = FakeBlock(1, "old-ob")
        old_fc = FakeBlock(2, "old-fc")
        cpu.addDB(old_db)
        cpu.addOB(old_ob)
        cpu.addFC(old_fc)
        cpu.fail_add.add(BlockInfo.TYPE_FC)
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        shadow = FakeShadowCpu()
        shadow.addDB(FakeBlock(10, "new-db"))
        shadow.addOB(FakeBlock(1, "new-ob"))
        shadow.addFC(FakeBlock(2, "new-fc"))
        _stage_pending_db(self.session, block_number=10)
        _complete_staged_activation(self.session)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_OB, block_number=1)
        _complete_staged_activation(self.session)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_FC, block_number=2)
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E2D, [
            _delete_id(b"0B", 10),
            _delete_id(b"0A", 1),
            _delete_id(b"0D", 2),
        ])

        with patch.object(plc_control, "_build_activation_shadow",
                          return_value=shadow):
            resp = _handle_control_live(self.session, pdu, controller)

        self.assertIs(cpu.getDB(10), old_db)
        self.assertIs(cpu.getOB(1), old_ob)
        self.assertIs(cpu.getFC(2), old_fc)
        self.assertEqual(self.session.pending_activations, {})
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_staged_code_in_run_returns_8304_without_live_load(self):
        cpu = FakeMultiActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_OB, block_number=1)
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E2E, [_delete_id(b"0A", 1)])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNone(cpu.getOB(1))
        self.assertEqual(cpu.load_calls, [])
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0x83)
        self.assertEqual(header.error_code, 0x04)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_insert_staged_new_code_in_run_uses_safe_scan_boundary(self):
        class SafeBoundaryController(PlcRunController):
            def __init__(self, cpu):
                super(SafeBoundaryController, self).__init__(cpu=cpu)
                self.boundary_calls = []

            def can_activate_at_scan_boundary(self, targets, cpu):
                self.boundary_calls.append((tuple(targets), cpu))
                return True

        cpu = FakeMultiActivationCpu()
        controller = SafeBoundaryController(cpu)
        shadow = FakeShadowCpu()
        shadow.addOB(FakeBlock(1, "new-ob"))
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_OB, block_number=1)
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E31, [_delete_id(b"0A", 1)])

        with patch.object(plc_control, "_build_activation_shadow",
                          return_value=shadow):
            resp = _handle_control_live(self.session, pdu, controller)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(cpu.getOB(1).label, "new-ob")
        self.assertEqual(len(controller.boundary_calls), 1)
        self.assertEqual(controller.boundary_calls[0][1], cpu)
        self.assertEqual(self.session.pending_activations, {})
        self.assertEqual(param, bytes([0x28]))  # PLCSIM: success acks echo 0x28
        self.assertEqual(data, b"")

    def test_insert_rejects_code_loader_and_clears_pending(self):
        parse_tree = object()
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_OB,
            block_number=7, parse_tree=parse_tree)
        cpu = FakeFailingCodeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        pdu = _insert_request(0x0E28, [_delete_id(b"0A", 7)])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertEqual(cpu.loads, [])
        self.assertIsNone(self.session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_rejects_missing_staged_activation(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        pdu = _insert_request(0x0E11, [_delete_id(b"0B", 999)])

        resp = _handle_control_live(self.session, pdu, controller)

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

        resp = _handle_control_live(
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

        resp = _handle_control_live(self.session, pdu, controller)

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

        resp = _handle_control_live(self.session, pdu, controller)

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

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_duplicate_after_activation_is_rejected(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        pdu = _insert_request(0x0E15, [_delete_id(b"0B", 999)])
        _handle_control_live(self.session, pdu, controller)

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertIsNotNone(cpu.getDB(999))
        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)

    def test_insert_structure_changed_redownload_in_run_returns_8304(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E24, [_delete_id(b"0B", 999)])
        _handle_control_live(self.session, pdu, controller)

        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x33\x44\x55")
        resp = _handle_control_live(self.session, pdu, controller)

        db = cpu.getDB(999)
        self.assertEqual(
            bytes(db.structInstance.memory.getDataBytes()[:2]),
            b"\x11\x22")
        self.assertIsNone(self.session.pending_download)
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0x83)
        self.assertEqual(header.error_code, 0x04)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_insert_structure_changed_redownload_in_stop_replaces_db(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E25, [_delete_id(b"0B", 999)])
        _handle_control_live(self.session, pdu, controller)
        controller.stop()

        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x33\x44\x55")
        resp = _handle_control_live(self.session, pdu, controller)

        db = cpu.getDB(999)
        self.assertEqual(
            bytes(db.structInstance.memory.getDataBytes()[:3]),
            b"\x33\x44\x55")
        self.assertIsNone(self.session.pending_download)
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        self.assertEqual(param, bytes([0x28]))  # PLCSIM: success acks echo 0x28
        self.assertEqual(data, b"")

    def test_insert_staged_unequal_code_replacement_in_run_returns_8304(self):
        class SafeBoundaryController(PlcRunController):
            def can_activate_at_scan_boundary(self, targets, cpu):
                return True

        cpu = FakeMultiActivationCpu()
        cpu.addOB(FakeBlock(1, "old-ob", interface_fingerprint="old"))
        controller = SafeBoundaryController(cpu=cpu)
        shadow = FakeShadowCpu()
        shadow.addOB(FakeBlock(1, "new-ob", interface_fingerprint="new"))
        _stage_pending_code(
            self.session, block_download.BLOCK_TYPE_OB, block_number=1)
        _complete_staged_activation(self.session)
        pdu = _insert_request(0x0E32, [_delete_id(b"0A", 1)])

        with patch.object(plc_control, "_build_activation_shadow",
                          return_value=shadow):
            resp = _handle_control_live(self.session, pdu, controller)

        self.assertEqual(cpu.getOB(1).label, "old-ob")
        self.assertEqual(self.session.pending_activations, {})
        header, param, data = s7header.split(resp)
        self.assertEqual(header.error_class, 0x83)
        self.assertEqual(header.error_code, 0x04)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_insert_staged_unknown_code_replacement_interface_in_run_returns_8304(self):
        class SafeBoundaryController(PlcRunController):
            def can_activate_at_scan_boundary(self, targets, cpu):
                return True

        cases = (
            ("old-missing", None, "new"),
            ("new-missing", "old", None),
        )
        for label, old_fingerprint, new_fingerprint in cases:
            with self.subTest(label=label):
                session = S7Session()
                cpu = FakeMultiActivationCpu()
                cpu.addOB(FakeBlock(
                    1, "old-ob", interface_fingerprint=old_fingerprint))
                controller = SafeBoundaryController(cpu=cpu)
                shadow = FakeShadowCpu()
                shadow.addOB(FakeBlock(
                    1, "new-ob", interface_fingerprint=new_fingerprint))
                _stage_pending_code(
                    session, block_download.BLOCK_TYPE_OB, block_number=1)
                _complete_staged_activation(session)
                pdu = _insert_request(0x0E35, [_delete_id(b"0A", 1)])

                with patch.object(plc_control, "_build_activation_shadow",
                                  return_value=shadow):
                    resp = _handle_control_live(session, pdu, controller)

                self.assertEqual(cpu.getOB(1).label, "old-ob")
                self.assertEqual(session.pending_activations, {})
                header, param, data = s7header.split(resp)
                self.assertEqual(header.error_class, 0x83)
                self.assertEqual(header.error_code, 0x04)
                self.assertEqual(param, b"")
                self.assertEqual(data, b"")

    def test_insert_stop_replacement_install_failure_preserves_old_db(self):
        cpu = FakeFailingReplacementCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x11\x22")
        pdu = _insert_request(0x0E29, [_delete_id(b"0B", 999)])
        _handle_control_live(self.session, pdu, controller)
        controller.stop()
        cpu.fail_add = True

        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x33\x44\x55")
        resp = _handle_control_live(self.session, pdu, controller)

        db = cpu.getDB(999)
        self.assertIsNotNone(db)
        self.assertEqual(
            bytes(db.structInstance.memory.getDataBytes()[:2]),
            b"\x11\x22")
        self.assertIsNone(self.session.pending_download)
        header, param, data = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)
        self.assertNotEqual(header.error_code, 0)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_insert_stop_replacement_without_snapshot_rejects_before_delete(self):
        cpu = FakeInfoOnlyExistingDbCpu()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        _stage_pending_db(
            self.session, block_number=999, decoded_data=b"\x33\x44")
        pdu = _insert_request(0x0E2A, [_delete_id(b"0B", 999)])

        resp = _handle_control_live(self.session, pdu, controller)

        self.assertEqual(cpu.removed, [])
        self.assertEqual(cpu.added, [])
        self.assertIsNone(self.session.pending_download)
        header, param, data = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)
        self.assertNotEqual(header.error_code, 0)
        self.assertEqual(param, b"")
        self.assertEqual(data, b"")

    def test_malformed_insert_returns_error_ack(self):
        cpu = FakeActivationCpu()
        controller = PlcRunController(cpu=cpu)
        _stage_pending_db(self.session, block_number=999)
        malformed = _insert_request(0x0E16, [
            _delete_id(b"0B", 999),
            _delete_id(b"0B", 999),
        ])
        pending_out = bytearray(b"queued-job")

        resp = _handle_control_live(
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

        resp = _handle_control_live(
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

        resp = _handle_control_live(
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

        resp = _handle_control_live(self.session, valid_insert, controller)

        header, _, _ = s7header.split(resp)
        self.assertNotEqual(header.error_class, 0)
        self.assertIsNone(cpu.getDB(999))
        self.assertIsNone(self.session.pending_download)

    def test_legacy_control_does_not_clear_staged_activation(self):
        _stage_pending_db(self.session, block_number=999)
        pdu = encode_control_request(0x0E17, PI_WARM_RESTART)

        _handle_control_live(self.session, pdu, self.controller)

        self.assertIsNotNone(self.session.pending_download)
        self.assertIsNotNone(
            self.session.pending_download.pending_activation_state)

    def test_malformed_legacy_control_clears_staged_activation(self):
        _stage_pending_db(self.session, block_number=999)
        malformed = bytearray(encode_control_request(0x0E18, PI_WARM_RESTART))
        malformed[-1] = ord("X")
        pending_out = bytearray(b"queued-job")

        resp = _handle_control_live(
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
        _handle_control_live(self.session, bytes(malformed), controller)

        resp = _handle_control_live(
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
        _handle_control_live(session, warm, controller)
        self.assertEqual(controller.state, PlcRunController.STATE_RUN)


class PIServiceResponseBytesTest(unittest.TestCase):
    """Lock the exact PI-service (_INSE / _DELE) response bytes to PLCSIM.

    PLCSIM ground truth (plcsim-selective-download.pcap proxy log):
      Both _INSE and _DELE acks = param_len=1, datalen=0, err=00/00, param=0x28.
      Full frame e.g.: 0300001402f080320300001000 00010000000028

    Empty param (old behaviour) caused STEP 7 to treat the ack as malformed
    and roll back the block with error 0294:23.
    _DELE returning 0x810a (old behaviour for missing block) had the same effect.
    """

    def setUp(self):
        self.session = _ready_session()
        self.controller = PlcRunController(
            state=PlcRunController.STATE_STOP,
            cpu=FakeActivationCpu())

    def _insert_pdu(self, pdu_ref, block_ids):
        return _insert_request(pdu_ref, block_ids)

    def _delete_pdu(self, pdu_ref, block_ids):
        return _delete_request(pdu_ref, block_ids)

    def test_inse_success_response_has_param_0x28(self):
        """_INSE success ack must carry param=0x28, not empty param."""
        cpu = FakeActivationCpu()
        controller = PlcRunController(
            state=PlcRunController.STATE_STOP, cpu=cpu)
        _stage_pending_db(self.session, block_number=5, decoded_data=b"\xAB\xCD")
        pdu = _insert_request(0x1234, [_delete_id(b"0B", 5)])

        resp = _handle_control_live(self.session, pdu, controller)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(header.error_code, 0)
        # PLCSIM: param = single byte 0x28
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")

    def test_dele_always_succeeds_with_param_0x28(self):
        """_DELE always acks success with param=0x28, never returns 0x810a."""
        cpu = FakeDeleteCpu({
            (BlockInfo.TYPE_DB, 1),
        })
        controller = PlcRunController(cpu=cpu)
        # Mix of present (1) and absent (99) blocks — must still succeed.
        pdu = _delete_request(0x5678, [
            _delete_id(b"0B", 1),
            _delete_id(b"0B", 99),
        ])

        resp = _handle_control_live(self.session, pdu, controller)

        header, param, data = s7header.split(resp)
        self.assertEqual(header.msg_type, s7header.S7_TYPE_ACK_DATA)
        self.assertEqual(header.error_class, 0,
                         "_DELE must succeed, not 0x81/0x810a")
        self.assertEqual(header.error_code, 0)
        # PLCSIM: param = single byte 0x28
        self.assertEqual(param, bytes([0x28]))
        self.assertEqual(data, b"")

    def test_dele_absent_only_succeeds_with_param_0x28(self):
        """_DELE on a block that was never loaded must still succeed."""
        cpu = FakeDeleteCpu(set())  # empty CPU
        controller = PlcRunController(cpu=cpu)
        pdu = _delete_request(0x9ABC, [_delete_id(b"0B", 42)])

        resp = _handle_control_live(self.session, pdu, controller)

        header, param, _ = s7header.split(resp)
        self.assertEqual(header.error_class, 0)
        self.assertEqual(param, bytes([0x28]))

    def test_inse_and_dele_byte_layout_matches_plcsim(self):
        """Full TPKT-level byte comparison against PLCSIM captures.

        PLCSIM _INSE ack (proxy log b4fsw5v9x.output line 53):
          0300001402f080320300001000 00010000000028
        The pdu_ref varies per session; we verify the S7 structural bytes.
        """
        # Encode the response directly
        resp = encode_control_response(pdu_ref=0x0010)
        # S7 portion: 32 03 00 00 00 10 00 01 00 00 00 00 28
        # header(12) + param(1) = 13 bytes
        self.assertEqual(len(resp), 13)
        self.assertEqual(resp[0], 0x32)          # S7 protocol ID
        self.assertEqual(resp[1], 0x03)          # Ack-Data
        self.assertEqual(resp[4:6], b'\x00\x10') # pdu_ref
        self.assertEqual(resp[6:8], b'\x00\x01') # param_len = 1
        self.assertEqual(resp[8:10], b'\x00\x00')# data_len = 0
        self.assertEqual(resp[10], 0x00)         # error_class = 0
        self.assertEqual(resp[11], 0x00)         # error_code = 0
        self.assertEqual(resp[12], 0x28)         # param = 0x28


if __name__ == "__main__":
    unittest.main()
