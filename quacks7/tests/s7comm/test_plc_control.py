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

import unittest

from quacks7.s7comm import s7header
from quacks7.s7comm.functions.plc_control import (
    CONTROL_FUNCTION,
    PI_COLD_START,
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
from quacks7.s7comm.session import S7Session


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
