# -*- coding: utf-8 -*-
#
# QuackS7 - Tests for shared S7comm protocol results
#

import importlib
import unittest


def _errors_module():
    return importlib.import_module("quacks7.s7comm.errors")


def _protocol_result():
    return getattr(_errors_module(), "ProtocolResult")


def _decode_error_result():
    return getattr(_errors_module(), "DecodeErrorResult")


def _unsupported_capability_result():
    return getattr(_errors_module(), "UnsupportedCapabilityResult")


class ProtocolResultConstructionTest(unittest.TestCase):

    def test_success_result_preserves_common_fields(self):
        result = _protocol_result()(
            kind="success",
            operation="setup_comm",
            pdu_reference=0x1234,
            wire_error_class=None,
            wire_error_code=None,
            item_return_code=None,
            message="setup communication negotiated",
            evidence_ref="EV-001:setup-comm",
        )

        self.assertEqual(result.kind, "success")
        self.assertEqual(result.operation, "setup_comm")
        self.assertEqual(result.pdu_reference, 0x1234)
        self.assertIsNone(result.wire_error_class)
        self.assertIsNone(result.wire_error_code)
        self.assertIsNone(result.item_return_code)
        self.assertEqual(result.message, "setup communication negotiated")
        self.assertEqual(result.evidence_ref, "EV-001:setup-comm")

    def test_plc_reported_error_preserves_wire_and_item_fields(self):
        result = _protocol_result()(
            kind="plc_reported_error",
            operation="read_var",
            pdu_reference=0x0042,
            wire_error_class=0x81,
            wire_error_code=0x04,
            item_return_code=0x05,
            message="PLC reported object access error",
            evidence_ref="EV-006:ack-data-error",
        )

        self.assertEqual(result.kind, "plc_reported_error")
        self.assertEqual(result.operation, "read_var")
        self.assertEqual(result.pdu_reference, 0x0042)
        self.assertEqual(result.wire_error_class, 0x81)
        self.assertEqual(result.wire_error_code, 0x04)
        self.assertEqual(result.item_return_code, 0x05)
        self.assertEqual(result.message, "PLC reported object access error")
        self.assertEqual(result.evidence_ref, "EV-006:ack-data-error")

    def test_guard_rejection_result_is_structured_and_inspectable(self):
        result = _protocol_result()(
            kind="guard_rejection",
            operation="block_download",
            pdu_reference=None,
            wire_error_class=None,
            wire_error_code=None,
            item_return_code=None,
            message="dangerous block download category disabled",
            evidence_ref="EV-007:block-guard",
        )

        self.assertEqual(result.kind, "guard_rejection")
        self.assertEqual(result.operation, "block_download")
        self.assertIsNone(result.pdu_reference)
        self.assertIn("disabled", result.message)
        self.assertEqual(result.evidence_ref, "EV-007:block-guard")

    def test_queue_overflow_result_preserves_reference_and_message(self):
        result = _protocol_result()(
            kind="queue_overflow",
            operation="register_outstanding_job",
            pdu_reference=0x0102,
            wire_error_class=None,
            wire_error_code=None,
            item_return_code=None,
            message="max_amq_calling limit exceeded",
            evidence_ref="EV-006:queue-overflow",
        )

        self.assertEqual(result.kind, "queue_overflow")
        self.assertEqual(result.operation, "register_outstanding_job")
        self.assertEqual(result.pdu_reference, 0x0102)
        self.assertIn("max_amq_calling", result.message)
        self.assertEqual(result.evidence_ref, "EV-006:queue-overflow")


class ProtocolResultHelperTest(unittest.TestCase):

    def test_unsupported_capability_result_preserves_capability_context(self):
        result = _unsupported_capability_result()(
            operation="userdata.security",
            capability="legacy_password_transmit",
            reason="client credentials not configured",
        )

        self.assertEqual(result.kind, "unsupported_capability")
        self.assertEqual(result.operation, "userdata.security")
        self.assertEqual(result.capability, "legacy_password_transmit")
        self.assertIn("client credentials not configured", result.message)

    def test_decode_error_result_captures_malformed_protocol_context(self):
        result = _decode_error_result()(
            layer="s7_header",
            reason="declared length exceeds payload",
            raw_length=9,
            evidence_ref="EV-006:malformed-s7-header",
        )

        self.assertEqual(result.kind, "malformed_protocol")
        self.assertEqual(result.layer, "s7_header")
        self.assertEqual(result.reason, "declared length exceeds payload")
        self.assertEqual(result.raw_length, 9)
        self.assertIn("declared length exceeds payload", result.message)
        self.assertEqual(result.evidence_ref, "EV-006:malformed-s7-header")


if __name__ == "__main__":
    unittest.main()
