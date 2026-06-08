# -*- coding: utf-8 -*-
#
# QuackS7 - S7-400H redundant route validation tests.
#

import unittest

from quacks7.s7comm.errors import ProtocolResult
from quacks7.s7comm.session import S7Session


PG_TSAP = b"\x01\x00"
ACTIVE_CPU_TSAP = b"\x01\x03"
STANDBY_CPU_TSAP = b"\x01\x23"
UNEXPECTED_TSAP = b"\x01\x07"
EV_ROUTE = "EV-001:s7-400h-route-validation"


def _redundant_session(expected_role):
    session = S7Session(peer_address=("127.0.0.1", 102))
    session.configure_redundant_routes(
        expected_role=expected_role,
        active_tsap=ACTIVE_CPU_TSAP,
        standby_tsap=STANDBY_CPU_TSAP,
        evidence_ref=EV_ROUTE,
    )
    return session


class RedundantRouteValidationTest(unittest.TestCase):

    def test_accepts_configured_s7_400h_active_route(self):
        session = _redundant_session(expected_role="active")
        session.on_cotp_connected(
            local_ref=0x0100,
            remote_ref=0x1201,
            local_tsap=ACTIVE_CPU_TSAP,
            remote_tsap=PG_TSAP,
        )

        result = session.validate_redundant_route(
            route_source="TSAP",
            redundancy_id=0x0000,
            now=100.0,
        )

        self.assertEqual(result.configured_expectation, "active")
        self.assertEqual(result.observed_role, "active")
        self.assertEqual(result.redundancy_id, 0x0000)
        self.assertEqual(result.route_source, "TSAP")
        self.assertEqual(result.validated_at, 100.0)
        self.assertIs(session.redundant_route_state, result)
        self.assertEqual(session.accepted_route.role, "active")
        self.assertEqual(session.accepted_route.local_tsap, ACTIVE_CPU_TSAP)
        self.assertEqual(session.accepted_route.remote_tsap, PG_TSAP)
        self.assertFalse(session.is_ready)

    def test_accepts_configured_s7_400h_standby_route(self):
        session = _redundant_session(expected_role="standby")
        session.on_cotp_connected(
            local_ref=0x0100,
            remote_ref=0x1201,
            local_tsap=STANDBY_CPU_TSAP,
            remote_tsap=PG_TSAP,
        )

        result = session.validate_redundant_route(
            route_source="TSAP",
            redundancy_id=0x0000,
            now=101.0,
        )

        self.assertEqual(result.configured_expectation, "standby")
        self.assertEqual(result.observed_role, "standby")
        self.assertEqual(result.route_source, "TSAP")
        self.assertIs(session.redundant_route_state, result)
        self.assertEqual(session.accepted_route.role, "standby")
        self.assertEqual(session.accepted_route.local_tsap, STANDBY_CPU_TSAP)
        self.assertEqual(session.accepted_route.remote_tsap, PG_TSAP)

    def test_rejects_unexpected_s7_400h_route_with_structured_result(self):
        session = _redundant_session(expected_role="active")
        session.on_cotp_connected(
            local_ref=0x0100,
            remote_ref=0x1201,
            local_tsap=UNEXPECTED_TSAP,
            remote_tsap=PG_TSAP,
        )

        result = session.validate_redundant_route(
            route_source="TSAP",
            redundancy_id=0x0000,
            now=102.0,
        )

        self.assertIsInstance(result, ProtocolResult)
        self.assertEqual(result.kind, "route_validation_failed")
        self.assertEqual(result.operation, "validate_redundant_route")
        self.assertIsNone(result.pdu_reference)
        self.assertIsNone(result.wire_error_class)
        self.assertIsNone(result.wire_error_code)
        self.assertIsNone(result.item_return_code)
        self.assertIn("active", result.message)
        self.assertIn(UNEXPECTED_TSAP.hex(), result.message)
        self.assertEqual(result.evidence_ref, EV_ROUTE)
        self.assertEqual(session.redundant_route_state.observed_role,
                         "conflict")
        self.assertIsNone(session.accepted_route)
        self.assertFalse(session.is_ready)
        self.assertEqual(session.tsap_local, UNEXPECTED_TSAP)
        self.assertEqual(session.tsap_remote, PG_TSAP)

    def test_preserves_accepted_route_through_session_setup_lifecycle(self):
        session = _redundant_session(expected_role="active")
        session.on_cotp_connected(
            local_ref=0x0100,
            remote_ref=0x1201,
            local_tsap=ACTIVE_CPU_TSAP,
            remote_tsap=PG_TSAP,
        )
        accepted = session.validate_redundant_route(
            route_source="TSAP",
            redundancy_id=0x0000,
            now=103.0,
        )

        session.on_setup_comm(
            pdu_size=480,
            max_amq_calling=1,
            max_amq_called=1,
        )

        self.assertTrue(session.is_ready)
        self.assertIs(session.redundant_route_state, accepted)
        self.assertEqual(session.accepted_route.role, "active")
        self.assertEqual(session.accepted_route.local_tsap, ACTIVE_CPU_TSAP)
        self.assertEqual(session.accepted_route.remote_tsap, PG_TSAP)
        self.assertEqual(session.negotiated_pdu_size, 480)
        self.assertEqual(session.max_amq_calling, 1)
        self.assertEqual(session.max_amq_called, 1)


if __name__ == "__main__":
    unittest.main()
