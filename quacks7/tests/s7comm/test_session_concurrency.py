# -*- coding: utf-8 -*-
#
# QuackS7 - S7comm session outstanding JOB correlation tests.
#

import unittest

from quacks7.s7comm import s7header
from quacks7.s7comm.errors import ProtocolResult
from quacks7.s7comm.session import S7Session


def _ready_session(max_amq_called=2):
    session = S7Session(peer_address=("127.0.0.1", 102))
    session.on_cotp_connected(
        local_ref=0x0100,
        remote_ref=0x1201,
        local_tsap=b"\x01\x02",
        remote_tsap=b"\x01\x00",
    )
    session.on_setup_comm(
        pdu_size=480,
        max_amq_calling=1,
        max_amq_called=max_amq_called,
    )
    return session


def _ack_header(pdu_ref, msg_type=s7header.S7_TYPE_ACK_DATA,
                param_length=0, data_length=0,
                error_class=0, error_code=0):
    return s7header.S7Header(
        msg_type=msg_type,
        pdu_ref=pdu_ref,
        param_length=param_length,
        data_length=data_length,
        error_class=error_class,
        error_code=error_code,
    )


class OutstandingJobRegistrationTest(unittest.TestCase):

    def test_register_outstanding_jobs_up_to_negotiated_called_queue(self):
        session = _ready_session(max_amq_called=2)

        first = session.register_outstanding_job(
            pdu_ref=0x2201,
            operation="read_var",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            expected_param_length=2,
            expected_data_length=8,
            timeout_s=5.0,
            now=100.0,
        )
        second = session.register_outstanding_job(
            pdu_ref=0x2202,
            operation="write_var",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            expected_param_length=2,
            expected_data_length=0,
            timeout_s=5.0,
            now=101.0,
        )

        self.assertEqual(first.pdu_reference, 0x2201)
        self.assertEqual(first.operation, "read_var")
        self.assertEqual(first.deadline, 105.0)
        self.assertEqual(second.pdu_reference, 0x2202)
        self.assertEqual(len(session.outstanding_jobs), 2)
        self.assertIs(session.outstanding_jobs[0x2201], first)
        self.assertIs(session.outstanding_jobs[0x2202], second)

    def test_queue_overflow_returns_structured_result_without_mutation(self):
        session = _ready_session(max_amq_called=1)
        session.register_outstanding_job(
            pdu_ref=0x3301,
            operation="read_var",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=5.0,
            now=100.0,
        )

        result = session.register_outstanding_job(
            pdu_ref=0x3302,
            operation="write_var",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=5.0,
            now=101.0,
        )

        self.assertIsInstance(result, ProtocolResult)
        self.assertEqual(result.kind, "queue_overflow")
        self.assertEqual(result.operation, "register_outstanding_job")
        self.assertEqual(result.pdu_reference, 0x3302)
        self.assertIn("max_amq_called", result.message)
        self.assertEqual(result.evidence_ref, "EV-006:queue-overflow")
        self.assertEqual(sorted(session.outstanding_jobs), [0x3301])

    def test_duplicate_outstanding_reference_is_rejected(self):
        session = _ready_session(max_amq_called=2)
        session.register_outstanding_job(
            pdu_ref=0x4401,
            operation="read_var",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=5.0,
            now=100.0,
        )

        result = session.register_outstanding_job(
            pdu_ref=0x4401,
            operation="write_var",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=5.0,
            now=101.0,
        )

        self.assertIsInstance(result, ProtocolResult)
        self.assertEqual(result.kind, "duplicate_pdu_reference")
        self.assertEqual(result.operation, "register_outstanding_job")
        self.assertEqual(result.pdu_reference, 0x4401)
        self.assertIn("already outstanding", result.message)
        self.assertEqual(sorted(session.outstanding_jobs), [0x4401])


class OutstandingJobCompletionTest(unittest.TestCase):

    def test_completes_responses_by_pdu_reference_out_of_order(self):
        session = _ready_session(max_amq_called=3)
        first = session.register_outstanding_job(
            pdu_ref=0x5501,
            operation="first_read",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            expected_param_length=2,
            expected_data_length=8,
            timeout_s=5.0,
            now=100.0,
        )
        second = session.register_outstanding_job(
            pdu_ref=0x5502,
            operation="second_read",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            expected_param_length=2,
            expected_data_length=4,
            timeout_s=5.0,
            now=100.0,
        )

        completed_second = session.complete_outstanding_job(
            _ack_header(0x5502, param_length=2, data_length=4))
        completed_first = session.complete_outstanding_job(
            _ack_header(0x5501, param_length=2, data_length=8))

        self.assertIs(completed_second, second)
        self.assertIs(completed_first, first)
        self.assertEqual(session.outstanding_jobs, {})

    def test_completion_rejects_unknown_pdu_reference(self):
        session = _ready_session(max_amq_called=2)
        session.register_outstanding_job(
            pdu_ref=0x6601,
            operation="read_var",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=5.0,
            now=100.0,
        )

        result = session.complete_outstanding_job(_ack_header(0x6602))

        self.assertIsInstance(result, ProtocolResult)
        self.assertEqual(result.kind, "unknown_pdu_reference")
        self.assertEqual(result.operation, "complete_outstanding_job")
        self.assertEqual(result.pdu_reference, 0x6602)
        self.assertIn("no outstanding JOB", result.message)
        self.assertEqual(sorted(session.outstanding_jobs), [0x6601])

    def test_completion_rejects_duplicate_pdu_reference_after_success(self):
        session = _ready_session(max_amq_called=2)
        session.register_outstanding_job(
            pdu_ref=0x7701,
            operation="read_var",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=5.0,
            now=100.0,
        )
        header = _ack_header(0x7701)
        first = session.complete_outstanding_job(header)

        duplicate = session.complete_outstanding_job(header)

        self.assertEqual(first.pdu_reference, 0x7701)
        self.assertIsInstance(duplicate, ProtocolResult)
        self.assertEqual(duplicate.kind, "duplicate_pdu_reference")
        self.assertEqual(duplicate.operation, "complete_outstanding_job")
        self.assertEqual(duplicate.pdu_reference, 0x7701)
        self.assertIn("already completed", duplicate.message)

    def test_completion_rejects_unexpected_message_metadata(self):
        session = _ready_session(max_amq_called=2)
        session.register_outstanding_job(
            pdu_ref=0x8801,
            operation="read_var",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            expected_param_length=2,
            expected_data_length=8,
            timeout_s=5.0,
            now=100.0,
        )

        result = session.complete_outstanding_job(
            _ack_header(
                0x8801,
                msg_type=s7header.S7_TYPE_ACK,
                param_length=0,
                data_length=0,
            ))

        self.assertIsInstance(result, ProtocolResult)
        self.assertEqual(result.kind, "mismatched_response")
        self.assertEqual(result.operation, "complete_outstanding_job")
        self.assertEqual(result.pdu_reference, 0x8801)
        self.assertIn("msg_type", result.message)
        self.assertEqual(sorted(session.outstanding_jobs), [0x8801])


class OutstandingJobTimeoutTest(unittest.TestCase):

    def test_expire_timed_out_jobs_returns_results_and_keeps_live_jobs(self):
        session = _ready_session(max_amq_called=3)
        session.register_outstanding_job(
            pdu_ref=0x9901,
            operation="expired_read",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=1.0,
            now=100.0,
        )
        live = session.register_outstanding_job(
            pdu_ref=0x9902,
            operation="live_read",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=10.0,
            now=100.0,
        )

        expired = session.expire_outstanding_jobs(now=102.0)

        self.assertEqual(len(expired), 1)
        self.assertIsInstance(expired[0], ProtocolResult)
        self.assertEqual(expired[0].kind, "job_timeout")
        self.assertEqual(expired[0].operation, "expired_read")
        self.assertEqual(expired[0].pdu_reference, 0x9901)
        self.assertIn("timed out", expired[0].message)
        self.assertEqual(session.outstanding_jobs, {0x9902: live})

    def test_completion_after_timeout_is_rejected_as_expired_reference(self):
        session = _ready_session(max_amq_called=2)
        session.register_outstanding_job(
            pdu_ref=0xAA01,
            operation="expired_read",
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            timeout_s=1.0,
            now=100.0,
        )
        session.expire_outstanding_jobs(now=102.0)

        result = session.complete_outstanding_job(_ack_header(0xAA01))

        self.assertIsInstance(result, ProtocolResult)
        self.assertEqual(result.kind, "expired_pdu_reference")
        self.assertEqual(result.operation, "complete_outstanding_job")
        self.assertEqual(result.pdu_reference, 0xAA01)
        self.assertIn("expired", result.message)


if __name__ == "__main__":
    unittest.main()
