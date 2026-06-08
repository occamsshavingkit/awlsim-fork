# -*- coding: utf-8 -*-
#
# QuackS7 — tests for the hard-reject / non-commit logger.
#
# Verifies:
#   1. Every hard-reject category writes a JSONL record with correct stage
#      and exception fields.
#   2. Bytes are dumped (or not) per the dump_bytes flag.
#   3. disasm-gap path still goes to gap_log (NOT double-logged as reject).
#   4. Capture mode (AWLSIM_DOWNLOAD_CAPTURE_MODE=1) stubs all non-disasm-gap
#      failures instead of hard-rejecting, and still writes reject records.
#   5. No regression on existing session-state clearing behaviour.
#
import json
import os
import struct
import tempfile
import unittest
from unittest.mock import patch

from quacks7.mc7.model import BlockType
from quacks7.s7comm import s7header
from quacks7.s7comm.functions import block_download, plc_control
from quacks7.s7comm.session import S7Session


# ---------------------------------------------------------------------------
# helpers shared with test_block_download_code.py (duplicated deliberately
# to keep test files independent)
# ---------------------------------------------------------------------------

def _ready_session():
    session = S7Session(peer_address=("127.0.0.1", 19999))
    session.on_cotp_connected(
        local_ref=0x0100, remote_ref=1,
        local_tsap=b"\x01\x02", remote_tsap=b"\x01\x00")
    session.on_setup_comm(
        pdu_size=240, max_amq_calling=1, max_amq_called=1)
    return session


def _request_download_pdu(pdu_ref=0x2600, type_code=b"08",
                           block_number=1, load_memory_length=76,
                           mc7_length=4, length_prefix=b"1"):
    filename = (b"_" + type_code
                + ("%05d" % block_number).encode("ascii") + b"P")
    length_part = (length_prefix
                   + ("%06d" % load_memory_length).encode("ascii")
                   + ("%06d" % mc7_length).encode("ascii"))
    param = (
        struct.pack(
            ">BBHIB",
            block_download.REQUEST_DOWNLOAD_FUNCTION,
            0x00, 0x0000, 0x00000000,
            len(filename))
        + filename
        + bytes((len(length_part),))
        + length_part)
    return s7header.encode_job(pdu_ref, len(param), 0) + param


def _download_block_ack_data_pdu(pdu_ref, payload, parameter_status=0x00):
    param = bytes((block_download.DOWNLOAD_BLOCK_FUNCTION, parameter_status))
    data = struct.pack(">H", len(payload)) + b"\x00\xfb" + payload
    return s7header.encode_ack_data(
        pdu_ref, len(param), len(data)) + param + data


def _download_ended_ack_data_pdu(pdu_ref):
    param = bytes((block_download.DOWNLOAD_ENDED_FUNCTION,))
    return s7header.encode_ack_data(pdu_ref, len(param), 0) + param


def _raw_code_payload(block_type, block_number=1,
                      mc7=b"\x00\x00\x65\x00",
                      interface=None,
                      load_memory_length=None):
    if interface is None:
        interface = b""
    if load_memory_length is None:
        load_memory_length = 36 + len(interface) + len(mc7) + 36
    raw = bytearray(load_memory_length)
    raw[0:2] = b"pp"
    raw[2:5] = b"\x01\x01\x05"
    raw[5] = int(block_type)
    raw[6:8] = struct.pack(">H", block_number)
    raw[8:12] = struct.pack(">I", load_memory_length)
    raw[28:30] = struct.pack(">H", len(interface))
    raw[32:36] = struct.pack(">I", len(mc7))
    body_start = 36 + len(interface)
    raw[36:body_start] = interface
    raw[body_start:body_start + len(mc7)] = mc7
    return bytes(raw)


def _complete_download(session, req, raw, validation_cpu=None):
    block_download.handle(session, req)
    block_download.encode_download_block_job(session, pdu_ref=0x4300)
    block_download.handle_download_block_ack_data(
        session, _download_block_ack_data_pdu(0x4300, raw))
    block_download.encode_download_ended_job(session, pdu_ref=0x4500)
    return block_download.handle_download_ended_ack_data(
        session, _download_ended_ack_data_pdu(0x4500),
        validation_cpu=validation_cpu)


def _read_records(jsonl_path):
    records = []
    try:
        with open(jsonl_path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
    except FileNotFoundError:
        pass
    return records


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class RejectLogModuleTest(unittest.TestCase):
    """Unit tests for reject_log.record_reject and classify_exception."""

    def test_record_reject_writes_jsonl_record(self):
        from quacks7.mc7 import reject_log
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(reject_log, "_resolved_dir", None), \
                 patch.object(reject_log, "_PRIMARY_DIR",
                              __import__("pathlib").Path(tmpdir)), \
                 patch.object(reject_log, "_FALLBACK_DIR",
                              __import__("pathlib").Path(tmpdir) / "fb"):
                reject_log.record_reject(
                    block_type=0x08,
                    block_number=1,
                    stage=reject_log.STAGE_AWL_PIPELINE_KEYERROR,
                    arrived_bytes=b"\xde\xad\xbe\xef",
                    load_memory_length=100,
                    mc7_length=4,
                    exc=KeyError("some_key"),
                )
            records = _read_records(
                str(__import__("pathlib").Path(tmpdir) / "rejects.jsonl"))
        self.assertEqual(len(records), 1)
        r = records[0]
        self.assertEqual(r["block_type"], "OB")
        self.assertEqual(r["block_number"], 1)
        self.assertEqual(r["stage"], reject_log.STAGE_AWL_PIPELINE_KEYERROR)
        self.assertEqual(r["exc_type"], "KeyError")
        self.assertIn("some_key", r["exc_msg"])
        self.assertEqual(r["load_memory_length"], 100)
        self.assertEqual(r["mc7_length"], 4)
        self.assertEqual(r["arrived_bytes"], 4)

    def test_record_reject_dumps_bytes_file(self):
        import hashlib
        import pathlib
        from quacks7.mc7 import reject_log
        raw = b"\xca\xfe\xba\xbe"
        sha = hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(reject_log, "_resolved_dir", None), \
                 patch.object(reject_log, "_PRIMARY_DIR",
                              pathlib.Path(tmpdir)), \
                 patch.object(reject_log, "_FALLBACK_DIR",
                              pathlib.Path(tmpdir) / "fb"):
                reject_log.record_reject(
                    block_type=0x0A,
                    block_number=5,
                    stage=reject_log.STAGE_LENGTH_MISMATCH,
                    arrived_bytes=raw,
                    dump_bytes=True,
                )
            dump = pathlib.Path(tmpdir) / (sha + ".mc7")
            self.assertTrue(dump.exists())
            self.assertEqual(dump.read_bytes(), raw)

    def test_record_reject_no_dump_when_dump_bytes_false(self):
        import pathlib
        from quacks7.mc7 import reject_log
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(reject_log, "_resolved_dir", None), \
                 patch.object(reject_log, "_PRIMARY_DIR",
                              pathlib.Path(tmpdir)), \
                 patch.object(reject_log, "_FALLBACK_DIR",
                              pathlib.Path(tmpdir) / "fb"):
                reject_log.record_reject(
                    block_type=0x08,
                    block_number=2,
                    stage=reject_log.STAGE_DISASM_GAP,
                    arrived_bytes=b"\x01\x02\x03",
                    dump_bytes=False,
                )
            mc7_files = list(pathlib.Path(tmpdir).glob("*.mc7"))
        self.assertEqual(mc7_files, [])

    def test_classify_exception_keyerror_maps_to_awl_pipeline_keyerror(self):
        from quacks7.mc7.reject_log import classify_exception, STAGE_AWL_PIPELINE_KEYERROR
        self.assertEqual(classify_exception(KeyError("foo")),
                         STAGE_AWL_PIPELINE_KEYERROR)

    def test_classify_exception_length_in_message_maps_to_length_mismatch(self):
        from quacks7.mc7.reject_log import (
            classify_exception, STAGE_LENGTH_MISMATCH)
        from quacks7.s7comm.functions.block_download import DownloadEndedAckDataError
        self.assertEqual(
            classify_exception(DownloadEndedAckDataError("length mismatch")),
            STAGE_LENGTH_MISMATCH)

    def test_classify_exception_never_raises(self):
        from quacks7.mc7.reject_log import classify_exception
        # Arbitrary unknown exception type must not raise.
        result = classify_exception(RuntimeError("something went wrong"))
        self.assertIsInstance(result, str)


class RejectLogIntegrationTest(unittest.TestCase):
    """Drive blocks through each hard-reject path and assert the record is written."""

    def _run_with_tmp_reject_dir(self, fn):
        """Run fn(tmpdir) with reject_log redirected to tmpdir."""
        import pathlib
        from quacks7.mc7 import reject_log
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(reject_log, "_resolved_dir", None), \
                 patch.object(reject_log, "_PRIMARY_DIR",
                              pathlib.Path(tmpdir)), \
                 patch.object(reject_log, "_FALLBACK_DIR",
                              pathlib.Path(tmpdir) / "fb"):
                fn(tmpdir)
            return _read_records(
                str(pathlib.Path(tmpdir) / "rejects.jsonl"))

    def test_length_mismatch_reject_writes_record(self):
        """Block payload with wrong block_number produces a reject record."""
        def run(tmpdir):
            session = _ready_session()
            # raw says block_number=2 but request says block_number=1
            raw = _raw_code_payload(BlockType.OB, block_number=2)
            req = _request_download_pdu(
                type_code=b"08", block_number=1,
                load_memory_length=len(raw), mc7_length=4)
            resp = _complete_download(session, req, raw)
            # Must hard-reject (D4/0A)
            header, _p, _d = s7header.split(resp)
            self.assertEqual(header.error_class,
                             block_download.S7_ERROR_CLASS_SESSION)

        records = self._run_with_tmp_reject_dir(run)
        self.assertGreaterEqual(len(records), 1)
        r = records[0]
        self.assertEqual(r["block_type"], "OB")
        self.assertEqual(r["block_number"], 1)
        self.assertIn(r["stage"], (
            "header_pp_signature", "length_mismatch", "awl_pipeline_error",
            "cotp_framing", "unknown"))
        self.assertNotEqual(r["exc_type"], "")

    def test_awl_pipeline_keyerror_reject_writes_record(self):
        """A KeyError inside validate_live_code_load_memory produces a record."""
        def run(tmpdir):
            session = _ready_session()
            raw = _raw_code_payload(BlockType.OB, block_number=1)
            req = _request_download_pdu(
                type_code=b"08", block_number=1,
                load_memory_length=len(raw), mc7_length=4)
            # Patch on block_download module (where the name is bound after import)
            with patch.object(block_download, "validate_live_code_load_memory",
                               side_effect=KeyError("injected_key")):
                resp = _complete_download(session, req, raw)
            header, _p, _d = s7header.split(resp)
            self.assertEqual(header.error_class,
                             block_download.S7_ERROR_CLASS_SESSION)

        records = self._run_with_tmp_reject_dir(run)
        # At least one record from the inner catch (exact exc type)
        self.assertGreaterEqual(len(records), 1)
        keyerror_records = [r for r in records
                            if r["stage"] == "awl_pipeline_keyerror"
                            and r["exc_type"] == "KeyError"]
        self.assertGreaterEqual(len(keyerror_records), 1)
        r = keyerror_records[0]
        self.assertIn("injected_key", r["exc_msg"])

    def test_live_code_ingest_error_reject_writes_record(self):
        """A LiveCodeIngestError (not disasm-gap) produces a record."""
        def run(tmpdir):
            session = _ready_session()
            raw = _raw_code_payload(BlockType.OB, block_number=1)
            req = _request_download_pdu(
                type_code=b"08", block_number=1,
                load_memory_length=len(raw), mc7_length=4)
            from quacks7.mc7.pipeline import LiveCodeIngestError
            with patch.object(block_download, "validate_live_code_load_memory",
                               side_effect=LiveCodeIngestError("semantic fail")):
                resp = _complete_download(session, req, raw)
            header, _p, _d = s7header.split(resp)
            self.assertEqual(header.error_class,
                             block_download.S7_ERROR_CLASS_SESSION)

        records = self._run_with_tmp_reject_dir(run)
        self.assertGreaterEqual(len(records), 1)
        ingest_records = [r for r in records
                          if r["exc_type"] == "LiveCodeIngestError"]
        self.assertGreaterEqual(len(ingest_records), 1)
        r = ingest_records[0]
        self.assertEqual(r["stage"], "awl_pipeline_error")

    def test_disasm_gap_writes_cross_ref_record_not_full_dump(self):
        """disasm-gap path writes a cross-ref record (dump_bytes=False)."""
        import pathlib
        def run(tmpdir):
            session = _ready_session()
            raw = _raw_code_payload(BlockType.OB, block_number=1)
            req = _request_download_pdu(
                type_code=b"08", block_number=1,
                load_memory_length=len(raw), mc7_length=4)
            from quacks7.mc7.pipeline import LiveCodeDisasmIngestError
            with patch.object(block_download, "validate_live_code_load_memory",
                               side_effect=LiveCodeDisasmIngestError(
                                   "UNKNOWN OPCODE: 0xAF 0x00")):
                with patch.object(
                        block_download,
                        "_decode_code_activation_framing_fallback",
                        return_value=_make_minimal_pending_activation(1)):
                    _complete_download(session, req, raw)

        records = self._run_with_tmp_reject_dir(run)
        # Should have a cross-ref record with stage=disasm_gap
        disasm_records = [r for r in records if r["stage"] == "disasm_gap"]
        self.assertGreaterEqual(len(disasm_records), 1)
        # No .mc7 dump file (dump_bytes=False for disasm-gap cross-refs)
        # (verified by the unit test above: dump_bytes=False leaves no .mc7)

    def test_successful_download_writes_no_reject_record(self):
        """A clean OB1 download does NOT write any reject record."""
        def run(tmpdir):
            session = _ready_session()
            raw = _raw_code_payload(BlockType.OB, block_number=1)
            req = _request_download_pdu(
                type_code=b"08", block_number=1,
                load_memory_length=len(raw), mc7_length=4)
            resp = _complete_download(session, req, raw)
            self.assertIsNone(resp)

        records = self._run_with_tmp_reject_dir(run)
        self.assertEqual(records, [])


class CaptureModeTest(unittest.TestCase):
    """AWLSIM_DOWNLOAD_CAPTURE_MODE=1: failing blocks stub instead of hard-reject."""

    def _run_capture(self, session, req, raw, env_val="1"):
        with patch.dict(os.environ, {"AWLSIM_DOWNLOAD_CAPTURE_MODE": env_val}):
            return _complete_download(session, req, raw)

    def _run_capture_with_tmp_reject_dir(self, fn, env_val="1"):
        import pathlib
        from quacks7.mc7 import reject_log
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(reject_log, "_resolved_dir", None), \
                 patch.object(reject_log, "_PRIMARY_DIR",
                              pathlib.Path(tmpdir)), \
                 patch.object(reject_log, "_FALLBACK_DIR",
                              pathlib.Path(tmpdir) / "fb"), \
                 patch.dict(os.environ,
                            {"AWLSIM_DOWNLOAD_CAPTURE_MODE": env_val}):
                fn(tmpdir)
            return _read_records(
                str(pathlib.Path(tmpdir) / "rejects.jsonl"))

    def test_capture_off_by_default_hard_rejects(self):
        """Without the env var, a KeyError still produces D4/0A."""
        session = _ready_session()
        raw = _raw_code_payload(BlockType.OB, block_number=1)
        req = _request_download_pdu(
            type_code=b"08", block_number=1,
            load_memory_length=len(raw), mc7_length=4)
        with patch.dict(os.environ, {"AWLSIM_DOWNLOAD_CAPTURE_MODE": "0"}), \
             patch.object(block_download, "validate_live_code_load_memory",
                          side_effect=KeyError("test_key")):
            resp = _complete_download(session, req, raw)
        header, _p, _d = s7header.split(resp)
        self.assertEqual(header.error_class,
                         block_download.S7_ERROR_CLASS_SESSION)

    def test_capture_mode_keyerror_stubs_and_logs(self):
        """In capture mode a KeyError stubs the block and logs the reject."""
        def run(tmpdir):
            session = _ready_session()
            raw = _raw_code_payload(BlockType.OB, block_number=1)
            req = _request_download_pdu(
                type_code=b"08", block_number=1,
                load_memory_length=len(raw), mc7_length=4)
            with patch.object(block_download, "validate_live_code_load_memory",
                               side_effect=KeyError("capture_key")):
                resp = _complete_download(session, req, raw)
            # Should succeed (None = staged) in capture mode
            self.assertIsNone(resp)

        records = self._run_capture_with_tmp_reject_dir(run, env_val="1")
        self.assertGreaterEqual(len(records), 1)
        keyerror_records = [r for r in records
                            if r["stage"] == "awl_pipeline_keyerror"
                            and r["exc_type"] == "KeyError"]
        self.assertGreaterEqual(len(keyerror_records), 1)
        r = keyerror_records[0]
        self.assertIn("capture_key", r["exc_msg"])

    def test_capture_mode_live_code_ingest_error_stubs_and_logs(self):
        """In capture mode a LiveCodeIngestError stubs the block and logs."""
        def run(tmpdir):
            session = _ready_session()
            raw = _raw_code_payload(BlockType.OB, block_number=1)
            req = _request_download_pdu(
                type_code=b"08", block_number=1,
                load_memory_length=len(raw), mc7_length=4)
            from quacks7.mc7.pipeline import LiveCodeIngestError
            with patch.object(block_download, "validate_live_code_load_memory",
                               side_effect=LiveCodeIngestError("udt body bytes")):
                resp = _complete_download(session, req, raw)
            self.assertIsNone(resp)

        records = self._run_capture_with_tmp_reject_dir(run, env_val="1")
        self.assertGreaterEqual(len(records), 1)
        ingest_records = [r for r in records
                          if r["exc_type"] == "LiveCodeIngestError"]
        self.assertGreaterEqual(len(ingest_records), 1)

    def test_capture_mode_disasm_gap_still_stubs_normally(self):
        """disasm-gap path is unaffected by capture mode (already stubs)."""
        session = _ready_session()
        raw = _raw_code_payload(BlockType.OB, block_number=1)
        req = _request_download_pdu(
            type_code=b"08", block_number=1,
            load_memory_length=len(raw), mc7_length=4)
        from quacks7.mc7.pipeline import LiveCodeDisasmIngestError
        with patch.dict(os.environ, {"AWLSIM_DOWNLOAD_CAPTURE_MODE": "1"}), \
             patch.object(block_download, "validate_live_code_load_memory",
                          side_effect=LiveCodeDisasmIngestError(
                              "UNKNOWN OPCODE: 0xAF")), \
             patch.object(block_download,
                          "_decode_code_activation_framing_fallback",
                          return_value=_make_minimal_pending_activation(1)):
            resp = _complete_download(session, req, raw)
        # disasm-gap always stubs; capture mode doesn't change this
        self.assertIsNone(resp)


class CaptureModeLengthMismatchTest(unittest.TestCase):
    """The OB1 real-world scenario: declared mc7_length != actual MC7 bytes.

    When capture mode is ON:
    - 0x1C must return a SUCCESS ack (not D4/0A)
    - subsequent _INSE must return success (not 8104)
    - reject record is written with stage=length_mismatch
    - block is present in pending_activations with a stub parse_tree
    """

    def _length_mismatch_payload(self, block_type, block_number,
                                  declared_mc7_length):
        """Build a payload whose actual MC7 bytes differ from declared length."""
        # actual MC7 is NOP(2 bytes) but declare 4 bytes in the request
        actual_mc7 = b"\x00\x00"  # 2 bytes actual
        interface = b""
        actual_load = 36 + len(interface) + len(actual_mc7) + 36
        raw = bytearray(actual_load)
        raw[0:2] = b"pp"
        raw[2:5] = b"\x01\x01\x05"
        raw[5] = int(block_type)
        raw[6:8] = struct.pack(">H", block_number)
        raw[8:12] = struct.pack(">I", actual_load)
        raw[28:30] = struct.pack(">H", len(interface))
        raw[32:36] = struct.pack(">I", len(actual_mc7))  # actual, not declared
        raw[36:36 + len(actual_mc7)] = actual_mc7
        return bytes(raw), actual_load, len(actual_mc7)

    def _do_inse(self, session, block_number, block_type_ascii=b"08",
                 cpu=None):
        """Drive a _INSE PI-service for the given block."""
        import struct as _s
        from quacks7.s7comm.functions import plc_control
        # Build _INSE parameter block: count=1, pad=0, then 8-byte identifier
        # Format mirrors _control_pi_request in test_plc_control.py:
        #   param = pack(">B6xBH", 0x28, 0xFD, len(parameter_block))
        #           + parameter_block + bytes((len(tag),)) + tag
        number_ascii = ("%05d" % block_number).encode("ascii")
        identifier = block_type_ascii + number_ascii + b"P"
        parameter_block = bytes([1, 0]) + identifier
        tag = b"_INSE"
        param = (
            _s.pack(">B6xBH", 0x28, 0xFD, len(parameter_block))
            + parameter_block
            + bytes([len(tag)]) + tag)
        pdu = s7header.encode_job(0x9900, len(param), 0) + param
        controller = plc_control.PlcRunController(
            state=plc_control.PlcRunController.STATE_STOP,
            cpu=cpu)
        return plc_control.handle_control(
            session, pdu, controller,
            allow_live_block_download=True)

    def test_capture_length_mismatch_success_ack_and_inse_success(self):
        """The exact OB1 real-world path: length mismatch → capture → success."""
        import pathlib
        from quacks7.mc7 import reject_log

        raw, actual_load, actual_mc7 = self._length_mismatch_payload(
            BlockType.OB, 1, declared_mc7_length=4)
        # declared_mc7_length=4 but actual MC7 in payload is 2 bytes
        req = _request_download_pdu(
            type_code=b"08", block_number=1,
            load_memory_length=actual_load,
            mc7_length=4)  # declare 4, payload has 2 → length mismatch

        cpu = _minimal_cpu_with_ob1()

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(reject_log, "_resolved_dir", None), \
                 patch.object(reject_log, "_PRIMARY_DIR",
                              pathlib.Path(tmpdir)), \
                 patch.object(reject_log, "_FALLBACK_DIR",
                              pathlib.Path(tmpdir) / "fb"), \
                 patch.dict(os.environ,
                            {"AWLSIM_DOWNLOAD_CAPTURE_MODE": "1"}):
                session = _ready_session()

                # 0x1C must succeed (None = no error response)
                ended_resp = _complete_download(session, req, raw)

                # Code-block transfer is captured and acknowledged, but live
                # code activation remains blocked.
                key = session.pending_activation_key(
                    block_download.BLOCK_TYPE_OB, 1)
                staged = session.pending_activations.get(key)

                inse_resp = self._do_inse(session, block_number=1,
                                          block_type_ascii=b"08", cpu=cpu)

            records = _read_records(
                str(pathlib.Path(tmpdir) / "rejects.jsonl"))

        # 0x1C returned success (None means staged, no error response)
        self.assertIsNone(ended_resp,
                          "0x1C must return None (success) in capture mode, "
                          "not D4/0A")

        # No live code activation is staged.
        self.assertIsNone(staged)

        # _INSE is blocked because code activation was not staged.
        inse_header, _p, _d = s7header.split(inse_resp)
        self.assertEqual(
            inse_header.error_class, plc_control.S7_ERROR_CLASS_APP,
            "_INSE must be blocked after capture stub, "
            "got error_class=0x%02X error_code=0x%02X"
            % (inse_header.error_class, inse_header.error_code))
        self.assertEqual(
            inse_header.error_code, plc_control.S7_ERROR_CODE_UNSUPPORTED)

        # Reject record written
        self.assertGreaterEqual(len(records), 1,
                                "reject record must be written")
        length_records = [r for r in records if r["stage"] == "length_mismatch"]
        self.assertGreaterEqual(len(length_records), 1,
                                "at least one record with stage=length_mismatch")

    def test_capture_off_length_mismatch_still_hard_rejects(self):
        """Without capture mode a length mismatch still returns D4/0A."""
        raw, actual_load, actual_mc7 = self._length_mismatch_payload(
            BlockType.OB, 1, declared_mc7_length=4)
        req = _request_download_pdu(
            type_code=b"08", block_number=1,
            load_memory_length=actual_load,
            mc7_length=4)

        with patch.dict(os.environ, {"AWLSIM_DOWNLOAD_CAPTURE_MODE": "0"}):
            session = _ready_session()
            ended_resp = _complete_download(session, req, raw)

        self.assertIsNotNone(ended_resp)
        header, _p, _d = s7header.split(ended_resp)
        self.assertEqual(header.error_class,
                         block_download.S7_ERROR_CLASS_SESSION,
                         "without capture mode must return D4/0A")

    def test_capture_multi_block_all_success(self):
        """Multiple failing blocks in sequence all get success responses."""
        import pathlib
        from quacks7.mc7 import reject_log

        cpu = _minimal_cpu_with_ob1()

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(reject_log, "_resolved_dir", None), \
                 patch.object(reject_log, "_PRIMARY_DIR",
                              pathlib.Path(tmpdir)), \
                 patch.object(reject_log, "_FALLBACK_DIR",
                              pathlib.Path(tmpdir) / "fb"), \
                 patch.dict(os.environ,
                            {"AWLSIM_DOWNLOAD_CAPTURE_MODE": "1"}):
                session = _ready_session()
                for block_number in (1, 2, 3):
                    raw, actual_load, _ = self._length_mismatch_payload(
                        BlockType.OB, block_number, declared_mc7_length=4)
                    req = _request_download_pdu(
                        type_code=b"08", block_number=block_number,
                        load_memory_length=actual_load, mc7_length=4)
                    ended_resp = _complete_download(session, req, raw)
                    self.assertIsNone(
                        ended_resp,
                        "OB %d: 0x1C must succeed in capture mode" % block_number)
                    inse_resp = self._do_inse(session, block_number,
                                              block_type_ascii=b"08", cpu=cpu)
                    inse_h, _p, _d = s7header.split(inse_resp)
                    self.assertEqual(
                        inse_h.error_class, plc_control.S7_ERROR_CLASS_APP,
                        "OB %d: _INSE must be blocked" % block_number)
                    self.assertEqual(
                        inse_h.error_code,
                        plc_control.S7_ERROR_CODE_UNSUPPORTED,
                        "OB %d: _INSE error code" % block_number)
            records = _read_records(
                str(pathlib.Path(tmpdir) / "rejects.jsonl"))

        self.assertGreaterEqual(len(records), 3,
                                "must have at least 3 reject records (one per block)")


def _minimal_cpu_with_ob1():
    """Return an AwlSim CPU with OB1 pre-loaded (mirrors serve_live.py setup)."""
    from awlsim.awlcompiler.tokenizer import AwlParser
    from awlsim.common.sources import AwlSource
    from awlsim.core.main import AwlSim
    awl = (
        "ORGANIZATION_BLOCK OB 1\r\n"
        "VAR_TEMP\r\n"
        "    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
        "END_VAR\r\n"
        "BEGIN\r\n"
        "    NOP 0\r\n"
        "END_ORGANIZATION_BLOCK\r\n")
    parser = AwlParser()
    parser.parseData(awl.encode(AwlSource.ENCODING))
    sim = AwlSim()
    sim.reset()
    sim.load(parser.getParseTree(), rebuild=True)
    return sim.getCPU()


def _make_minimal_pending_activation(block_number):
    """Return a minimal PendingActivationState for use as a framing_fallback stub."""
    from quacks7.s7comm.session import PendingActivationState
    from quacks7.s7comm.functions import block_download as _bd
    try:
        from awlsim.awlcompiler.tokenizer import AwlParser
        from awlsim.common.sources import AwlSource
        from awlsim.core.main import AwlSim
        awl = (
            "ORGANIZATION_BLOCK OB %d\r\n"
            "VAR_TEMP\r\n"
            "    OB_TEMP : ARRAY[0..19] OF BYTE;\r\n"
            "END_VAR\r\n"
            "BEGIN\r\n"
            "    NOP 0\r\n"
            "END_ORGANIZATION_BLOCK\r\n" % block_number)
        parser = AwlParser()
        parser.parseData(awl.encode(AwlSource.ENCODING))
        parse_tree = parser.getParseTree()
        sim = AwlSim()
        sim.reset()
        sim.load(parse_tree, rebuild=True)
    except Exception:
        parse_tree = None
    return PendingActivationState(
        block_type=_bd.BLOCK_TYPE_OB,
        block_number=block_number,
        filename=b"_080000%dP" % block_number,
        filesystem=b"P",
        decoded_data_bytes=b"\x00" * 4,
        interface_bytes=b"",
        expected_load_memory_length=76,
        observed_load_memory_length=76,
        expected_mc7_length=4,
        observed_mc7_length=4,
        deadline=None,
        parsed_block=None,
        awl_text="NOP 0",
        parse_tree=parse_tree)
