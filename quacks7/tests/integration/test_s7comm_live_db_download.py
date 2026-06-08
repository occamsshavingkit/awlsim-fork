# -*- coding: utf-8 -*-
#
# Subprocess integration coverage for the live DB download path.
#

import os
import socket
import struct
import subprocess
import sys
import time
import unittest

from quacks7.s7comm import cotp, s7header, tpkt
from quacks7.s7comm.functions import (
    address,
    block_download,
    plc_control,
    read_var,
    setup_comm,
)
from quacks7.tests.s7comm.test_server_integration import (
    _SocketClient,
    _delete_id,
    _download_block_ack_data_pdu,
    _download_ended_ack_data_pdu,
    _insert_request,
    _request_download_pdu,
)


_CHILD_SERVER = r"""
import os
from quacks7.s7comm.server import S7commServer
from quacks7.tests.s7comm.test_server_integration import FakeCpu, FakeCpuConfig

config = FakeCpuConfig()
if os.environ.get("QUACKS7_TEST_ALLOW_LIVE_BLOCK_DOWNLOAD") == "1":
    config.allow_live_block_download = True
server = S7commServer(cpu=FakeCpu(), config=config)
host, port = server.listen(host="127.0.0.1", port=0)
print(port, flush=True)
try:
    while True:
        server.poll(timeout=0.05)
finally:
    server.close()
"""


def _live_db_payload(block_number, payload,
                     interface=b"\x5a\x00\x05\xe7\x03\x05\x00\x01"
                               b"\x00\x11\x04\x01\x02\x0c"):
    raw = bytearray(36 + len(interface) + len(payload) + 36)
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


class _SubprocessServer(object):

    def __init__(self, allow_live_block_download):
        env = os.environ.copy()
        if allow_live_block_download:
            env["QUACKS7_TEST_ALLOW_LIVE_BLOCK_DOWNLOAD"] = "1"
        else:
            env.pop("QUACKS7_TEST_ALLOW_LIVE_BLOCK_DOWNLOAD", None)
        self.proc = subprocess.Popen(
            [sys.executable, "-u", "-c", _CHILD_SERVER],
            cwd=os.getcwd(),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True)
        line = self.proc.stdout.readline()
        if not line:
            _stdout, stderr = self.proc.communicate(timeout=2.0)
            raise RuntimeError(
                "subprocess S7comm server did not publish a port: %s"
                % stderr)
        self.port = int(line.strip())

    def stop(self):
        self.proc.terminate()
        try:
            _stdout, stderr = self.proc.communicate(timeout=2.0)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            _stdout, stderr = self.proc.communicate(timeout=2.0)
        if self.proc.returncode == 0:
            return
        if self.proc.returncode is not None and self.proc.returncode < 0:
            return
        if stderr:
            raise RuntimeError(stderr)


class SubprocessLiveDbDownloadTest(unittest.TestCase):

    def _start_server(self, allow_live_block_download):
        return _SubprocessServer(allow_live_block_download)

    def _connect_ready_client(self, port):
        client = _SocketClient("127.0.0.1", port)
        cr = cotp.CotpConnect(
            pdu_type=cotp.COTP_PDU_CR,
            dst_ref=0x0000, src_ref=0x0001,
            src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
        client.exchange(tpkt.encode(cotp.encode_connect(cr)))
        setup_req = setup_comm.encode_request(
            pdu_ref=0x0100,
            max_amq_calling=8, max_amq_called=8, pdu_length=480)
        client.exchange(tpkt.encode(cotp.encode_dt(setup_req)))
        return client

    def _download_db_via_step7(self, client, pdu_ref, block_number, payload):
        raw = _live_db_payload(block_number=block_number, payload=payload)
        request = tpkt.encode(cotp.encode_dt(
            _request_download_pdu(
                pdu_ref, block_number=block_number,
                load_memory_length=len(raw), mc7_length=len(payload))))

        client.send_bytes(request)
        ack_frame, job_frame = client.recv_frames_from_stream(2, max_chunk=5)

        ack_s7, _last = cotp.decode_dt(tpkt.decode(ack_frame))
        ack_header, ack_param, ack_data = s7header.split(ack_s7)
        self.assertEqual(ack_header.pdu_ref, pdu_ref)
        self.assertEqual(ack_param, bytes((
            block_download.REQUEST_DOWNLOAD_FUNCTION,)))
        self.assertEqual(ack_data, b"")

        job_s7, _last = cotp.decode_dt(tpkt.decode(job_frame))
        job_header, job_param, job_data = s7header.split(job_s7)
        self.assertEqual(job_header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(job_param[0],
                         block_download.DOWNLOAD_BLOCK_FUNCTION)
        self.assertEqual(job_data, b"")

        client.send_bytes(tpkt.encode(cotp.encode_dt(
            _download_block_ack_data_pdu(
                job_header.pdu_ref, raw, parameter_status=0x00))))
        ended_frame = client.recv_frames_from_stream(1)[0]
        ended_s7, _last = cotp.decode_dt(tpkt.decode(ended_frame))
        ended_header, ended_param, ended_data = s7header.split(ended_s7)
        self.assertEqual(ended_header.msg_type, s7header.S7_TYPE_JOB)
        self.assertEqual(ended_param[0],
                         block_download.DOWNLOAD_ENDED_FUNCTION)
        self.assertEqual(ended_data, b"")

        client.send_bytes(tpkt.encode(cotp.encode_dt(
            _download_ended_ack_data_pdu(ended_header.pdu_ref))))
        time.sleep(0.05)

    def _insert_db(self, client, pdu_ref, block_number):
        insert_ack = client.exchange(tpkt.encode(cotp.encode_dt(
            _insert_request(pdu_ref, [_delete_id(b"0B", block_number)]))))
        insert_s7, _last = cotp.decode_dt(tpkt.decode(insert_ack))
        header, param, data = s7header.split(insert_s7)
        # Success responses carry param=0x28 (PLCSIM ground truth).
        # Error responses have no param (error info is in errclass/errcode).
        if header.error_class == 0 and header.error_code == 0:
            self.assertEqual(param, bytes([0x28]),
                             "success _INSE response must echo 0x28 param")
        self.assertEqual(data, b"")
        return header

    def _read_db_bytes(self, client, pdu_ref, block_number, length):
        read_req = read_var.encode_request(
            pdu_ref=pdu_ref,
            items=[(address.TS_BYTE, length, block_number,
                    address.AREA_DB, 0, 0)])
        read_ack = client.exchange(tpkt.encode(cotp.encode_dt(read_req)))
        read_s7, _last = cotp.decode_dt(tpkt.decode(read_ack))
        _header, _param, data = s7header.split(read_s7)
        self.assertEqual(data[0], address.RC_SUCCESS)
        return data[4:4 + length]

    def test_default_off_rejects_request_download_without_plc_1b_job(self):
        server = self._start_server(allow_live_block_download=False)
        try:
            client = self._connect_ready_client(server.port)
            try:
                frame = client.exchange(tpkt.encode(cotp.encode_dt(
                    _request_download_pdu(0x2100, block_number=1001))))
                s7_ack, _last = cotp.decode_dt(tpkt.decode(frame))
                header, param, data = s7header.split(s7_ack)

                self.assertEqual(header.pdu_ref, 0x2100)
                self.assertEqual(
                    header.error_class,
                    block_download.S7_ERROR_CLASS_APP)
                self.assertEqual(
                    header.error_code,
                    block_download.S7_ERROR_CODE_UNSUPPORTED)
                self.assertEqual(param, b"")
                self.assertEqual(data, b"")

                client.sock.settimeout(0.2)
                with self.assertRaises(socket.timeout):
                    client.sock.recv(1)
            finally:
                client.close()
        finally:
            server.stop()

    def test_enabled_step7_shape_db_download_uses_plc_1b_model(self):
        server = self._start_server(allow_live_block_download=True)
        try:
            client = self._connect_ready_client(server.port)
            try:
                self._download_db_via_step7(
                    client, 0x2200, 1001, b"\x12\x34")
                insert_header = self._insert_db(client, 0x2201, 1001)
                self.assertEqual(insert_header.error_class, 0)
                self.assertEqual(insert_header.error_code, 0)
                self.assertEqual(
                    self._read_db_bytes(client, 0x2202, 1001, 2),
                    b"\x12\x34")

                self._download_db_via_step7(
                    client, 0x2210, 1001, b"\xaa\xbb\xcc\xdd")
                run_insert = self._insert_db(client, 0x2211, 1001)
                self.assertEqual(run_insert.error_class, 0x83)
                self.assertEqual(run_insert.error_code, 0x04)
                self.assertEqual(
                    self._read_db_bytes(client, 0x2212, 1001, 2),
                    b"\x12\x34")

                stop_ack = client.exchange(tpkt.encode(cotp.encode_dt(
                    plc_control.encode_stop_request(pdu_ref=0x2220))))
                stop_s7, _last = cotp.decode_dt(tpkt.decode(stop_ack))
                self.assertEqual(
                    s7header.decode(stop_s7).msg_type,
                    s7header.S7_TYPE_ACK_DATA)

                self._download_db_via_step7(
                    client, 0x2230, 1001, b"\xaa\xbb\xcc\xdd")
                stop_insert = self._insert_db(client, 0x2231, 1001)
                self.assertEqual(stop_insert.error_class, 0)
                self.assertEqual(stop_insert.error_code, 0)
                self.assertEqual(
                    self._read_db_bytes(client, 0x2232, 1001, 4),
                    b"\xaa\xbb\xcc\xdd")
            finally:
                client.close()
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
