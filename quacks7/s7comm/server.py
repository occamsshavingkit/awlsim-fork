# -*- coding: utf-8 -*-
#
# QuackS7 — S7comm server (select-based, single-threaded)
#
# Runs in its own select loop or as an opt-in hook inside awlsim-server's
# existing select loop (CONTRACT-0033 Q1 answer: no asyncio, no separate
# thread). Each accepted connection owns an S7Session plus an inbound
# TPKT-frame buffer; the server drains complete frames, dispatches to
# the right per-function handler, and writes the response back on the
# same FD.
#
# The context bag the server passes to handlers is itself:
#   * cpu            — live S7CPU (for Read Var / Write Var)
#   * config         — object with order_number / plc_name / ... attrs
#                      (optional, falls back to defaults)
#   * run_controller — PlcRunController (for PLC Stop / Control)
#   * catalog        — SZL catalog (for Read SZL)
#   * diag_buffer    — optional; handlers fall back to the module-global
#
# Per-connection reassembly: TPKT frames are length-prefixed. A socket
# read may yield 0..N complete frames plus a partial tail; we buffer the
# tail and retry on the next readable event. Malformed frames drop the
# connection (no in-band error response — that's a Layer 3 / 4 reset).
#
# Reference: docs/architecture/05_S7COMM_SERVER.md §Threading-and-
# isolation and §Per-connection state.
#

import logging
import socket
import select as select_mod
import threading

from quacks7.s7comm import cotp, s7header, tpkt, userdata
from quacks7.s7comm.functions import (
    block_download,
    block_list,
    plc_control,
    read_szl,
    read_var,
    setup_comm,
    write_var,
)
from quacks7.s7comm.errors import ProtocolResult
from quacks7.s7comm.session import S7Session
from quacks7.s7comm.szl.catalog import default_catalog


DEFAULT_BACKLOG = 5
DEFAULT_PORT = 1102
MAX_TPKT_FRAME = 65535   # RFC 1006 header limit.
MAX_BUFFER = 4 * MAX_TPKT_FRAME
MAX_PENDING_DOWNLOAD_OUT_JOBS = 1
MAX_PENDING_DOWNLOAD_OUT_BYTES = 4096
LOG = logging.getLogger(__name__)
_MISSING = object()

# Per ADR-0085 + Q-MAC-010 (strict-OSADL ratification 2026-04-26),
# the server accepts at most 16 concurrent S7comm sessions and
# rejects the 17th with S7 error class 0x85 (resource unavailable).
MAX_CONCURRENT_SESSIONS = 16
S7_ERROR_CLASS_RESOURCE_UNAVAILABLE = 0x85


class S7commServerError(Exception):
    """Startup / configuration failure. Per-connection frame errors
    just drop the offending connection — they do not raise up here."""


class _Connection(object):
    """Per-FD buffering + session state."""
    __slots__ = ("sock", "fileno", "peer", "session", "buffer", "pending_out")

    def __init__(self, sock, peer):
        self.sock = sock
        self.fileno = sock.fileno()
        self.peer = peer
        self.session = S7Session(peer_address=peer)
        self.buffer = bytearray()
        self.pending_out = bytearray()


class S7commPollThread(threading.Thread):
    """Background poll loop for standalone S7comm listeners.

    ``run_scan=False`` serves S7comm sockets without executing PLC scans,
    which keeps bulk STEP 7 block-download service time independent of the
    loaded user program size.
    """

    def __init__(self, server, sim=None, poll_timeout=0.01, run_scan=True,
                 stop_event=None):
        super(S7commPollThread, self).__init__(daemon=True)
        if run_scan and sim is None:
            raise ValueError("sim is required when run_scan is true")
        self.server = server
        self.sim = sim
        self.poll_timeout = poll_timeout
        self.run_scan = run_scan
        self._stop_event = (
            stop_event if stop_event is not None else threading.Event())

    def request_stop(self):
        self._stop_event.set()

    def stop(self):
        self.request_stop()

    def run(self):
        while not self._stop_event.is_set():
            if self.run_scan:
                self.sim.runCycle()
            self.server.poll(timeout=self.poll_timeout)


class S7commServer(object):
    """Select-based S7comm server. Single-threaded by design.

    Two usage modes:
      1. Standalone: call listen() then poll() or serve_forever().
      2. Embedded in awlsim-server: call listen(), then each tick merge
         ``fds()`` into the outer select rlist and hand readable FDs to
         ``handle_readable(fds)``.
    """

    # Session ceiling: 16 concurrent sessions; 17th rejected.
    # See ADR-0085 + Q-MAC-010. Class-level so subclasses / tests
    # can override.
    MAX_CONCURRENT_SESSIONS = MAX_CONCURRENT_SESSIONS

    def __init__(self, cpu=None, config=None, run_controller=None,
                 catalog=None, diag_buffer=None):
        self.cpu = cpu
        self.config = config
        self.run_controller = (run_controller
                               if run_controller is not None
                               else plc_control.PlcRunController(cpu=cpu))
        self.catalog = catalog if catalog is not None else default_catalog()
        self.diag_buffer = diag_buffer
        self.listen_sock = None
        self.listen_addr = None
        self._connections = {}  # fileno -> _Connection
        self._active_session_count = 0
        if self._allow_live_block_download():
            LOG.warning(
                "allow_live_block_download is enabled; unauthenticated "
                "live block download mutation is lab-only")

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def listen(self, host="127.0.0.1", port=DEFAULT_PORT, backlog=DEFAULT_BACKLOG):
        if self.listen_sock is not None:
            raise S7commServerError("Already listening on %r" % (self.listen_addr,))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setblocking(False)
            sock.bind((host, port))
            sock.listen(backlog)
        except OSError as e:
            sock.close()
            raise S7commServerError("Listen %s:%d failed: %s" % (host, port, e))
        self.listen_sock = sock
        self.listen_addr = sock.getsockname()
        return self.listen_addr

    def close(self):
        for conn in list(self._connections.values()):
            self._drop(conn)
        if self.listen_sock is not None:
            try:
                self.listen_sock.close()
            except OSError:
                pass
            self.listen_sock = None

    # ------------------------------------------------------------------
    # Embedded integration — called by awlsim-server's outer select loop
    # ------------------------------------------------------------------

    def fds(self):
        """Return all sockets this server wants watched for readability."""
        fds = []
        if self.listen_sock is not None:
            fds.append(self.listen_sock)
        for conn in self._connections.values():
            fds.append(conn.sock)
        return fds

    def handle_readable(self, ready_sockets):
        """Dispatch readable FDs. ``ready_sockets`` is the sockets subset
        the outer select returned that belong to this server.
        """
        for sock in ready_sockets:
            if sock is self.listen_sock:
                self._accept()
                continue
            fileno = sock.fileno()
            if fileno < 0:
                continue
            conn = self._connections.get(fileno)
            if conn is None:
                continue
            self._drain(conn)

    # ------------------------------------------------------------------
    # Standalone loop
    # ------------------------------------------------------------------

    def poll(self, timeout=0.0):
        """One tick of select+dispatch. Returns the number of FDs handled."""
        rlist = self.fds()
        if not rlist:
            return 0
        ready, _, _ = select_mod.select(rlist, [], [], timeout)
        if not ready:
            return 0
        self.handle_readable(ready)
        return len(ready)

    def serve_forever(self, shutdown_predicate=None, tick=0.1):
        """Block, polling until ``shutdown_predicate()`` returns True."""
        while shutdown_predicate is None or not shutdown_predicate():
            self.poll(timeout=tick)

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _accept(self):
        try:
            sock, peer = self.listen_sock.accept()
        except OSError:
            return
        sock.setblocking(False)
        # Per ADR-0084 § "Subtleties" #7: enable TCP keepalive on the
        # accepted socket so dead peers get reaped on the M1 connection-
        # liveness band (30 s idle / 5 s probe interval / 3 probes).
        # SO_KEEPALIVE is portable; the TCP_KEEP* trio is Linux-only,
        # gated on hasattr so non-Linux platforms still get the
        # SO_KEEPALIVE-on path with OS defaults for IDLE/INTVL/CNT.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):  # Linux
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
        # Per ADR-0085 + Q-MAC-010: enforce MAX_CONCURRENT_SESSIONS=16.
        # The 17th accept is rejected — the connecting peer sees a
        # TCP-level close (its first recv yields EOF), which is the
        # spec-listed equivalent of S7 error class 0x85 "resource
        # unavailable" at this stage of the handshake. (Emitting an
        # in-band S7 ack-data frame would require completing CR/CC +
        # Setup-Comm first; closing here is equivalent and simpler,
        # and matches the rejection branch the TC-WP-001 probe
        # explicitly accepts. See report deviation note for UB-0034.)
        if self._active_session_count >= self.MAX_CONCURRENT_SESSIONS:
            try:
                sock.close()
            except OSError:
                pass
            return
        conn = _Connection(sock, peer)
        self._connections[conn.fileno] = conn
        self._active_session_count += 1

    def _drop(self, conn):
        if (conn.session.pending_download is not None
                or conn.session.has_pending_activations()
                or conn.pending_out):
            block_download.clear_download_exchange(
                conn.session, conn.pending_out, "connection_closed")
        if self._connections.pop(conn.fileno, None) is not None:
            if self._active_session_count > 0:
                self._active_session_count -= 1
        try:
            conn.sock.close()
        except OSError:
            pass

    def _drain(self, conn):
        try:
            chunk = conn.sock.recv(4096)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._drop(conn)
            return
        if not chunk:
            self._drop(conn)
            return
        conn.buffer.extend(chunk)
        if len(conn.buffer) > MAX_BUFFER:
            self._drop(conn)
            return
        try:
            while True:
                frame = self._peel_frame(conn.buffer)
                if frame is None:
                    break
                response = self._dispatch(conn, frame)
                if response:
                    conn.sock.sendall(response)
                self._queue_pending_download_jobs(conn)
                self._send_pending_out(conn)
        except Exception as e:
            # Catch any per-frame handler exception so a single bad frame
            # drops only this connection, never the whole server process.
            # KeyboardInterrupt/SystemExit derive from BaseException, not
            # Exception, so they still propagate normally.
            # Log the traceback for dropped-connection diagnosis.
            LOG.exception("DROP conn %s after dispatch error (%s)",
                          getattr(conn, "peer", "?"), type(e).__name__)
            self._drop(conn)

    @staticmethod
    def _peel_frame(buffer):
        """Remove one full TPKT frame from ``buffer`` and return it.

        Returns ``None`` if the buffer does not yet hold a complete frame.
        """
        if len(buffer) < tpkt.TPKT_HEADER_SIZE:
            return None
        total = tpkt.parse_header(bytes(buffer[:tpkt.TPKT_HEADER_SIZE]))
        if total < tpkt.TPKT_HEADER_SIZE or total > MAX_TPKT_FRAME:
            raise tpkt.TPKTError("TPKT length out of range: %d" % total)
        if len(buffer) < total:
            return None
        frame = bytes(buffer[:total])
        del buffer[:total]
        return frame

    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------

    def _dispatch(self, conn, tpkt_frame):
        """Turn one full TPKT frame into a response TPKT frame (or b'')."""
        cotp_bytes = tpkt.decode(tpkt_frame)
        cotp_type = cotp.pdu_type(cotp_bytes)
        session = conn.session

        if cotp_type == cotp.COTP_PDU_CR:
            cr = cotp.decode_connect(cotp_bytes)
            cc = cotp.make_cc_from_cr(cr, server_src_ref=0x0100)
            session.on_cotp_connected(
                local_ref=cc.src_ref, remote_ref=cr.src_ref,
                local_tsap=cr.dst_tsap, remote_tsap=cr.src_tsap)
            return tpkt.encode(cotp.encode_connect(cc))

        if cotp_type == cotp.COTP_PDU_DT:
            # STEP 7 (and some other Siemens clients) occasionally send a
            # zero-length DT with EOT=0 immediately after Setup-Comm.  This
            # is a valid ISO 8073 Class 0 "null segment" / non-terminating
            # fragment — it carries no S7 payload and requires no response.
            # Dispatching it to _dispatch_s7 would call s7header.decode on
            # an empty buffer and raise S7HeaderError, which dropped the
            # connection.  Silently ignoring it keeps the connection alive.
            if len(cotp_bytes) == 3:
                return b""
            s7_pdu, _last = cotp.decode_dt(cotp_bytes)
            if not s7_pdu:
                return b""
            response_s7 = self._dispatch_s7(
                session, s7_pdu, pending_out=conn.pending_out)
            if response_s7 is None:
                return b""
            tx_frame = tpkt.encode(cotp.encode_dt(response_s7, last_data_unit=True))
            return tx_frame

        # CC from a client, DR/DC/ED — not accepted.
        return b""

    def _dispatch_s7(self, session, s7_pdu, pending_out=None):
        header = s7header.decode(s7_pdu)

        if header.msg_type == s7header.S7_TYPE_JOB:
            # Function byte sits at param_bytes[0] for Job/Ack-Data flows.
            _, param, _ = s7header.split(s7_pdu)
            if not param:
                return None
            function = param[0]
            if function == setup_comm.SETUP_COMM_FUNCTION:
                return setup_comm.handle(session, s7_pdu)
            if not session.is_ready:
                return None  # Reject until Setup-Comm completed.
            return self._dispatch_ready_job(
                session, header, function, s7_pdu, pending_out)

        if header.msg_type == s7header.S7_TYPE_USERDATA:
            if not session.is_ready:
                return None
            _, param, _ = s7header.split(s7_pdu)
            sub = userdata.decode(param)
            if (sub.function_group == read_szl.READ_SZL_FG
                    and sub.subfunction == read_szl.READ_SZL_SUBFUNC):
                context = self._szl_context()
                return read_szl.handle(session, s7_pdu, self.catalog, context)
            if sub.function_group == block_list.BLOCK_LIST_FG:
                if sub.subfunction == block_list.BLOCK_LIST_SUBFUNC_LIST:
                    return block_list.handle_list(
                        session, s7_pdu, self.cpu)
                if sub.subfunction == block_list.BLOCK_LIST_SUBFUNC_INFO:
                    return block_list.handle_info(
                        session, s7_pdu, self.cpu)
                if sub.subfunction == block_list.BLOCK_LIST_SUBFUNC_BLOCK_INFO:
                    return block_list.handle_block_info(
                        session, s7_pdu, self.cpu)
            return None

        if header.msg_type == s7header.S7_TYPE_ACK_DATA:
            if not session.is_ready:
                return None
            pending = session.pending_download
            if pending is not None:
                if pending.outstanding_download_ended_pdu_ref == header.pdu_ref:
                    return block_download.handle_download_ended_ack_data(
                        session, s7_pdu, pending_out=pending_out,
                        validation_cpu=self.cpu)
                if pending.outstanding_download_pdu_ref == header.pdu_ref:
                    return block_download.handle_download_block_ack_data(
                        session, s7_pdu, pending_out=pending_out)
                if (pending.outstanding_download_ended_pdu_ref is not None
                        and pending.outstanding_download_pdu_ref is None):
                    return block_download.handle_download_ended_ack_data(
                        session, s7_pdu, pending_out=pending_out,
                        validation_cpu=self.cpu)
            return block_download.handle_download_block_ack_data(
                session, s7_pdu, pending_out=pending_out)

        return None

    def _dispatch_ready_job(self, session, header, function, s7_pdu,
                            pending_out):
        if function == block_download.REQUEST_DOWNLOAD_FUNCTION:
            operation = "request_download"

            def handle_job():
                if not self._allow_live_block_download():
                    block_download.record_default_code_request_reject(
                        session, s7_pdu)
                    return block_download.encode_error_response(header.pdu_ref)
                return block_download.handle(
                    session, s7_pdu,
                    max_load_memory_bytes=self._download_load_memory_ceiling(),
                    pending_out=pending_out)
        elif function == read_var.READ_VAR_FUNCTION:
            operation = "read_var"

            def handle_job():
                return read_var.handle(session, s7_pdu, self.cpu)
        elif function == write_var.WRITE_VAR_FUNCTION:
            operation = "write_var"

            def handle_job():
                return write_var.handle(session, s7_pdu, self.cpu)
        elif function == plc_control.STOP_FUNCTION:
            operation = "plc_stop"

            def handle_job():
                return plc_control.handle_stop(
                    session, s7_pdu, self.run_controller)
        elif function == plc_control.CONTROL_FUNCTION:
            operation = "plc_control"

            def handle_job():
                return plc_control.handle_control(
                    session, s7_pdu, self.run_controller,
                    allow_live_block_download=(
                        self._allow_live_block_download()),
                    pending_out=pending_out)
        else:
            return None

        job = session.register_outstanding_job(
            pdu_ref=header.pdu_ref,
            operation=operation,
            expected_msg_types=(s7header.S7_TYPE_ACK_DATA,),
            direction="server_inbound")
        if isinstance(job, ProtocolResult):
            return None

        try:
            response = handle_job()
            if response is None:
                return None
            completed = session.complete_outstanding_job(
                s7header.decode(response))
            if isinstance(completed, ProtocolResult):
                session.outstanding_jobs.pop(header.pdu_ref, None)
            return response
        finally:
            if header.pdu_ref in session.outstanding_jobs:
                session.outstanding_jobs.pop(header.pdu_ref, None)
                session.touch()

    def _queue_pending_download_jobs(self, conn):
        pending = conn.session.pending_download
        if pending is None or pending.pending_activation_state is not None:
            return
        if (pending.outstanding_download_pdu_ref is not None
                or pending.outstanding_download_ended_pdu_ref is not None):
            return

        try:
            avoid = ()
            if pending.request_pdu_ref is not None:
                avoid = (pending.request_pdu_ref,)
            pdu_ref = conn.session.next_pdu_reference(avoid=avoid)
            if len(pending.arrived_bytes) < pending.expected_load_memory_length:
                s7_pdu = block_download.encode_download_block_job(
                    conn.session, pdu_ref)
            else:
                s7_pdu = block_download.encode_download_ended_job(
                    conn.session, pdu_ref)
            frame = tpkt.encode(cotp.encode_dt(s7_pdu, last_data_unit=True))
        except block_download.DownloadBlockAckDataError:
            block_download.clear_download_exchange(
                conn.session, conn.pending_out, "queue_transition")
            return

        if ((conn.pending_out and MAX_PENDING_DOWNLOAD_OUT_JOBS <= 1)
                or len(frame) > MAX_PENDING_DOWNLOAD_OUT_BYTES):
            block_download.clear_download_exchange(
                conn.session, conn.pending_out, "outbound_queue_limit")
            return
        conn.pending_out.extend(frame)

    def _send_pending_out(self, conn):
        if not conn.pending_out:
            return
        conn.sock.sendall(bytes(conn.pending_out))
        del conn.pending_out[:]

    def _download_load_memory_ceiling(self):
        if self.config is None:
            return block_download.DEFAULT_DOWNLOAD_LOAD_MEMORY_CEILING
        return getattr(
            self.config,
            "max_db_size_bytes",
            block_download.DEFAULT_DOWNLOAD_LOAD_MEMORY_CEILING)

    def _allow_live_block_download(self):
        config = self.config
        if config is None:
            return False

        section = getattr(config, "s7comm_server", _MISSING)
        if section is not _MISSING:
            if section is None:
                return False
            return getattr(section, "allow_live_block_download", False) is True

        if hasattr(config, "allow_live_block_download"):
            return getattr(config, "allow_live_block_download") is True

        return False

    def _szl_context(self):
        """Build the context object SZL handlers receive.

        Handlers that need dynamic state (PlcRunController, diag buffer)
        read via getattr with fallback. We expose run_controller as
        ``plc_run_state`` because that's the attribute name mode.py
        looks for.
        """
        return _SzlContext(
            config=self.config,
            plc_run_state=self.run_controller,
            diag_buffer=self.diag_buffer)


class _SzlContext(object):
    """Loose-coupled context bag for SZL handlers. Handlers that need
    config fields (plc_name, order_number, ...) read them off the config
    object via getattr; all other optional hooks hang off this wrapper.
    """
    __slots__ = ("_config", "plc_run_state", "diag_buffer")

    def __init__(self, config, plc_run_state, diag_buffer):
        self._config = config
        self.plc_run_state = plc_run_state
        self.diag_buffer = diag_buffer

    def __getattr__(self, name):
        # Delegate unknown attrs to the wrapped config. Anything still
        # unset falls through to AttributeError, which handlers turn
        # into their documented defaults via getattr(..., default).
        cfg = object.__getattribute__(self, "_config")
        if cfg is None:
            raise AttributeError(name)
        return getattr(cfg, name)
