# -*- coding: utf-8 -*-
"""
S7 connection manager — maps connection IDs to S7Client instances.

Used by SFB 14 (GET) and SFB 15 (PUT) to route requests to remote CPUs.

The connection table is configured in quacks7.yaml::

    s7_connections:
      - id: 1
        remote_host: "192.168.1.10"
        remote_port: 102
        remote_rack: 0
        remote_slot: 2

The connection manager is attached to the CPU at startup as
``cpu._quacks7_conn_mgr``.  SFB 14/15 access it via that attribute.
"""

from __future__ import annotations

import threading
from typing import Dict, Optional, Tuple

from quacks7.s7comm.client import S7Client, S7ClientError
from quacks7.s7comm.functions import address


class S7Connection:
    """One logical S7 connection to a remote CPU."""
    __slots__ = ("conn_id", "remote_host", "remote_port",
                 "remote_rack", "remote_slot",
                 "_client", "_lock")

    def __init__(self, conn_id: int, remote_host: str,
                 remote_port: int = 102,
                 remote_rack: int = 0, remote_slot: int = 2):
        self.conn_id = conn_id
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.remote_rack = remote_rack
        self.remote_slot = remote_slot
        self._client: Optional[S7Client] = None
        self._lock = threading.Lock()

    @property
    def session(self):
        """Return the active client-owned S7Session, or None if disconnected."""
        if self._client is None or not self._client.connected:
            return None
        return self._client._session

    def _ensure_connected(self, timeout: float = 2.0) -> S7Client:
        """Lazily connect on first use.  Thread-safe."""
        if self._client and self._client.connected:
            return self._client
        with self._lock:
            if self._client and self._client.connected:
                return self._client
            client = S7Client(timeout=timeout)
            client.connect(self.remote_host, self.remote_port,
                           rack=self.remote_rack, slot=self.remote_slot)
            self._client = client
            return client

    def read_var(self, items, timeout: float = 2.0):
        """Read variables from the remote CPU.

        Args:
            items: list of (transport_size, length, db_number, area,
                   byte_offset, bit_offset) tuples.
            timeout: socket timeout in seconds.

        Returns:
            list of bytes objects (one per item), or None for failed items.
        """
        client = self._ensure_connected(timeout)
        return client.read_var(items)

    def write_var(self, items_with_data, timeout: float = 2.0):
        """Write variables to the remote CPU.

        Args:
            items_with_data: list of (address_tuple, data_bytes) pairs.
            timeout: socket timeout in seconds.

        Returns:
            list of return codes per item.
        """
        client = self._ensure_connected(timeout)
        return client.write_var(items_with_data)

    def close(self):
        """Disconnect if connected."""
        with self._lock:
            if self._client:
                try:
                    self._client.disconnect()
                except Exception:
                    pass
                self._client = None


class S7ConnectionManager:
    """Maps connection IDs to S7Connection instances.

    Attached to the CPU at startup as ``cpu._quacks7_conn_mgr``.
    """

    def __init__(self):
        self._connections: Dict[int, S7Connection] = {}

    def add_connection(self, conn_id: int, remote_host: str,
                       remote_port: int = 102,
                       remote_rack: int = 0,
                       remote_slot: int = 2) -> None:
        """Register a connection.  Overwrites any existing entry."""
        self._connections[conn_id] = S7Connection(
            conn_id, remote_host, remote_port, remote_rack, remote_slot,
        )

    def get_connection(self, conn_id: int) -> Optional[S7Connection]:
        """Look up a connection by ID.  Returns None if not configured."""
        return self._connections.get(conn_id)

    def close_all(self) -> None:
        """Disconnect all active connections."""
        for conn in self._connections.values():
            conn.close()

    @classmethod
    def from_config(cls, conn_list) -> "S7ConnectionManager":
        """Build from a list of connection config dicts or pydantic models.

        Each entry must have at least ``id`` and ``remote_host``.
        Accepts plain dicts or pydantic BaseModel instances
        (e.g. S7ConnectionEntry from quacks7.config.schema).
        """
        mgr = cls()
        for entry in conn_list:
            if hasattr(entry, "model_dump"):
                d = entry.model_dump()
            elif hasattr(entry, "__getitem__"):
                d = entry
            else:
                d = vars(entry)
            mgr.add_connection(
                conn_id=d["id"],
                remote_host=d["remote_host"],
                remote_port=d.get("remote_port", 102),
                remote_rack=d.get("remote_rack", 0),
                remote_slot=d.get("remote_slot", 2),
            )
        return mgr
