# -*- coding: utf-8 -*-
#
# QuackS7 — SZL (System Status List) catalog
#
# The catalog maps (szl_id, szl_index) to a handler that returns the
# record bytes for that combination. Each SZL ID has a fixed record
# length (LENTHDR); a query returns N_DR records each of that length.
#
# A handler returns None to signal "this INDEX is not supported for this
# SZL_ID" (the SZL response then contains zero records, not an error).
# Unknown SZL_IDs raise SzlNotSupportedError and the server sends a
# userdata error back.
#
# Reference: docs/architecture/05_S7COMM_SERVER.md §SZL catalog,
# docs/architecture/06_S7COMM_PROTOCOL_V1.md §Read SZL.
#


class SzlNotSupportedError(Exception):
    """Raised when the SZL catalog has no handler for the requested ID."""

    def __init__(self, szl_id, szl_index):
        super(SzlNotSupportedError, self).__init__(
            "SZL 0x%04X index 0x%04X not supported" % (szl_id, szl_index))
        self.szl_id = szl_id
        self.szl_index = szl_index


class SzlCatalog(object):
    """A keyed registry: szl_id -> (record_length, handler(config, index)).

    handler(config, index) returns either the record bytes for that
    index or None if the index is unsupported.
    """

    def __init__(self):
        self._entries = {}

    def register(self, szl_id, record_length, handler):
        if szl_id in self._entries:
            raise ValueError("SZL 0x%04X already registered" % szl_id)
        self._entries[szl_id] = (record_length, handler)

    def has(self, szl_id):
        return szl_id in self._entries

    def record_length(self, szl_id):
        if szl_id not in self._entries:
            raise SzlNotSupportedError(szl_id, 0)
        return self._entries[szl_id][0]

    def read(self, config, szl_id, szl_index):
        """Return the record bytes for (szl_id, szl_index) or None.

        Raises SzlNotSupportedError if the SZL_ID itself is unknown.
        A None return means "valid SZL_ID, unsupported INDEX" — callers
        should encode that as N_DR = 0 in the response.
        """
        entry = self._entries.get(szl_id)
        if entry is None:
            raise SzlNotSupportedError(szl_id, szl_index)
        record_length, handler = entry
        record = handler(config, szl_index)
        if record is not None and len(record) != record_length:
            raise ValueError(
                "SZL 0x%04X handler produced %d bytes, expected %d"
                % (szl_id, len(record), record_length))
        return record


def default_catalog():
    """Build the v1 SZL catalog. Imports are deferred so handler modules
    can be kept as small plug-ins.
    """
    catalog = SzlCatalog()
    from quacks7.s7comm.szl.identification import register as reg_id
    reg_id(catalog)
    return catalog
