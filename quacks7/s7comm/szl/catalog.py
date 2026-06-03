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


class SzlUnavailableError(Exception):
    """Raised for SZL IDs that exist on the CPU but cannot be read.

    Maps to error code 0xD401 ("information function unavailable") in the
    S7 response — distinct from 0xD202 ("function not supported") which is
    what SzlNotSupportedError produces.  Use this for SZL IDs that PLCSIM
    rejects with 0xD401 so STEP 7 sees the same error code.
    """

    def __init__(self, szl_id, szl_index):
        super(SzlUnavailableError, self).__init__(
            "SZL 0x%04X index 0x%04X unavailable" % (szl_id, szl_index))
        self.szl_id = szl_id
        self.szl_index = szl_index


class SzlCatalog(object):
    """A keyed registry: szl_id -> (record_length, handler(context, index)).

    handler(context, index) returns one of:
      * bytes         — a single record
      * list of bytes — multiple records (e.g. SZL 0x00A0 diag buffer)
      * None          — "valid SZL_ID, unsupported INDEX" (N_DR = 0)

    The ``context`` argument is a loose bag. Static handlers
    (identification) read CpuConfig fields via ``getattr``; dynamic
    handlers (mode, diagbuf) read extra attributes the server supplies
    (``plc_run_state``, ``diag_buffer``). Handlers must use
    ``getattr(context, name, default)`` so they stay decoupled from the
    concrete context class.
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

    def read(self, context, szl_id, szl_index):
        """Return bytes, list-of-bytes, or None for (szl_id, szl_index).

        Raises SzlNotSupportedError if the SZL_ID itself is unknown.
        A None return means "valid SZL_ID, unsupported INDEX" — callers
        should encode that as N_DR = 0 in the response.
        """
        entry = self._entries.get(szl_id)
        if entry is None:
            raise SzlNotSupportedError(szl_id, szl_index)
        record_length, handler = entry
        result = handler(context, szl_index)
        if result is None:
            return None
        if isinstance(result, (bytes, bytearray)):
            if len(result) != record_length:
                raise ValueError(
                    "SZL 0x%04X handler produced %d bytes, expected %d"
                    % (szl_id, len(result), record_length))
            return bytes(result)
        # List/tuple of records.
        for i, rec in enumerate(result):
            if len(rec) != record_length:
                raise ValueError(
                    "SZL 0x%04X record %d has %d bytes, expected %d"
                    % (szl_id, i, len(rec), record_length))
        return [bytes(r) for r in result]


def default_catalog():
    """Build the v1 SZL catalog. Imports are deferred so handler modules
    can be kept as small plug-ins.
    """
    catalog = SzlCatalog()
    from quacks7.s7comm.szl.identification import register as reg_id
    from quacks7.s7comm.szl.mode import register as reg_mode
    from quacks7.s7comm.szl.diagbuf import register as reg_diag
    from quacks7.s7comm.szl.cpu_features import register as reg_feat
    from quacks7.s7comm.szl.mem_areas import register as reg_mem
    from quacks7.s7comm.szl.curr_mode import register as reg_curr_mode
    reg_id(catalog)
    reg_mode(catalog)
    reg_diag(catalog)
    reg_feat(catalog)
    reg_mem(catalog)
    reg_curr_mode(catalog)

    # SZL 0x0071: PLCSIM returns error 0xD401 ("information function
    # unavailable") for this SZL.  Register it so it raises
    # SzlUnavailableError instead of SzlNotSupportedError (which would
    # produce 0xD202 instead of 0xD401), matching PLCSIM behaviour.
    def _unavailable_0071(context, index):
        raise SzlUnavailableError(0x0071, index)
    # Record length 1 is a placeholder; the handler always raises before
    # the record length check in catalog.read() is reached.
    catalog._entries[0x0071] = (1, _unavailable_0071)

    return catalog
