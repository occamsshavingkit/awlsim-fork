"""
quacks7.s7comm - S7comm protocol helpers.
"""

from quacks7.s7comm.errors import (
    DecodeErrorResult,
    ProtocolResult,
    UnsupportedCapabilityResult,
)
from quacks7.s7comm.guards import (
    DangerousPolicy,
    GuardDecision,
    check_allowed,
)


__all__ = [
    "ProtocolResult",
    "DecodeErrorResult",
    "UnsupportedCapabilityResult",
    "DangerousPolicy",
    "GuardDecision",
    "check_allowed",
]
