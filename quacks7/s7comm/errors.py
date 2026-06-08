"""
quacks7.s7comm.errors - shared S7comm protocol result values.
"""

from dataclasses import dataclass, field


__all__ = [
    "ProtocolResult",
    "DecodeErrorResult",
    "UnsupportedCapabilityResult",
]


@dataclass(frozen=True)
class ProtocolResult:
    """Inspectable outcome for protocol-visible success and failure paths."""

    kind: str
    operation: str
    pdu_reference: int | None
    wire_error_class: int | None
    wire_error_code: int | None
    item_return_code: int | None
    message: str
    evidence_ref: str | None


@dataclass(frozen=True)
class DecodeErrorResult:
    """Structured result for malformed protocol data."""

    layer: str
    reason: str
    raw_length: int | None
    evidence_ref: str | None
    kind: str = field(init=False, default="malformed_protocol")
    message: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "message",
            "%s decode error: %s" % (self.layer, self.reason),
        )


@dataclass(frozen=True)
class UnsupportedCapabilityResult:
    """Structured result for an unsupported protocol capability."""

    operation: str
    capability: str
    reason: str
    kind: str = field(init=False, default="unsupported_capability")
    message: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "message",
            "unsupported capability %s for %s: %s"
            % (self.capability, self.operation, self.reason),
        )
