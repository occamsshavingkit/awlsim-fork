"""
quacks7.s7comm.guards - dangerous S7comm operation guard policy.
"""

from dataclasses import dataclass, field
from typing import Iterable


__all__ = [
    "DANGEROUS_CATEGORIES",
    "DangerousPolicy",
    "GuardDecision",
    "check_allowed",
]


DANGEROUS_CATEGORIES = frozenset((
    "variable_write",
    "block_download",
    "block_activation",
    "block_delete",
    "memory_compress",
    "ram_to_rom",
    "plc_restart",
    "plc_stop",
    "pi_service",
    "legacy_password_transmit",
))


@dataclass(frozen=True)
class DangerousPolicy:
    """Category-scoped opt-in policy for dangerous S7comm operations."""

    enabled_categories: Iterable[str] = field(default_factory=frozenset)
    source_config: object | None = None
    expires_at: object | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "enabled_categories",
            frozenset(self.enabled_categories),
        )


@dataclass(frozen=True)
class GuardDecision:
    """Decision for a dangerous operation before any wire transmission."""

    allowed: bool
    category: str
    operation: str
    reason: str
    transmitted: bool


def check_allowed(session, category: str, operation: str) -> GuardDecision:
    policy = getattr(session, "dangerous_policy", None)
    enabled_categories = getattr(policy, "enabled_categories", ())
    allowed = category in enabled_categories
    reason = (
        "dangerous capability category enabled"
        if allowed
        else "dangerous capability category disabled"
    )

    return GuardDecision(
        allowed=allowed,
        category=category,
        operation=operation,
        reason=reason,
        transmitted=allowed,
    )
