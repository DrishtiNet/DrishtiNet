"""
[INPUT]: Active runtime settings and an operation named by the caller
[OUTPUT]: EgressCapability, egress_allowed, and require_egress
[POS]: Gates outbound integrations before network or legacy collection calls
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from enum import StrEnum


class EgressCapability(StrEnum):
    EXTERNAL_INFERENCE = "external-inference"
    EXTERNAL_INTELLIGENCE = "external-intelligence"
    EXTERNAL_ALERTS = "external-alerts"
    URL_NETWORK = "url-network"
    LEGACY_MONITORING = "legacy-monitoring"
    LEGACY_ACTIVE_SCAN = "legacy-active-scan"


def egress_allowed(capability: EgressCapability) -> bool:
    from app.config import get_settings

    settings = get_settings()
    if settings.app_env != "development" or not isinstance(capability, EgressCapability):
        return False
    return any(capability.value == value.strip() for value in settings.legacy_egress.split(","))


def require_egress(capability: EgressCapability) -> None:
    if not egress_allowed(capability):
        from app.core.errors import ForbiddenError

        raise ForbiddenError("This network operation is disabled by the runtime egress policy")
