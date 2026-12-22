"""TLSGuard checks how the TLS of your servers is set and grades it.

From your own code:
    from tlsguard import audit_host, __version__
"""
from __future__ import annotations

__version__ = "0.2.0"

from .models import CertInfo, Finding, HostAudit, ProtocolResult  # noqa: E402
from .audit import audit_host  # noqa: E402

__all__ = [
    "__version__",
    "audit_host",
    "HostAudit",
    "CertInfo",
    "ProtocolResult",
    "Finding",
]
