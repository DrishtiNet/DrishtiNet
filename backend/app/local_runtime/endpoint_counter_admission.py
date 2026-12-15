"""
[INPUT]: Takes an authenticated, opted-in session's trusted challenge, leased principal, idle writer, bounded report bytes, and UTC clock.
[OUTPUT]: Exports admit_endpoint_counter_report and a fixed redacted admission error.
[POS]: Connects active key resolution and signature verification to the store's transactional credential and replay checks.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import sqlite3

from .endpoint_counter_contract import (
    EndpointCounterChallenge,
    InvalidEndpointCounterReport,
    verify_endpoint_counter_report,
)
from .endpoint_counter_store import (
    EndpointCounterReceipt,
    EndpointCounterReport as StoredEndpointCounterReport,
    EndpointCounterStoreError,
    commit_endpoint_counter_report,
)
from .endpoint_peer_registry import EndpointPeerStoreError, resolve_endpoint_peer
from .identity import LocalPrincipal


class EndpointCounterAdmissionError(ValueError):
    """A report failed admission or could not be committed."""

    code = "endpoint_counter_rejected"

    def __init__(self) -> None:
        super().__init__(self.code)


def admit_endpoint_counter_report(
    connection: sqlite3.Connection,
    principal: LocalPrincipal,
    raw: bytes,
    *,
    challenge: EndpointCounterChallenge,
    now_ms: int,
) -> EndpointCounterReceipt:
    """Commit an opted-in session's signed report on the idle leased writer.

    The caller authenticates the session and supplies its stored challenge and trusted UTC
    milliseconds. Admission failures raise EndpointCounterAdmissionError.
    """
    try:
        peer = resolve_endpoint_peer(connection, principal, challenge.key_fingerprint)
        if peer is None:
            raise EndpointCounterAdmissionError()

        # The store enforces sequence using durable digests, including exact retries.
        verified = verify_endpoint_counter_report(
            raw,
            principal=principal,
            endpoint_id=peer.endpoint_id,
            public_key_der=peer.public_key_der,
            challenge=challenge,
            now_ms=now_ms,
            last_sequence=0,
        )
        report = StoredEndpointCounterReport(
            endpoint_id=verified.endpoint_id,
            fingerprint=peer.fingerprint,
            seq=verified.sequence,
            start_ms=verified.interval_start_ms,
            end_ms=verified.interval_end_ms,
            rx_packets=verified.rx_packets,
            tx_packets=verified.tx_packets,
            rx_bytes=verified.rx_bytes,
            tx_bytes=verified.tx_bytes,
        )
        return commit_endpoint_counter_report(
            connection, principal, report, digest=hashlib.sha256(raw).digest(), now_ms=now_ms,
        )
    except (EndpointPeerStoreError, InvalidEndpointCounterReport, EndpointCounterStoreError, sqlite3.Error):
        raise EndpointCounterAdmissionError() from None
