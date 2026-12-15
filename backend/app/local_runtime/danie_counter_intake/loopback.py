"""
[INPUT]: A caller-supplied schema-12 connection, an enrolled P-256 key, and one signed v1 counter frame.
[OUTPUT]: A leased-store receipt for a new interval, or the same sequence when the frame bytes are unchanged.
[POS]: In-process stand-in for two parties. It admits through CounterListener and commits to the leased counter store. It does not open a socket or a BPF device.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import sqlite3

from ..endpoint_counter_contract import (
    EndpointCounterChallenge,
    verify_endpoint_counter_report,
)
from ..endpoint_counter_store import (
    EndpointCounterReceipt,
    EndpointCounterReport as StoredCounterReport,
    commit_endpoint_counter_report,
)
from ..endpoint_peer_registry import EndpointPeer, commit_endpoint_peer, revoke_endpoint_peer
from ..identity import LocalPrincipal
from .authorization import CounterIntakeSession, CounterListener, HostApproval, IntakeDenied


class LoopbackEndpoint:
    """One enrolled endpoint on the in-process stand-in. The UUID is the identity."""

    def __init__(
        self,
        peer: EndpointPeer,
        challenge: EndpointCounterChallenge,
        pin: bytes,
        generation: int,
        pin_expires_at_ms: int,
        deadline_ms: int,
        approved_address: str,
        session: CounterIntakeSession,
        listener: CounterListener,
    ) -> None:
        self.peer = peer
        self.challenge = challenge
        self.pin = pin
        self.generation = generation
        self.pin_expires_at_ms = pin_expires_at_ms
        self.deadline_ms = deadline_ms
        self.approved_address = approved_address
        self.session = session
        self.listener = listener
        self.revoked = False

    @property
    def endpoint_id(self) -> str:
        return self.peer.endpoint_id

    @property
    def fingerprint(self) -> bytes:
        return self.peer.fingerprint


class CounterLoopback:
    """Admit signed counters for enrolled keys and commit them on one leased connection.

    A later source address does not allocate a new endpoint for the same UUID.
    A second UUID keeps its own key, listener, and store rows. Exact frame bytes
    return the stored sequence. This object does not open a socket or a BPF device.
    """

    def __init__(self, connection: sqlite3.Connection, principal: LocalPrincipal) -> None:
        if type(principal) is not LocalPrincipal:
            raise IntakeDenied("foreign_workspace")
        self._connection = connection
        self._principal = principal
        self._by_fingerprint: dict[bytes, LoopbackEndpoint] = {}
        self._seen: list[tuple[str, str, int]] = []

    def enroll(self, public_key_der: bytes, *, enrolled_at_ms: int) -> EndpointPeer:
        """Bind this key on the leased peer registry. The same key returns the same endpoint."""
        if type(public_key_der) is not bytes:
            raise IntakeDenied("wrong_key_fingerprint")
        fingerprint = hashlib.sha256(public_key_der).digest()
        return commit_endpoint_peer(
            self._connection, self._principal, public_key_der, fingerprint, enrolled_at_ms=enrolled_at_ms,
        )

    def bind(
        self,
        peer: EndpointPeer,
        challenge: EndpointCounterChallenge,
        *,
        source_address: str,
        pin: bytes,
        generation: int,
        pin_expires_at_ms: int,
        deadline_ms: int,
    ) -> LoopbackEndpoint:
        """Open one listener for this peer. A second bind of the same key returns that endpoint."""
        if type(peer) is not EndpointPeer or type(challenge) is not EndpointCounterChallenge:
            raise IntakeDenied("unauthorized")
        existing = self._by_fingerprint.get(peer.fingerprint)
        if existing is not None:
            if existing.endpoint_id != peer.endpoint_id or existing.fingerprint != peer.fingerprint:
                raise IntakeDenied("wrong_key_fingerprint")
            return existing
        session = self._open_session(
            peer, challenge, pin, generation, pin_expires_at_ms, deadline_ms, source_address,
        )
        endpoint = LoopbackEndpoint(
            peer, challenge, pin, generation, pin_expires_at_ms, deadline_ms, source_address,
            session, CounterListener(session),
        )
        self._by_fingerprint[peer.fingerprint] = endpoint
        return endpoint

    def submit(
        self,
        endpoint: LoopbackEndpoint,
        raw: bytes,
        *,
        now_ms: int,
        source_address: str,
    ) -> EndpointCounterReceipt:
        """Verify one frame and commit it. Identical bytes return the stored sequence."""
        self._require_endpoint(endpoint)
        if endpoint.revoked:
            return self._submit_revoked(endpoint, raw, now_ms)
        if source_address != endpoint.approved_address:
            self._rebind(endpoint, source_address)
        try:
            admitted = endpoint.listener.receive(raw, **self._receive_kwargs(endpoint, now_ms))
        except IntakeDenied as exc:
            if exc.code != "stale_sequence":
                raise
            # The listener watermark rejects the replay. Admission still checks the signature
            # with last_sequence=0, and the store returns the committed sequence for the same bytes.
            admitted = self._verify(endpoint, raw, now_ms)
        else:
            checked = self._verify(endpoint, raw, now_ms)
            if checked != admitted:
                raise IntakeDenied("endpoint_scope_mismatch")
        return self._commit(endpoint, admitted, raw, now_ms, source_address)

    def revoke(self, endpoint: LoopbackEndpoint, *, revoked_at_ms: int) -> None:
        """Revoke the open session and the leased peer binding."""
        self._require_endpoint(endpoint)
        endpoint.revoked = True
        endpoint.session.revoke()
        revoke_endpoint_peer(
            self._connection, self._principal, endpoint.endpoint_id, revoked_at_ms=revoked_at_ms,
        )

    def endpoints_at(self, address: str) -> tuple[str, ...]:
        """Endpoint UUIDs that committed a frame observed at this address."""
        if type(address) is not str or not address:
            raise IntakeDenied("unapproved_address")
        found = {endpoint_id for endpoint_id, observed, _sequence in self._seen if observed == address}
        return tuple(sorted(found))

    def _submit_revoked(self, endpoint: LoopbackEndpoint, raw: bytes, now_ms: int) -> EndpointCounterReceipt:
        try:
            endpoint.listener.receive(raw, **self._receive_kwargs(endpoint, now_ms))
        except IntakeDenied as exc:
            if exc.code != "revoked":
                raise
        else:
            raise IntakeDenied("revoked")
        report = self._verify(endpoint, raw, now_ms)
        return self._commit(endpoint, report, raw, now_ms, endpoint.approved_address)

    def _rebind(self, endpoint: LoopbackEndpoint, source_address: str) -> None:
        session = self._open_session(
            endpoint.peer, endpoint.challenge, endpoint.pin, endpoint.generation,
            endpoint.pin_expires_at_ms, endpoint.deadline_ms, source_address,
        )
        endpoint.approved_address = source_address
        endpoint.session = session
        endpoint.listener = CounterListener(session)

    def _open_session(
        self,
        peer: EndpointPeer,
        challenge: EndpointCounterChallenge,
        pin: bytes,
        generation: int,
        pin_expires_at_ms: int,
        deadline_ms: int,
        source_address: str,
    ) -> CounterIntakeSession:
        approval = HostApproval(
            principal=self._principal,
            endpoint_id=peer.endpoint_id,
            public_key_der=peer.public_key_der,
            key_fingerprint=peer.fingerprint,
            challenge=challenge,
            generation=generation,
            pin=pin,
            pin_expires_at_ms=pin_expires_at_ms,
            deadline_ms=deadline_ms,
            approved_address=source_address,
            explicit_approval=True,
        )
        return CounterIntakeSession(approval)

    def _verify(self, endpoint: LoopbackEndpoint, raw: bytes, now_ms: int):
        return verify_endpoint_counter_report(
            raw,
            principal=self._principal,
            endpoint_id=endpoint.endpoint_id,
            public_key_der=endpoint.peer.public_key_der,
            challenge=endpoint.challenge,
            now_ms=now_ms,
            last_sequence=0,
        )

    def _commit(self, endpoint, report, raw: bytes, now_ms: int, source_address: str) -> EndpointCounterReceipt:
        if report.endpoint_id != endpoint.endpoint_id:
            raise IntakeDenied("endpoint_scope_mismatch")
        stored = StoredCounterReport(
            endpoint_id=report.endpoint_id,
            fingerprint=endpoint.fingerprint,
            seq=report.sequence,
            start_ms=report.interval_start_ms,
            end_ms=report.interval_end_ms,
            rx_packets=report.rx_packets,
            tx_packets=report.tx_packets,
            rx_bytes=report.rx_bytes,
            tx_bytes=report.tx_bytes,
        )
        receipt = commit_endpoint_counter_report(
            self._connection,
            self._principal,
            stored,
            digest=hashlib.sha256(raw).digest(),
            now_ms=now_ms,
        )
        self._seen.append((endpoint.endpoint_id, source_address, receipt.committed_through_seq))
        return receipt

    def _receive_kwargs(self, endpoint: LoopbackEndpoint, now_ms: int) -> dict[str, object]:
        return {
            "now_ms": now_ms,
            "generation": endpoint.generation,
            "workspace_id": self._principal.workspace_id,
            "pin": endpoint.pin,
            "key_fingerprint": endpoint.fingerprint,
            "source_address": endpoint.approved_address,
        }

    def _require_endpoint(self, endpoint: LoopbackEndpoint) -> None:
        if type(endpoint) is not LoopbackEndpoint or self._by_fingerprint.get(endpoint.fingerprint) is not endpoint:
            raise IntakeDenied("unauthorized")
