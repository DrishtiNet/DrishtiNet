"""
[INPUT]: A synthetic committed source, the active writer lease, and the disposable evidence tables.
[OUTPUT]: Durable detection decisions, with source loss stored as unavailable and a null score.
[POS]: Admits devices in bounded round-robin. Stop and lease retirement cancel unpublished writes.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import logging
import sqlite3

from .decisions import (
    active_model_digest,
    commit_observation,
    detector_high_water,
    record_source_loss,
)
from .mapping import CounterIntervalFixture, FlowWindowFixture, map_counter_interval, map_flow_window
from .schema import DanieEvidenceError, WriterLease, _require_lease, retire_writer_lease

_LOG = logging.getLogger("app.local_runtime.danie_evidence")
_HARD_PENDING_CAP = 8
_HARD_TOTAL_CAP = 16
_STOP_CODES = {"lease_rejected", "lease_required", "lease_retired", "worker_stopped"}


class DecisionWorker:
    """Pull committed fixtures and write decisions. Callers do not import observations one by one."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        lease: WriterLease,
        source: object,
        endpoint_ids: tuple[str, ...] | list[str],
        *,
        now_ms: int,
        model_digest: str | None = None,
    ):
        if type(endpoint_ids) not in {list, tuple} or not 1 <= len(endpoint_ids) <= 32:
            raise DanieEvidenceError("invalid_scope")
        if len(set(endpoint_ids)) != len(endpoint_ids):
            raise DanieEvidenceError("invalid_scope")
        if not callable(getattr(source, "poll", None)):
            raise DanieEvidenceError("invalid_source_batch")
        self._connection = connection
        self._lease = lease
        self._source = source
        self._endpoints = tuple(sorted(endpoint_ids))
        self._now_ms = now_ms
        self._model_digest = model_digest
        self._cancel = False
        self.before_commit = None
        self.max_pending_seen = 0

    def stop(self) -> None:
        """Cancel unpublished work. The lease remains usable until it is retired."""
        self._cancel = True

    def retire(self) -> None:
        """Cancel unpublished work and retire the writer lease so a late write cannot commit."""
        self._cancel = True
        retire_writer_lease(self._connection, self._lease)

    def run(self, *, pending_cap: int = 4, total_cap: int = 8) -> dict:
        """Admit at most one new record per device per turn, then publish the bounded queue."""
        if self._cancel:
            raise DanieEvidenceError("worker_stopped")
        if type(pending_cap) is not int or not 1 <= pending_cap <= _HARD_PENDING_CAP:
            raise DanieEvidenceError("invalid_quota")
        if type(total_cap) is not int or not pending_cap <= total_cap <= _HARD_TOTAL_CAP:
            raise DanieEvidenceError("invalid_quota")
        _require_lease(self._connection, self._lease, allow_retired=False)
        digest = self._model_digest or active_model_digest(self._connection, self._lease.workspace_id)
        pending = {endpoint_id: [] for endpoint_id in self._endpoints}
        admitted = {
            endpoint_id: detector_high_water(self._connection, self._lease.workspace_id, endpoint_id)
            for endpoint_id in self._endpoints
        }
        blocked: set[str] = set()
        losses: list[str] = []
        max_pending = 0
        while sum(len(queue) for queue in pending.values()) < total_cap:
            progressed = False
            for endpoint_id in self._endpoints:
                queued = sum(len(queue) for queue in pending.values())
                if endpoint_id in blocked or len(pending[endpoint_id]) >= pending_cap or queued >= total_cap:
                    continue
                status, batch = _poll(self._source, endpoint_id, admitted[endpoint_id], 1)
                if status == "unavailable":
                    blocked.add(endpoint_id)
                    if endpoint_id not in losses:
                        losses.append(endpoint_id)
                    continue
                if not batch:
                    blocked.add(endpoint_id)
                    continue
                sequence = _item_sequence(batch[0])
                if sequence <= admitted[endpoint_id]:
                    blocked.add(endpoint_id)
                    continue
                pending[endpoint_id].append(batch[0])
                admitted[endpoint_id] = sequence
                progressed = True
                max_pending = max(max_pending, sum(len(queue) for queue in pending.values()))
            if not progressed:
                break
        self.max_pending_seen = max(self.max_pending_seen, max_pending)
        return self._publish(pending, losses, digest, max_pending)

    def _publish(self, pending: dict, losses: list[str], digest: str, max_pending: int) -> dict:
        published = []
        skipped = []
        loss_reports = []
        for endpoint_id in losses:
            if self._cancel:
                break
            loss_reports.append(record_source_loss(self._connection, self._lease, endpoint_id))
        for endpoint_id in self._endpoints:
            while pending[endpoint_id] and not self._cancel:
                if self.before_commit is not None:
                    self.before_commit(self)
                if self._cancel:
                    break
                item = pending[endpoint_id].pop(0)
                try:
                    record = _map_item(item)
                    decision = commit_observation(
                        self._connection, self._lease, record,
                        expected_model_digest=digest, now_ms=self._now_ms,
                    )
                except DanieEvidenceError as error:
                    _LOG.info("danie_evidence_worker code=%s", error.code)
                    if error.code in _STOP_CODES:
                        self._cancel = True
                        raise
                    pending[endpoint_id].clear()
                    skipped.append({
                        "endpoint_id": endpoint_id,
                        "reason": error.code,
                        "status": None,
                        "score": None,
                    })
                    if error.code == "storage_full":
                        self._cancel = True
                    break
                published.append({
                    "endpoint_id": endpoint_id,
                    "sequence": record["sequence"],
                    "decision_id": decision["decision_id"],
                    "status": decision["status"],
                    "score": decision["score"],
                })
        if self._cancel:
            for queue in pending.values():
                queue.clear()
        return {
            "published": published,
            "losses": loss_reports,
            "skipped": skipped,
            "cancelled": self._cancel,
            "max_pending": max_pending,
        }


def _poll(source: object, endpoint_id: str, after_sequence: int, limit: int) -> tuple[str, tuple]:
    result = source.poll(endpoint_id, after_sequence=after_sequence, limit=limit)
    if type(result) is not tuple or len(result) != 2:
        raise DanieEvidenceError("invalid_source_batch")
    status, records = result
    if status == "unavailable":
        if records not in ((), None):
            raise DanieEvidenceError("invalid_source_batch")
        return "unavailable", ()
    if status != "ok" or type(records) is not tuple or len(records) > limit:
        raise DanieEvidenceError("invalid_source_batch")
    return "ok", records


def _item_sequence(item: object) -> int:
    if type(item) is CounterIntervalFixture:
        sequence = item.sequence
    elif type(item) is FlowWindowFixture and type(item.window) is dict:
        sequence = item.window.get("seq")
    else:
        raise DanieEvidenceError("invalid_source_batch")
    if type(sequence) is not int or sequence < 1:
        raise DanieEvidenceError("invalid_source_batch")
    return sequence


def _map_item(item: object) -> dict:
    if type(item) is CounterIntervalFixture:
        return map_counter_interval(item)
    if type(item) is FlowWindowFixture:
        return map_flow_window(item)
    raise DanieEvidenceError("invalid_source_batch")
