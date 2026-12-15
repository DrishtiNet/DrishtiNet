/**
 * [INPUT]: One ready generation and enrolled endpoint plus a positive decimal paging cursor.
 * [OUTPUT]: Retained counter history with lossless counts, exact consent metadata and reported continuity.
 * [POS]: Projects only the fixed native counter history command into the selected Devices view.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { compareDecimals } from "../flowClient";
import { digest, fields, integer, matches, requireFlow, selector } from "./peerFlowClient";

const maxSequence = "9223372036854775807";
const maxCounter = "18446744073709551615";
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const continuity = ["contiguous", "gap", "authorization_changed", "no_older_retained"] as const;
const pageSize = 4;
type Continuity = typeof continuity[number];

function positive(value: unknown): value is string {
  return matches(value, /^[1-9][0-9]{0,18}$/) && compareDecimals(value, maxSequence) <= 0;
}

function unsigned(value: unknown): value is string {
  return matches(value, /^(0|[1-9][0-9]{0,19})$/) && compareDecimals(value, maxCounter) <= 0;
}

function counterRecord(raw: unknown, cutoffMs: number) {
  const row = fields(raw, [
    "evidence_id", "authorization_id", "credential_revision", "source_session_id", "policy_revision",
    "runtime_generation", "writer_generation", "sequence", "start_ms", "end_ms", "available_at_ms",
    "coverage", "counts", "continuity",
  ]);
  const {
    evidence_id, authorization_id, credential_revision, source_session_id, policy_revision, runtime_generation,
    writer_generation, sequence, start_ms, end_ms, available_at_ms, coverage,
  } = row;
  const relation = continuity.find((relation) => relation === row.continuity);
  const { rx_bytes, tx_bytes, rx_packets, tx_packets } = fields(row.counts, ["rx_bytes", "tx_bytes", "rx_packets", "tx_packets"]);
  requireFlow(matches(evidence_id, digest) && matches(authorization_id, uuid) && matches(source_session_id, uuid)
    && matches(credential_revision, digest) && matches(policy_revision, /^[A-Za-z0-9._:-]{1,64}$/)
    && integer(runtime_generation, 1) && integer(writer_generation, 1) && positive(sequence)
    && integer(start_ms, 0, cutoffMs) && integer(end_ms, start_ms + 1, cutoffMs)
    && integer(available_at_ms, end_ms, cutoffMs)
    && coverage === "observed_complete" && relation !== undefined
    && unsigned(rx_bytes) && unsigned(tx_bytes) && unsigned(rx_packets) && unsigned(tx_packets));
  return {
    evidence_id, authorization_id, credential_revision, source_session_id, policy_revision, runtime_generation,
    writer_generation, sequence, start_ms, end_ms, available_at_ms, coverage, continuity: relation,
    counts: { rx_bytes, tx_bytes, rx_packets, tx_packets },
  };
}

function expectedContinuity(newer: ReturnType<typeof counterRecord>, older: ReturnType<typeof counterRecord>): Continuity {
  if (newer.authorization_id !== older.authorization_id) return "authorization_changed";
  return newer.start_ms === older.end_ms && BigInt(newer.sequence) === BigInt(older.sequence) + 1n
    ? "contiguous" : "gap";
}

export async function readPeerCounterHistory(generation: number, endpointId: string, before: string | null) {
  const args = selector(generation, endpointId);
  requireFlow(before === null || positive(before));
  const page = fields(await invoke<unknown>("danie_peer_counter_history", { ...args, before }), [
    "version", "runtime_generation", "writer_generation", "endpoint_id", "cutoff_ms", "records", "next_before",
  ]);
  const { cutoff_ms, next_before, writer_generation } = page;
  requireFlow(page.version === 1 && page.runtime_generation === generation && page.endpoint_id === endpointId
    && integer(writer_generation, 1) && integer(cutoff_ms) && Array.isArray(page.records) && page.records.length <= pageSize
    && (next_before === null || (positive(next_before) && page.records.length === pageSize
      && (before === null || compareDecimals(next_before, before) < 0))));
  const records = page.records.map((item) => counterRecord(item, cutoff_ms));
  requireFlow(new Set(records.map(({ evidence_id }) => evidence_id)).size === records.length
    && records.every((row, index) => {
      const older = records[index + 1];
      return row.writer_generation <= writer_generation && (older
        ? row.continuity === expectedContinuity(row, older)
        : (row.continuity === "no_older_retained") === (next_before === null));
    }));
  return { cutoff_ms, records, next_before, writer_generation };
}

export type PeerCounterPage = Awaited<ReturnType<typeof readPeerCounterHistory>>;
