/**
 * [INPUT]: Uses the ready generation, validated local registry and the existing DANIE inspection controls.
 * [OUTPUT]: Opens prospective forecasts, shadow fusion, and governed training for an explicitly chosen peer.
 * [POS]: Hosts intelligence controls outside the device registry while preserving exact credential scope.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useLayoutEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { Select } from "../../components/primitives";
import { Panel } from "../../components/ui/console";
import { readEnrolledPeers, type EnrolledPeer } from "../pairingClient";
import { PeerCounterShadow } from "./PeerCounterShadow";
import { PeerFlowEvidence } from "./PeerFlowEvidence";
import { PeerFusionShadow } from "./PeerFusionShadow";
import { PeerTrainingControls } from "./PeerTrainingControls";
import type { FusionTarget } from "./peerFusionClient";

type Registry = { phase: "idle" | "loading" | "failed" } | { phase: "ready"; peers: EnrolledPeer[] };

export function IntelligenceWorkspace({ generation, openDevices }: {
  generation: number;
  openDevices: (endpointId?: string) => void;
}) {
  return <PeerIntelligence key={generation} generation={generation} openDevices={openDevices} />;
}

function PeerIntelligence({ generation, openDevices }: {
  generation: number;
  openDevices: (endpointId?: string) => void;
}) {
  const [registry, setRegistry] = useState<Registry>({ phase: "idle" });
  const [selectedId, setSelectedId] = useState("");
  const request = useRef<symbol | null>(null);
  const selected = registry.phase === "ready" ? registry.peers.find(({ endpoint_id }) => endpoint_id === selectedId) : undefined;
  useLayoutEffect(() => () => { request.current = null; }, []);

  async function load() {
    if (request.current) return;
    const ticket = Symbol();
    request.current = ticket;
    setSelectedId("");
    setRegistry({ phase: "loading" });
    try {
      const peers = await readEnrolledPeers(generation);
      if (request.current === ticket) setRegistry({ phase: "ready", peers });
    } catch {
      if (request.current === ticket) setRegistry({ phase: "failed" });
    } finally {
      if (request.current === ticket) request.current = null;
    }
  }

  return <Panel title="Peer intelligence" bodyClassName="space-y-3 p-4 text-body-sm">
    <p className="text-ink-secondary">Select an enrolled identity to inspect its retained evidence. Shadow scores are experimental and do not change incidents or the served model.</p>
    <div className="flex flex-wrap items-end gap-2">
      {registry.phase === "ready" && registry.peers.length > 0 && <label className="grid min-w-0 gap-1">
        Enrolled identity
        <Select className="w-full max-w-full" value={selectedId} onChange={(event) => setSelectedId(event.currentTarget.value)}>
          <option value="">Select an endpoint</option>
          {registry.peers.map((peer) => <option key={peer.endpoint_id} value={peer.endpoint_id}>
            {peer.endpoint_id}{peer.revoked_at_ms !== null ? " · Revoked" : ""}
          </option>)}
        </Select>
      </label>}
      <Button type="button" size="sm" variant="ghost" disabled={registry.phase === "loading"} onClick={() => void load()}>
        {registry.phase === "ready" ? "Refresh enrolled identities" : "Read enrolled identities"}
      </Button>
      {selected && <Button type="button" size="sm" variant="ghost" onClick={() => openDevices(selected.endpoint_id)}>Open current device record</Button>}
    </div>
    {registry.phase === "loading" && <p role="status">Reading enrolled identities…</p>}
    {registry.phase === "failed" && <p role="alert">The device registry is unavailable. Read it again to select an identity.</p>}
    {registry.phase === "ready" && !registry.peers.length && <div className="space-y-2">
      <p>No enrolled endpoints are available for peer intelligence.</p>
      <Button type="button" size="sm" variant="ghost" onClick={() => openDevices()}>Open Devices</Button>
    </div>}
    {selected && <SelectedIntelligence key={`${generation}:${selected.endpoint_id}:${selected.fingerprint}:${selected.revoked_at_ms}`}
      generation={generation} peer={selected} />}
  </Panel>;
}

function SelectedIntelligence({ generation, peer }: { generation: number; peer: EnrolledPeer }) {
  const [selectedEvidence, setSelectedEvidence] = useState<FusionTarget | null>(null);
  const { endpoint_id: endpointId, fingerprint } = peer;
  const revoked = peer.revoked_at_ms !== null;
  return <div className="min-w-0 space-y-3" aria-label="Selected peer intelligence" role="group">
    <dl className="workspace-evidence-metadata">
      <div><dt>Registry credential fingerprint</dt><dd><code>{fingerprint}</code></dd></div>
      <div><dt>Authorization</dt><dd>{revoked ? "Revoked identity" : "Enrolled identity"}</dd></div>
    </dl>
    <p className="text-ink-secondary">Prospective forecasts are retained endpoint history and can include an earlier credential. New requests for shadow fusion and training use the selected credential.</p>
    <PeerCounterShadow generation={generation} endpointId={endpointId} onSelectEvidence={revoked ? undefined
      : (evidenceId) => setSelectedEvidence({ evidenceId, source: "counter" })} />
    <PeerFlowEvidence generation={generation} endpointId={endpointId} fingerprint={fingerprint} revoked={revoked}
      onSelectEvidence={revoked ? undefined : (evidenceId) => setSelectedEvidence({ evidenceId, source: "flow" })} />
    {!revoked && <>
      <PeerFusionShadow generation={generation} endpointId={endpointId} credentialRevision={fingerprint} selectedEvidence={selectedEvidence} />
      <PeerTrainingControls generation={generation} endpointId={endpointId} fingerprint={fingerprint} />
    </>}
  </div>;
}
