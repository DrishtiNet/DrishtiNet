/**
 * [INPUT]: depends on reactflow Handles, GraphNodeData from ../../api/types, RISK_HEX/riskBucket from ../../lib/format
 * [OUTPUT]: exports GraphNode component and RfNodeData interface for asset, device, and perimeter graph nodes
 * [POS]: custom React Flow node renderer used by AttackMap
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import clsx from "clsx";
import {
  Cpu,
  Database,
  Globe,
  HardDrive,
  Laptop,
  Monitor,
  Router,
  Server,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import { memo } from "react";
import { Handle, Position } from "reactflow";
import type { GraphNodeData } from "../../api/types";
import { RISK_HEX, riskBucket } from "../../lib/format";

const ICONS: Record<string, typeof Server> = {
  database: Database,
  webapp: Globe,
  server: Server,
  workstation: Monitor,
  firewall: ShieldCheck,
  router: Router,
  iot: Cpu,
  cloud: HardDrive,
};

const SEV_HEX: Record<string, string> = {
  critical: RISK_HEX.critical,
  high: RISK_HEX.high,
  medium: RISK_HEX.medium,
  low: RISK_HEX.safe,
};

const THREAT_LABEL: Record<string, string> = {
  arp_spoof: "ARP SPOOF",
  rogue_device: "ROGUE",
  risky_service: "EXPOSED",
  malicious_domain: "C2",
};

export interface RfNodeData extends GraphNodeData {
  selected: boolean;
  inBlast: boolean;
  dimmed: boolean;
  onSelect: (id: string) => void;
  nodeId: string;
}

function ThreatBadge({ data }: { data: RfNodeData }) {
  if (!data.threat) return null;
  const hex = SEV_HEX[data.threat_severity ?? "medium"] ?? RISK_HEX.medium;
  return (
    <span
      title={`${data.threat_title ?? ""}${data.mitre ? " · " + data.mitre : ""}`}
      className="absolute -right-1 -top-2.5 z-10 rounded-full px-2 py-0.5 text-[11px] font-bold uppercase tracking-wider shadow-sm"
      style={{ background: hex, color: "#ffffff" }}
    >
      {THREAT_LABEL[data.threat_kind ?? ""] ?? "THREAT"}
    </span>
  );
}

export const GraphNode = memo(function GraphNode({ data }: { data: RfNodeData }) {
  if (
    data.asset_type === "cloud" &&
    (data.label === "INTERNET" || data.label.startsWith("GATEWAY") || data.label.startsWith("UPLINK"))
  ) {
    return <InternetNode data={data} />;
  }
  if (data.is_device) return <DeviceNode data={data} />;

  const Icon = ICONS[data.asset_type] ?? Server;
  const hex = data.threat
    ? SEV_HEX[data.threat_severity ?? "medium"]
    : RISK_HEX[riskBucket(data.risk_score)];
  const inDanger = data.threat || data.inBlast;

  return (
    <button
      type="button"
      onClick={() => data.onSelect(data.nodeId)}
      aria-label={`${data.label}${data.ip ? `, ${data.ip}` : ""}, risk score ${data.risk_score.toFixed(0)}`}
      className={clsx(
        "relative w-[212px] cursor-pointer rounded-lg border bg-surface-1 p-3 text-left shadow-card transition-[border-color,background-color,transform] duration-150 motion-safe:active:scale-[0.98]",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400",
        data.selected && "border-accent-400 ring-2 ring-accent-400",
        !data.selected && inDanger && "border-risk-critical/70 bg-risk-critical/[0.04]",
        !data.selected && !inDanger && data.open_findings > 0 && "border-risk-high/50 hover:border-risk-high",
        !data.selected && !inDanger && data.open_findings === 0 && "border-hairline hover:border-edge-strong",
        data.dimmed ? "opacity-30" : "opacity-100",
      )}
    >
      <ThreatBadge data={data} />
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-0 !bg-edge-strong" />
      <div className="flex items-center gap-2.5">
        <div
          className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-hairline bg-bg-inset shadow-inset"
          style={{ borderColor: `${hex}44` }}
        >
          <Icon className="h-4 w-4" style={{ color: hex }} aria-hidden="true" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate font-body text-[12px] font-semibold text-ink-primary">
            {data.label}
          </div>
          {data.ip && (
            <div className="truncate font-mono text-[11px] text-ink-secondary">
              {data.ip}
            </div>
          )}
        </div>
        {data.is_crown_jewel && (
          <span
            title="Crown jewel asset"
            aria-label="Crown jewel asset"
            className="h-2.5 w-2.5 shrink-0 rounded-full ring-2 ring-risk-critical/35"
            style={{ background: RISK_HEX.critical }}
          />
        )}
      </div>

      <div className="mt-2 flex flex-wrap items-center justify-between gap-1 border-t border-hairline pt-2 font-mono text-[11px]">
        <span className="rounded border border-hairline bg-surface-2 px-1.5 py-0.5 uppercase tracking-wider text-ink-secondary">
          {data.zone || "Internal"}
        </span>
        <div className="flex items-center gap-2">
          {data.open_findings > 0 && (
            <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap font-medium text-risk-critical">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-risk-critical" />
              {data.open_findings} CVE{data.open_findings > 1 ? "s" : ""}
            </span>
          )}
          <span style={{ color: hex }} className="whitespace-nowrap font-bold tabular-nums">
            {data.risk_score.toFixed(0)} Risk
          </span>
        </div>
      </div>

      {data.internet_facing && (
        <span className="absolute -right-1 -top-2 rounded-full bg-accent-500 px-2 py-0.5 text-[11px] font-semibold text-on-primary shadow-sm">
          Perimeter
        </span>
      )}
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-0 !bg-edge-strong" />
    </button>
  );
});

function DeviceNode({ data }: { data: RfNodeData }) {
  const Icon = data.is_gateway ? Router : data.asset_type === "workstation" ? Laptop : Smartphone;
  const threatHex = data.threat ? SEV_HEX[data.threat_severity ?? "medium"] : null;
  const border = threatHex ?? (data.is_gateway ? RISK_HEX.medium : "#d8e4df");
  const isGateway = data.is_gateway;
  return (
    <button
      type="button"
      onClick={() => data.onSelect(data.nodeId)}
      aria-label={`${data.ip || data.label}${isGateway ? ", gateway" : ""}, ${data.online ? "online" : "offline"}`}
      className={clsx(
        "relative flex min-w-[185px] cursor-pointer flex-col gap-1 rounded-lg border bg-surface-1 p-3 text-left shadow-card transition-[border-color,background-color,transform] duration-150 motion-safe:active:scale-[0.98]",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400",
        data.dimmed ? "opacity-30" : "opacity-100",
        data.selected && "ring-2 ring-accent-400",
        data.threat && "bg-risk-critical/[0.04]",
      )}
      style={{ borderColor: data.selected ? "#187a5b" : border }}
    >
      <ThreatBadge data={data} />
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-0 !bg-edge-strong" />
      <div className="flex items-center gap-2">
        <Icon className="h-4 w-4 shrink-0 text-accent-400" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <div className="truncate font-mono text-[12px] font-semibold text-ink-primary">
            {data.ip || data.label}
          </div>
          {data.ip && data.label !== data.ip && (
            <div className="truncate font-mono text-[11px] text-ink-secondary">
              {data.label}
            </div>
          )}
        </div>
        {isGateway && (
          <span className="shrink-0 rounded border border-risk-medium/35 bg-risk-medium/10 px-1.5 py-0.5 text-[11px] font-bold uppercase tracking-wider text-risk-medium">
            GW
          </span>
        )}
        <span
          className={clsx("h-2 w-2 shrink-0 rounded-full", data.online ? "bg-risk-safe" : "bg-ink-muted")}
          title={data.online ? "online" : "offline"}
          aria-hidden="true"
        />
      </div>
      <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-ink-muted">
        <span>{data.is_gateway ? "Gateway" : "Connected Host"}</span>
        {data.mac && (
          <span className="max-w-[90px] truncate" title={data.mac}>
            {data.mac.slice(0, 8)}
          </span>
        )}
      </div>
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-0 !bg-edge-strong" />
    </button>
  );
}

function InternetNode({ data }: { data: RfNodeData }) {
  const displayIp = data.ip;
  const isGateway = Boolean(displayIp || data.is_gateway);
  return (
    <button
      type="button"
      onClick={() => data.onSelect(data.nodeId)}
      aria-label={displayIp || data.label || "Perimeter Gateway"}
      className={clsx(
        "relative flex min-w-[195px] cursor-pointer flex-col gap-1 rounded-lg border border-accent-400/50 bg-surface-1 p-3 text-left shadow-card transition-colors duration-150",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400",
        data.dimmed ? "opacity-30" : "opacity-100",
        data.selected && "ring-2 ring-accent-400",
      )}
    >
      <div className="flex items-center gap-2">
        {isGateway ? (
          <Router className="h-4 w-4 shrink-0 text-accent-400" aria-hidden="true" />
        ) : (
          <Globe className="h-4 w-4 shrink-0 text-accent-400" aria-hidden="true" />
        )}
        <div className="min-w-0 flex-1">
          <div className="truncate font-mono text-[12px] font-bold text-ink-primary">
            {displayIp || (data.label.startsWith("GATEWAY") ? data.label : "PERIMETER GATEWAY")}
          </div>
        </div>
        <span className="shrink-0 rounded border border-risk-medium/35 bg-risk-medium/10 px-1.5 py-0.5 text-[11px] font-bold uppercase tracking-wider text-risk-medium">
          {displayIp ? "GATEWAY" : "PERIMETER"}
        </span>
      </div>
      <div className="flex items-center justify-between gap-2 font-mono text-[11px] text-ink-muted">
        <span>{displayIp ? "Router Ingress" : "Perimeter Uplink"}</span>
        <span className="text-accent-400">WAN</span>
      </div>
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-0 !bg-accent-500" />
    </button>
  );
}
