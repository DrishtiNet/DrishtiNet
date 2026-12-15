/**
 * [INPUT]: depends on HTML5 Canvas 2D and Mint-Pearl & SeaGreen palette
 * [OUTPUT]: exports NetworkGraph interactive force-directed topology canvas
 * [POS]: standalone graph visualization widget; self-contained light styling without dark CSS dependency
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import React, { useRef, useEffect, useCallback, useState, type ReactNode } from "react";

interface NodeData {
  id: string;
  label: string;
  type: "entry" | "internal" | "crown";
  x?: number;
  y?: number;
  vx?: number;
  vy?: number;
}

interface EdgeData {
  from: string;
  to: string;
  label?: string;
}

interface NetworkGraphProps {
  nodes?: NodeData[];
  edges?: EdgeData[];
  width?: number;
  height?: number;
  className?: string;
  overlayContent?: ReactNode;
}

const DEFAULT_NODES: NodeData[] = [
  { id: "internet", label: "INTERNET", type: "entry" },
  { id: "firewall", label: "Edge Firewall", type: "internal" },
  { id: "loadbalancer", label: "Load Balancer", type: "internal" },
  { id: "webserver1", label: "Web Server 01", type: "internal" },
  { id: "webserver2", label: "Web Server 02", type: "internal" },
  { id: "apigateway", label: "API Gateway", type: "internal" },
  { id: "auth", label: "Auth (Keycloak)", type: "internal" },
  { id: "database", label: "PostgreSQL DB", type: "crown" },
  { id: "redis", label: "Redis Cache", type: "internal" },
  { id: "monitor", label: "SIEM Monitor", type: "internal" },
];

const DEFAULT_EDGES: EdgeData[] = [
  { from: "internet", to: "firewall" },
  { from: "firewall", to: "loadbalancer" },
  { from: "loadbalancer", to: "webserver1" },
  { from: "loadbalancer", to: "webserver2" },
  { from: "webserver1", to: "apigateway" },
  { from: "webserver2", to: "apigateway" },
  { from: "apigateway", to: "auth" },
  { from: "apigateway", to: "database" },
  { from: "apigateway", to: "redis" },
  { from: "auth", to: "database" },
  { from: "database", to: "monitor" },
  { from: "firewall", to: "monitor" },
];

const TYPE_COLORS: Record<NodeData["type"], string> = {
  entry: "#be123c",
  internal: "#187a5b",
  crown: "#b3390a",
};

const TYPE_HALO: Record<NodeData["type"], string> = {
  entry: "rgba(190, 18, 60, 0.12)",
  internal: "rgba(24, 122, 91, 0.14)",
  crown: "rgba(179, 57, 10, 0.14)",
};

export default function NetworkGraph({
  nodes: inputNodes,
  edges: inputEdges,
  className = "",
  overlayContent,
}: NetworkGraphProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const nodesRef = useRef<NodeData[]>([]);
  const edgesRef = useRef<EdgeData[]>([]);
  const animFrameRef = useRef<number>(0);
  const mouseRef = useRef({ x: 0, y: 0, active: false });
  const hoveredNodeRef = useRef<string | null>(null);
  const packetsRef = useRef<{ from: string; to: string; progress: number; speed: number }[]>([]);
  const [hoveredNode, setHoveredNode] = useState<string | null>(null);
  const [tooltip, setTooltip] = useState<{ x: number; y: number; label: string; type: string } | null>(null);
  const [dims, setDims] = useState({ width: 800, height: 540 });

  const nodes = inputNodes || DEFAULT_NODES;
  const edges = inputEdges || DEFAULT_EDGES;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const updateDims = () => {
      const rect = container.getBoundingClientRect();
      setDims({ width: Math.max(rect.width, 320), height: Math.max(rect.height, 460) });
    };
    updateDims();

    const observer = new ResizeObserver(updateDims);
    observer.observe(container);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const cx = dims.width / 2;
    const cy = dims.height / 2;
    const radius = Math.min(dims.width, dims.height) * 0.3;

    nodesRef.current = nodes.map((n, i) => {
      const angle = (i / nodes.length) * Math.PI * 2 - Math.PI / 2;
      const offset = ((i % 3) - 1) * 18;
      return {
        ...n,
        x: cx + Math.cos(angle) * radius + offset,
        y: cy + Math.sin(angle) * radius + offset,
        vx: 0,
        vy: 0,
      };
    });

    edgesRef.current = edges;

    const spawnPackets = () => {
      packetsRef.current = edges
        .filter((_, idx) => idx % 2 === 0)
        .slice(0, 8)
        .map((e, idx) => ({
          from: e.from,
          to: e.to,
          progress: (idx * 0.17) % 1,
          speed: 0.003 + (idx % 3) * 0.0012,
        }));
    };
    spawnPackets();
    const intervalId = window.setInterval(spawnPackets, 3000);
    return () => window.clearInterval(intervalId);
  }, [nodes, edges, dims]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = dims.width * dpr;
    canvas.height = dims.height * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const cx = dims.width / 2;
    const cy = dims.height / 2;

    const stepSimulation = () => {
      const currentNodes = nodesRef.current;
      const currentEdges = edgesRef.current;
      const nodeMap = new Map(currentNodes.map((n) => [n.id, n]));
      const repulsion = 7200;
      const attraction = 0.01;
      const damping = 0.85;
      const centerPull = 0.005;

      currentNodes.forEach((node) => {
        node.vx = (node.vx || 0) + (cx - node.x!) * centerPull;
        node.vy = (node.vy || 0) + (cy - node.y!) * centerPull;

        currentNodes.forEach((other) => {
          if (node.id === other.id) return;
          const dx = node.x! - other.x!;
          const dy = node.y! - other.y!;
          const distSq = Math.max(dx * dx + dy * dy, 1);
          const force = repulsion / distSq;
          const dist = Math.sqrt(distSq);
          node.vx = (node.vx || 0) + (dx / dist) * force * 0.3;
          node.vy = (node.vy || 0) + (dy / dist) * force * 0.3;
        });
      });

      currentEdges.forEach((edge) => {
        const source = nodeMap.get(edge.from);
        const target = nodeMap.get(edge.to);
        if (!source || !target) return;
        const dx = target.x! - source.x!;
        const dy = target.y! - source.y!;
        source.vx = (source.vx || 0) + dx * attraction;
        source.vy = (source.vy || 0) + dy * attraction;
        target.vx = (target.vx || 0) - dx * attraction;
        target.vy = (target.vy || 0) - dy * attraction;
      });

      if (mouseRef.current.active && !reducedMotion) {
        const mx = mouseRef.current.x;
        const my = mouseRef.current.y;
        currentNodes.forEach((node) => {
          const dx = node.x! - mx;
          const dy = node.y! - my;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          if (dist < 150) {
            const force = (150 - dist) * 0.03;
            node.vx = (node.vx || 0) + (dx / dist) * force;
            node.vy = (node.vy || 0) + (dy / dist) * force;
          }
        });
      }

      currentNodes.forEach((node) => {
        node.vx = (node.vx || 0) * damping;
        node.vy = (node.vy || 0) * damping;
        node.x = Math.max(64, Math.min(dims.width - 64, (node.x || 0) + (node.vx || 0)));
        node.y = Math.max(64, Math.min(dims.height - 64, (node.y || 0) + (node.vy || 0)));
      });
    };

    if (reducedMotion) {
      for (let i = 0; i < 60; i++) {
        stepSimulation();
      }
    }

    const drawFrame = () => {
      const currentNodes = nodesRef.current;
      const currentEdges = edgesRef.current;
      const nodeMap = new Map(currentNodes.map((n) => [n.id, n]));

      ctx.clearRect(0, 0, dims.width, dims.height);
      ctx.fillStyle = "#fbfdfc";
      ctx.fillRect(0, 0, dims.width, dims.height);

      if (!reducedMotion) {
        stepSimulation();
      }

      currentEdges.forEach((edge) => {
        const source = nodeMap.get(edge.from);
        const target = nodeMap.get(edge.to);
        if (!source || !target) return;

        const isHighlighted =
          hoveredNodeRef.current &&
          (edge.from === hoveredNodeRef.current || edge.to === hoveredNodeRef.current);

        const gradient = ctx.createLinearGradient(source.x!, source.y!, target.x!, target.y!);
        if (isHighlighted) {
          gradient.addColorStop(0, TYPE_COLORS[source.type] || "#187a5b");
          gradient.addColorStop(1, TYPE_COLORS[target.type] || "#187a5b");
        } else {
          gradient.addColorStop(0, "rgba(15, 33, 29, 0.14)");
          gradient.addColorStop(1, "rgba(15, 33, 29, 0.14)");
        }

        ctx.beginPath();
        ctx.moveTo(source.x!, source.y!);
        ctx.lineTo(target.x!, target.y!);
        ctx.strokeStyle = gradient;
        ctx.lineWidth = isHighlighted ? 2 : 1;
        ctx.stroke();

        if (isHighlighted && !reducedMotion) {
          packetsRef.current.forEach((pkt) => {
            if (
              (pkt.from === edge.from && pkt.to === edge.to) ||
              (pkt.from === edge.to && pkt.to === edge.from)
            ) {
              pkt.progress += pkt.speed;
              if (pkt.progress > 1) pkt.progress = 0;

              const px = source.x! + (target.x! - source.x!) * pkt.progress;
              const py = source.y! + (target.y! - source.y!) * pkt.progress;

              ctx.beginPath();
              ctx.arc(px, py, 3, 0, Math.PI * 2);
              ctx.fillStyle = "#45b592";
              ctx.fill();
            }
          });
        }
      });

      currentNodes.forEach((node) => {
        const isHovered = hoveredNodeRef.current === node.id;
        const isConnected = hoveredNodeRef.current
          ? currentEdges.some(
              (e) =>
                (e.from === hoveredNodeRef.current && e.to === node.id) ||
                (e.to === hoveredNodeRef.current && e.from === node.id)
            ) || hoveredNodeRef.current === node.id
          : true;

        const opacity = hoveredNodeRef.current && !isConnected ? 0.35 : 1;
        const color = TYPE_COLORS[node.type] || "#187a5b";
        const halo = TYPE_HALO[node.type] || "rgba(24, 122, 91, 0.14)";
        const radius = node.type === "crown" ? 18 : node.type === "entry" ? 14 : 12;

        ctx.globalAlpha = opacity;

        if (isHovered) {
          ctx.beginPath();
          ctx.arc(node.x!, node.y!, radius + 10, 0, Math.PI * 2);
          ctx.fillStyle = halo;
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(node.x!, node.y!, radius, 0, Math.PI * 2);
        ctx.fillStyle = isHovered ? "#e4f8f0" : "#ffffff";
        ctx.fill();
        ctx.strokeStyle = color;
        ctx.lineWidth = isHovered ? 2.5 : 1.75;
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(node.x!, node.y!, radius * 0.38, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();

        if (node.type === "crown") {
          const cxPos = node.x!;
          const cyPos = node.y! - radius - 10;
          ctx.save();
          ctx.strokeStyle = color;
          ctx.fillStyle = color;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.moveTo(cxPos, cyPos - 4);
          ctx.lineTo(cxPos + 4, cyPos);
          ctx.lineTo(cxPos, cyPos + 4);
          ctx.lineTo(cxPos - 4, cyPos);
          ctx.closePath();
          ctx.stroke();
          ctx.font = '700 10px "JetBrains Mono", monospace';
          ctx.textAlign = "center";
          ctx.fillText("CROWN", cxPos, cyPos - 7);
          ctx.restore();
        }

        ctx.font = '600 12px "Manrope", sans-serif';
        ctx.fillStyle = isHovered ? "#0f211d" : "#2d4640";
        ctx.textAlign = "center";
        ctx.fillText(node.label, node.x!, node.y! + radius + 17);

        ctx.globalAlpha = 1;
      });
    };

    const renderLoop = () => {
      drawFrame();
      if (!reducedMotion) {
        animFrameRef.current = requestAnimationFrame(renderLoop);
      }
    };

    renderLoop();

    return () => {
      if (animFrameRef.current) cancelAnimationFrame(animFrameRef.current);
    };
  }, [dims, hoveredNode]);

  const handleMouseMove = useCallback((e: React.MouseEvent) => {
    const rect = canvasRef.current?.getBoundingClientRect();
    if (!rect) return;
    mouseRef.current = {
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
      active: true,
    };

    const nodeMap = new Map(nodesRef.current.map((n) => [n.id, n]));
    let found: string | null = null;
    nodesRef.current.forEach((node) => {
      const dx = mouseRef.current.x - node.x!;
      const dy = mouseRef.current.y - node.y!;
      const dist = Math.sqrt(dx * dx + dy * dy);
      if (dist < 22) found = node.id;
    });

    if (found !== hoveredNodeRef.current) {
      hoveredNodeRef.current = found;
      setHoveredNode(found);

      if (found) {
        const node = nodeMap.get(found);
        if (node) {
          setTooltip({
            x: Math.min(node.x! + 20, dims.width - 170),
            y: Math.max(node.y! - 10, 12),
            label: node.label,
            type: node.type,
          });
        }
      } else {
        setTooltip(null);
      }
    }
  }, [dims.width]);

  const handleMouseLeave = () => {
    mouseRef.current.active = false;
    hoveredNodeRef.current = null;
    setHoveredNode(null);
    setTooltip(null);
  };

  return (
    <div
      ref={containerRef}
      className={`relative w-full h-full overflow-hidden rounded-[14px] bg-surface-1 border border-hairline shadow-card ${className}`}
    >
      <canvas
        ref={canvasRef}
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        aria-label="Interactive network attack topology graph"
        style={{ display: "block", width: "100%", height: "100%", cursor: "crosshair" }}
      />

      {/* Legend */}
      <div
        className="absolute bottom-4 left-5 flex flex-wrap gap-4 px-4 py-2 rounded-full bg-surface-1/95 border border-hairline font-mono text-[12px] text-ink-secondary shadow-sm"
      >
        <div className="flex items-center gap-1.5">
          <span
            className="inline-block w-2 h-2 rounded-full"
            style={{ background: TYPE_COLORS.entry }}
            aria-hidden="true"
          />
          <span>Entry Point</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span
            className="inline-block w-2 h-2 rounded-full"
            style={{ background: TYPE_COLORS.internal }}
            aria-hidden="true"
          />
          <span>Internal</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span
            className="inline-block w-2 h-2 rounded-full"
            style={{ background: TYPE_COLORS.crown }}
            aria-hidden="true"
          />
          <span>Crown Jewel</span>
        </div>
      </div>

      {/* Tooltip */}
      {tooltip && (
        <div
          className="absolute px-3.5 py-2 rounded-[10px] bg-surface-1 border border-edge-strong shadow-pop pointer-events-none z-10"
          style={{ left: tooltip.x, top: tooltip.y }}
        >
          <div className="font-body text-[13px] font-bold text-ink-primary whitespace-nowrap">
            {tooltip.label}
          </div>
          <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-risk-high mt-0.5">
            {tooltip.type}
          </div>
        </div>
      )}

      {overlayContent}
    </div>
  );
}
