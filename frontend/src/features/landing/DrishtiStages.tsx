/**
 * [INPUT]: depends on ./stageshow-kit (Stage, Window, Prompt, Caret, Bar, Text, Row, Button, Badge, Count, Roll, States, Collapse, Meter, Icon, Divider, useReducedMotion) and lucide-react icons
 * [OUTPUT]: exports DrishtiHeroStage interactive path remediation demo and DrishtiBento ruled architecture grid
 * [POS]: modular Stageshow product demonstration layer rendered inside Landing.tsx using Mint-Pearl & Lighter SeaGreen tokens
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { RotateCcw, Shield } from "lucide-react";
import {
  Badge,
  Bar,
  Button,
  Caret,
  Collapse,
  Count,
  Divider,
  Icon,
  Meter,
  Prompt,
  Roll,
  Row,
  Stage,
  States,
  Text,
  Window,
  useReducedMotion,
  type Act,
  type Layout,
} from "./stageshow-kit";

/* ============================================================
   PART 1: HERO INTERACTIVE PRODUCT STAGE (#live-stage)
   ============================================================ */

interface StageScenario {
  id: "dmz" | "vpn";
  tabLabel: string;
  title: string;
  cveCode?: string;
  cveNote: string;
  hops: [string, string, string, string];
  unpatchedDollar: number;
  patchedDollar: number;
  unpatchedOdds: string;
  patchedOdds: string;
  ruleCmd: string;
  compactRuleCmd: string;
}

const STAGE_SCENARIOS: Record<"dmz" | "vpn", StageScenario> = {
  dmz: {
    id: "dmz",
    tabLabel: "DMZ Web -> PostgreSQL",
    title: "DMZ Web to PostgreSQL",
    cveCode: "CVE-2024-4321",
    cveNote: "RCE on DMZ Web 01",
    hops: ["INTERNET", "Edge FW", "DMZ Web 01", "PostgreSQL"],
    unpatchedDollar: 902900,
    patchedDollar: 50000,
    unpatchedOdds: "88.0%",
    patchedOdds: "4.0%",
    ruleCmd: "iptables -A OUTPUT -p tcp --dport 5432 -d 10.0.0.5 -j ACCEPT && iptables -A OUTPUT -d 10.0.0.0/24 -j DROP",
    compactRuleCmd: "iptables -A OUTPUT -d 10.0.0.5 -j DROP",
  },
  vpn: {
    id: "vpn",
    tabLabel: "VPN -> Active Directory",
    title: "VPN to Active Directory",
    cveNote: "Weak VPN Auth + Kerberos Pivot",
    hops: ["INTERNET", "VPN GW", "Admin Host", "Domain AD"],
    unpatchedDollar: 420000,
    patchedDollar: 30000,
    unpatchedOdds: "41.0%",
    patchedOdds: "2.0%",
    ruleCmd: "aws ec2 revoke-security-group-ingress --group-id sg-0123 --protocol tcp --port 389 --cidr 192.168.1.0/24",
    compactRuleCmd: "aws ec2 revoke --port 389",
  },
};

type HeroStageState = {
  blocked: boolean;
  ruleOpen: boolean;
};

const HERO_INITIAL: HeroStageState = { blocked: false, ruleOpen: false };
const HERO_POSTER: HeroStageState = { blocked: true, ruleOpen: true };
const HERO_REST = {
  wide: { x: 878, y: 196 },
  compact: { x: 306, y: 214 },
};

// Choreographed ~11s loop with visible Cmd+Z reset cause so the seam stays seamless
async function heroStageScript(a: Act<HeroStageState>) {
  await a.wait(900);
  await a.move({ at: "fix-btn", x: 0.9, y: 0.65 });
  await a.wait(220);
  await a.click();
  await a.set({ blocked: true });
  await a.move("rest");
  await a.wait(650);
  await a.set({ ruleOpen: true });
  await a.wait(3200);
  await a.key("cmd+z");
  await a.set({ ruleOpen: false });
  await a.wait(480);
  await a.set({ blocked: false });
  await a.wait(1100);
}

function ConsoleSidebar() {
  return (
    <div className="dhs-side">
      <div className="dhs-side-head">
        <span className="dhs-side-dot" aria-hidden="true" />
        <span className="dhs-side-title">DRISHTI SOC</span>
      </div>
      <div className="dhs-side-nav">
        <div className="dhs-side-item">
          <Icon name="home" size={13} />
          <span>Command</span>
        </div>
        <div className="dhs-side-item" data-active="true">
          <Icon name="bolt" filled size={13} />
          <span>Attack Paths</span>
        </div>
        <div className="dhs-side-item">
          <Icon name="globe" size={13} />
          <span>Live Watch</span>
        </div>
        <div className="dhs-side-item">
          <Icon name="lock" filled size={13} />
          <span>Playbooks</span>
        </div>
      </div>
      <div className="dhs-side-filler" aria-hidden="true">
        <Bar w={84} h={6} tone={2} />
        <Bar w={62} h={6} tone={1} />
        <Bar w={96} h={6} tone={1} />
      </div>
    </div>
  );
}

export function DrishtiHeroStage() {
  const [scenarioId, setScenarioId] = useState<"dmz" | "vpn">("dmz");
  const [replayRun, setReplayRun] = useState(0);
  const active = STAGE_SCENARIOS[scenarioId];

  return (
    <div className="dhs-outer">
      <div className="dhs-toolbar">
        <div className="hml-segmented" role="tablist" aria-label="Attack route scenarios">
          {(["dmz", "vpn"] as const).map((key) => {
            const sc = STAGE_SCENARIOS[key];
            return (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={scenarioId === key}
                className="hml-segmented-tab"
                onClick={() => {
                  setScenarioId(key);
                  setReplayRun((n) => n + 1);
                }}
              >
                {sc.tabLabel}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          className="hml-copy-btn"
          onClick={() => setReplayRun((n) => n + 1)}
          aria-label="Replay interactive console walkthrough"
        >
          <RotateCcw size={14} aria-hidden="true" />
          <span>Replay Stage</span>
        </button>
      </div>

      <Stage<HeroStageState>
        key={`${scenarioId}-${replayRun}`}
        width={960}
        height={436}
        compact={{ below: 760, width: 358, height: 548 }}
        fill
        initial={HERO_INITIAL}
        poster={HERO_POSTER}
        script={heroStageScript}
        cursor={{ at: HERO_REST, style: "real", ripple: true }}
        keys={{ wide: "bottom", compact: "bottom" }}
        className="look-drishti drishti-hero-stage"
      >
        {(s, _rect, layout: Layout) => {
          const wide = layout === "wide";
          return (
            <>
              <Window
                url="soc.drishti.io/paths"
                sidebarWidth={172}
                sidebar={wide ? <ConsoleSidebar /> : undefined}
                className="dhs-window"
                body={{ className: "dhs-body", "data-crop": "" }}
              >
                <div className="dhs-main">
                  {/* Top Trajectory Header + Action Control */}
                  <div className="dhs-header">
                    <div className="dhs-title-col">
                      <div className="dhs-title-row">
                        <span className="dhs-route-title">{active.title}</span>
                        <Badge tone={s.blocked ? "success" : "danger"} dot>
                          {s.blocked ? "BLOCKED" : "EXPOSED"}
                        </Badge>
                      </div>
                      <div className="dhs-subtitle-row">
                        {active.cveCode && (
                          <span className="hml-cve-nowrap dhs-cve">{active.cveCode}</span>
                        )}
                        <span className="dhs-subtext">{active.cveNote}</span>
                      </div>
                    </div>

                    <div className="dhs-action-slot">
                      <Button
                        data-target="fix-btn"
                        variant={s.blocked ? "secondary" : "primary"}
                        size="medium"
                        icon={s.blocked ? <Icon name="check" filled size={13} /> : undefined}
                      >
                        {s.blocked ? "Applied" : "Apply Fix"}
                      </Button>
                    </div>
                  </div>

                  {/* Directed Attack Hop Chain & Deterministic Impact Metrics */}
                  <div className="dhs-grid">
                    <div className="dhs-chain-card">
                      <div className="dhs-chain-label">Reachable Vector Chain</div>
                      <div className="dhs-hops">
                        {(wide
                          ? active.hops
                          : [
                              active.hops[0],
                              active.hops[2],
                              active.id === "dmz" ? "Postgres" : "AD DC",
                            ]
                        ).map(
                          (hop, idx, arr) => {
                            const isEntry = idx === 0;
                            const isTarget = idx === arr.length - 1;
                            const isSeveredHop = idx === arr.length - 2;
                            return (
                              <div key={hop} className="dhs-hop-group">
                                <div
                                  className="dhs-hop-pill"
                                  data-role={isEntry ? "entry" : isTarget ? "target" : "pivot"}
                                  data-blocked={s.blocked && isTarget ? "true" : undefined}
                                >
                                  <span className="dhs-hop-dot" />
                                  <span>{hop}</span>
                                </div>
                                {idx < arr.length - 1 && (
                                  <div
                                    className="dhs-hop-link"
                                    data-severed={s.blocked && isSeveredHop ? "true" : undefined}
                                  >
                                    <span className="dhs-hop-line" />
                                    {s.blocked && isSeveredHop && (
                                      <span className="dhs-shield-tag">
                                        <Icon name="lock" filled size={10} />
                                      </span>
                                    )}
                                  </div>
                                )}
                              </div>
                            );
                          }
                        )}
                      </div>
                    </div>

                    <div className="dhs-metrics-card">
                      <div className="dhs-metric-block">
                        <span className="dhs-metric-label">Simulated blast radius</span>
                        <div className="dhs-metric-val" data-safe={s.blocked ? "true" : undefined}>
                          <Count
                            value={s.blocked ? active.patchedDollar : active.unpatchedDollar}
                            format={(n) => `$${Math.round(n).toLocaleString("en-US")}`}
                            duration={720}
                            stagger={38}
                          />
                        </div>
                      </div>
                      <Divider vertical />
                      <div className="dhs-metric-block">
                        <span className="dhs-metric-label">Traversal likelihood</span>
                        <div className="dhs-odds-val" data-safe={s.blocked ? "true" : undefined}>
                          <Roll>{s.blocked ? active.patchedOdds : active.unpatchedOdds}</Roll>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Verified Firewall Rule Revealed on Remediation */}
                  <Collapse open={s.ruleOpen} reveal="drop">
                    <div className="dhs-rule-drawer">
                      <div className="dhs-rule-head">
                        <Icon name="check" filled size={13} />
                        <span>Verified Defensive Rule Applied</span>
                      </div>
                      <div className="dhs-rule-code">{wide ? active.ruleCmd : active.compactRuleCmd}</div>
                    </div>
                  </Collapse>

                  {/* Trailing Filler Ledger Rows Crossing the Bottom Crop */}
                  <div className="dhs-ledger" aria-hidden="true">
                    <Row
                      pad={8}
                      lead={<Bar w={16} h={16} r={5} tone={2} />}
                      title={<Text filler w={140}>Secondary lateral subnet audit</Text>}
                      meta={<Bar w={48} h={12} r={6} tone={1} />}
                    />
                    <Row
                      pad={8}
                      lead={<Bar w={16} h={16} r={5} tone={1} />}
                      title={<Bar w={120} h={6} tone={2} />}
                      meta={<Bar w={42} h={12} r={6} tone={1} />}
                    />
                  </div>
                </div>
              </Window>
              <span
                data-target="rest"
                style={{ position: "absolute", left: HERO_REST[layout].x, top: HERO_REST[layout].y }}
              />
            </>
          );
        }}
      </Stage>
    </div>
  );
}

/* ============================================================
   PART 2: RULED ARCHITECTURE BENTO GRID (#architecture)
   ============================================================ */

const BENTO_STEP = 110;
const BENTO_LEAD = 420;

type BentoBeat = { on: boolean; fill?: boolean };
const BENTO_BEFORE: BentoBeat = { on: false };
const BENTO_AFTER: BentoBeat = { on: true, fill: true };

const bentoBeat = (idx: number) => async (a: Act<BentoBeat>) => {
  await a.wait(BENTO_LEAD + idx * BENTO_STEP);
  await a.set({ on: true });
};

const terminalScript = async (a: Act<BentoBeat>) => {
  await a.wait(BENTO_LEAD);
  await a.set({ on: true });
  await a.wait(760);
  await a.set({ on: true, fill: true });
};

function usePictureWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(340);
  useLayoutEffect(() => {
    const node = ref.current;
    if (!node) return;
    const measure = () => setWidth(node.clientWidth);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(node);
    return () => ro.disconnect();
  }, []);
  return [ref, width] as const;
}

function useInViewOnce<T extends Element>(delay: number) {
  const ref = useRef<T>(null);
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    let timer = 0;
    const io = new IntersectionObserver(
      ([entry]) => {
        if (!entry.isIntersecting) return;
        io.disconnect();
        timer = window.setTimeout(() => setSeen(true), delay);
      },
      { threshold: 0.35 }
    );
    io.observe(el);
    return () => {
      io.disconnect();
      clearTimeout(timer);
    };
  }, [delay]);
  return [ref, seen] as const;
}

function BentoTile({
  area,
  title,
  children,
  picture,
}: {
  area: string;
  title: ReactNode;
  children?: ReactNode;
  picture?: ReactNode;
}) {
  return (
    <section className={`db-cell db-cell--${area}`} data-crop>
      {title ? (
        <p className="db-copy">
          {title} {children}
        </p>
      ) : (
        children
      )}
      {picture}
    </section>
  );
}

/* Tile 1 (hero, 2x1 UI): Single terminal window in the bento */
function BentoDiscoveryTile() {
  const [ref, width] = usePictureWidth();
  const wide = width >= 540;
  return (
    <BentoTile
      area="hero"
      title={<b>One command topology scan.</b>}
      picture={
        <div
          ref={ref}
          className="db-picture db-picture--hero"
          style={{ "--db-picture-width": `${width}px` } as CSSProperties}
        >
          <Stage<BentoBeat>
            width={width}
            height={286}
            theme="dark"
            initial={BENTO_BEFORE}
            poster={BENTO_AFTER}
            play="once"
            script={terminalScript}
            className="look-drishti db-stage"
          >
            {(s) => (
              <Window
                chrome="terminal"
                lights="grey"
                title={wide ? "drishti · zsh" : undefined}
                className="db-term"
                body={{ "data-crop": "" }}
                data-on={s.on || undefined}
                data-fill={s.fill || undefined}
                data-layout={wide ? "wide" : "compact"}
              >
                <div className="ss-term db-term__body">
                  <Prompt path="~/drishti">
                    {wide ? "drishti audit --subnet 192.168.1.0/24" : "drishti audit --lan"}
                  </Prompt>
                  <div className="db-out" style={{ "--i": 0 } as CSSProperties}>
                    <span className="dim">Mapped</span> 192.168.1.1 <span className="dim">-&gt;</span>{" "}
                    10.0.0.5
                  </div>
                  <div className="db-out db-migrate" style={{ "--i": 1 } as CSSProperties}>
                    <span className="dim">Analyzing</span>
                    <Meter className="db-meter" value={s.fill ? 1 : 0} />
                    <span className="db-count">
                      <Count value={s.fill ? 14 : 0} duration={900} />
                      <span className="dim">/14</span>
                    </span>
                  </div>
                  <div className="db-out db-ready" style={{ "--i": 2 } as CSSProperties}>
                    <span className="ok">✓</span> Hardened DMZ egress <span className="dim">1.4s</span>
                  </div>
                  <Prompt path="~/drishti" className="db-out" style={{ "--i": 3 } as CSSProperties}>
                    <Caret />
                  </Prompt>
                </div>
              </Window>
            )}
          </Stage>
        </div>
      }
    >
      Non-intrusive ARP polling and passive DNS map private subnets cleanly.
    </BentoTile>
  );
}

/* Tile 2 (stat, 1x1): Calm oversized metric with nowrap % unit */
function BentoStatTile() {
  const reduced = useReducedMotion();
  const [ref, seen] = useInViewOnce<HTMLDivElement>(BENTO_LEAD + BENTO_STEP);
  return (
    <BentoTile area="stat" title={null}>
      <div ref={ref} className="db-stat">
        <span className="db-stat-lead">
          <Shield size={16} color="#187a5b" aria-hidden="true" />
          <span>Exposure reduction</span>
        </span>
        <span className="db-stat-number">
          <Count value={seen || reduced ? 95 : 0} duration={1200} />
          <span className="db-stat-unit">%</span>
        </span>
        <span className="db-stat-label">
          Blast radius prevented across reachable hops.
        </span>
      </div>
    </BentoTile>
  );
}

/* Tile 3 (map, 1x1): Directed topology diagram with Mint-Pearl constellation */
const CONSTELLATION_NODES = [
  { id: "INET", x: 58, y: 176, role: "entry" },
  { id: "Edge FW", x: 118, y: 120, role: "hop" },
  { id: "DMZ Web", x: 186, y: 74, role: "hop" },
  { id: "PostgreSQL", x: 238, y: 156, role: "crown" },
] as const;

function buildArc(a: { x: number; y: number }, b: { x: number; y: number }) {
  const mx = (a.x + b.x) / 2;
  const my = (a.y + b.y) / 2;
  const dist = Math.hypot(b.x - a.x, b.y - a.y);
  return `M${a.x} ${a.y} Q${mx} ${my - dist * 0.22} ${b.x} ${b.y}`;
}

function BentoTopologyTile() {
  const [ref, width] = usePictureWidth();
  const scaleX = (rawX: number) =>
    width < 360 ? 34 + ((rawX - 58) / 180) * Math.max(width - 132, 110) : rawX + (width - 340) / 2;
  const pts = CONSTELLATION_NODES.map((n) => ({ ...n, px: scaleX(n.x), py: n.y }));

  return (
    <BentoTile
      area="map"
      title={<b>Reachability over raw CVSS.</b>}
      picture={
        <div ref={ref} className="db-picture db-picture--map">
          <Stage<BentoBeat>
            width={width}
            height={224}
            initial={BENTO_BEFORE}
            poster={BENTO_AFTER}
            play="once"
            script={bentoBeat(2)}
            className="look-drishti db-stage"
          >
            {(s) => (
              <div className="db-map" data-on={s.on || undefined}>
                <svg className="db-map__lines" width={width} height={224} aria-hidden="true">
                  {pts.slice(0, -1).map((node, i) => {
                    const next = pts[i + 1];
                    const d = buildArc({ x: node.px, y: node.py }, { x: next.px, y: next.py });
                    return (
                      <g key={node.id} style={{ "--i": i } as CSSProperties}>
                        <path d={d} className="db-arc" />
                        <path d={d} className="db-arc db-arc--lit" pathLength={1} />
                      </g>
                    );
                  })}
                </svg>
                {pts.map((node, i) => (
                  <span
                    key={node.id}
                    className="db-node"
                    data-role={node.role}
                    style={{ left: node.px, top: node.py, "--i": i } as CSSProperties}
                  >
                    <span className="db-node__dot" />
                    {node.id}
                  </span>
                ))}
              </div>
            )}
          </Stage>
        </div>
      }
    >
      Bounded Yen K=5 shortest paths rank lateral hops.
    </BentoTile>
  );
}

/* Tile 4 (restore, 2x1): NVIDIA NIM Guardrail output verification panel */
function BentoGuardrailTile() {
  const [ref, width] = usePictureWidth();
  const compact = width < 540;
  return (
    <BentoTile
      area="restore"
      title={<b>NVIDIA NIM Guardrails.</b>}
      picture={
        <div ref={ref} className="db-picture db-picture--restore">
          <Stage<BentoBeat>
            width={width}
            height={compact ? 228 : 212}
            initial={BENTO_BEFORE}
            poster={BENTO_AFTER}
            play="once"
            script={bentoBeat(3)}
            className="look-drishti db-stage"
          >
            {(s) => (
              <div
                className="db-guard-card"
                data-on={s.on || undefined}
                data-layout={compact ? "compact" : "wide"}
              >
                <div className="db-guard-head">
                  <span className="db-guard-title">Playbook Output Screening</span>
                  <Badge tone={s.on ? "success" : "danger"} dot>
                    {s.on ? "DEFENSIVE ONLY" : "EXPLOIT MARKER"}
                  </Badge>
                </div>

                <div className="db-guard-rows">
                  <div className="db-guard-row">
                    <span className="db-guard-cmd">reverse_shell / msfvenom</span>
                    <States
                      value={s.on ? "rejected" : "flagged"}
                      align="end"
                      className="db-guard-state"
                      states={{
                        flagged: <span className="db-state-warn">FLAGGED</span>,
                        rejected: <span className="db-state-safe">BLOCKED</span>,
                      }}
                    />
                  </div>
                  <div className="db-guard-row">
                    <span className="db-guard-cmd">ansible.builtin.iptables</span>
                    <Roll align="end" className="db-state-safe">
                      {s.on ? "Verified Safe" : "Pending Audit"}
                    </Roll>
                  </div>
                </div>

                <div className="db-guard-foot">
                  <span>Llama 3.3 70B Marker Gate</span>
                  <Meter
                    value={s.on ? 1 : 0.38}
                    tone={s.on ? "success" : "danger"}
                    className="db-guard-meter"
                  />
                </div>
              </div>
            )}
          </Stage>
        </div>
      }
    >
      Output marker scanning blocks offensive tooling before review.
    </BentoTile>
  );
}

/* Tile 5 (orm, 3x1): Bleed-clipped collection of protocols & graph backends */
const PROTOCOL_ROWS = [
  [
    "RFC1918 Private Gate",
    "NetworkX 3.3",
    "PyTorch GNN",
    "MITRE ATT&CK v15",
    "PostgreSQL Locks",
    "Async SQLite",
    "Ansible & AWS CLI",
  ],
  [
    "Bounded Yen K=5",
    "Passive DNS",
    "ARP Telemetry",
    "NVIDIA NIM 70B",
    "36-Char UUIDs",
    "Deterministic USD",
    "Manifest V3 Guard",
  ],
];

function BentoProtocolTile() {
  return (
    <BentoTile
      area="orm"
      title={<b>Verified protocols and storage.</b>}
      picture={
        <div className="db-picture db-picture--orm">
          <Stage<BentoBeat>
            width={1200}
            height={138}
            initial={BENTO_BEFORE}
            poster={BENTO_AFTER}
            play="once"
            script={bentoBeat(4)}
            className="look-drishti db-stage"
          >
            {(s) => (
              <div className="db-rows" data-on={s.on || undefined}>
                {PROTOCOL_ROWS.map((row, idx) => (
                  <div
                    key={idx}
                    className="db-row"
                    style={
                      {
                        "--dir": idx % 2 ? 1 : -1,
                        "--off": `${idx === 0 ? -36 : -78}px`,
                      } as CSSProperties
                    }
                  >
                    {row.map((label) => (
                      <span key={label} className="db-chip">
                        {label}
                      </span>
                    ))}
                  </div>
                ))}
              </div>
            )}
          </Stage>
        </div>
      }
    >
      Deterministic risk scoring across local sensors, graph solvers, and multi-tenant databases.
    </BentoTile>
  );
}

export function DrishtiBento() {
  return (
    <div className="drishti-bento">
      <div className="db-grid">
        <BentoDiscoveryTile />
        <BentoStatTile />
        <BentoTopologyTile />
        <BentoGuardrailTile />
        <BentoProtocolTile />
      </div>
    </div>
  );
}
