/**
 * [INPUT]: depends on useAuth from ../../auth, DrishtiHeroStage & DrishtiBento from ./DrishtiStages, hero-bg.jpg, framer-motion, lucide-react, and landing.css
 * [OUTPUT]: exports default Landing public marketing page in Mint-Pearl & Lighter Aqua-SeaGreen theme
 * [POS]: public marketing root route ("/") redirecting authenticated users to "/app"
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useState, useEffect } from "react";
import { Link, Navigate } from "react-router-dom";
import {
  motion,
  AnimatePresence,
  MotionConfig,
  useScroll,
  useSpring,
} from "framer-motion";
import {
  Shield,
  ArrowRight,
  ChevronDown,
  Check,
  X,
  Copy,
  Menu,
} from "lucide-react";
import { useAuth } from "../../auth";
import heroBg from "./assets/hero-bg.jpg";
import { DrishtiBento, DrishtiHeroStage } from "./DrishtiStages";
import "./landing.css";
import "./landing-cinema.css";

const EASE_OUT: [number, number, number, number] = [0.23, 1, 0.32, 1];

export default function Landing() {
  const { user } = useAuth();
  const { scrollYProgress } = useScroll();
  const scaleX = useSpring(scrollYProgress, {
    stiffness: 120,
    damping: 24,
    restDelta: 0.001,
  });

  if (user) return <Navigate to="/app" replace />;

  return (
    <MotionConfig reducedMotion="user">
      <div className="hml">
        <motion.div className="hml-scroll-progress-bar" style={{ scaleX }} aria-hidden="true" />

        <Navbar />

        <main>
          <div className="hml-hero-master-wrap">
            <HeroContent />
          </div>

          <section id="live-stage" className="hml-section hml-wrap">
            <span id="topology" className="hml-anchor-offset" aria-hidden="true" />
            <div className="hml-section-header">
              <h2 className="hml-section-title">Live Attack Reachability Stage</h2>
              <p className="hml-section-desc">
                Watch how a single firewall rule severs multi-hop lateral movement and drops deterministic dollar exposure.
              </p>
            </div>
            <DrishtiHeroStage />
          </section>

          <section id="architecture" className="hml-section hml-wrap">
            <span id="pipeline" className="hml-anchor-offset" aria-hidden="true" />
            <div className="hml-section-header">
              <h2 className="hml-section-title">Architectural Foundations</h2>
              <p className="hml-section-desc">
                Graph topology discovery, bounded shortest-path solving, deterministic pricing, and defensive AI guardrails.
              </p>
            </div>
            <DrishtiBento />
          </section>

          <ComparisonSection />

          <PlaybookTerminalSection />

          <FaqSection />

          <CtaBandSection />
        </main>

        <FooterSection />
      </div>
    </MotionConfig>
  );
}

/* ------------------------------------------------------------- Navigation Bar */
function Navbar() {
  const [menuOpen, setMenuOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [menuOpen]);

  return (
    <header className={`hml-nav ${scrolled ? "hml-nav-scrolled" : ""}`}>
      <div className="hml-wrap hml-nav-inner">
        <Link to="/" className="hml-brand">
          <span className="hml-brand-mark">
            <Shield size={17} color="#06281e" aria-hidden="true" />
          </span>
          <span>DRISHTI</span>
        </Link>

        <nav aria-label="Landing sections">
          <ul className="hml-nav-links">
            <li>
              <a href="#live-stage" className="hml-nav-link">
                Live Stage
              </a>
            </li>
            <li>
              <a href="#architecture" className="hml-nav-link">
                Architecture
              </a>
            </li>
            <li>
              <a href="#comparison" className="hml-nav-link">
                Comparison
              </a>
            </li>
            <li>
              <a href="#playbooks" className="hml-nav-link">
                Playbooks
              </a>
            </li>
            <li>
              <a href="#faq" className="hml-nav-link">
                FAQ
              </a>
            </li>
          </ul>
        </nav>

        <div className="hml-nav-actions">
          <button
            type="button"
            className="hml-nav-mobile-toggle"
            aria-expanded={menuOpen}
            aria-controls="landing-mobile-menu"
            aria-label={menuOpen ? "Close navigation menu" : "Open navigation menu"}
            onClick={() => setMenuOpen((v) => !v)}
          >
            {menuOpen ? <X size={16} aria-hidden="true" /> : <Menu size={16} aria-hidden="true" />}
            <span>{menuOpen ? "Close" : "Menu"}</span>
          </button>
          <Link to="/login" className="hml-btn-ghost">
            Sign In
          </Link>
          <Link to="/signup" className="hml-btn-primary">
            Launch Console
          </Link>
        </div>
      </div>

      <AnimatePresence>
        {menuOpen && (
          <motion.div
            key="mobile-drawer"
            initial={{ opacity: 0, scale: 0.95, y: -4 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: -4, transition: { duration: 0.14, ease: EASE_OUT } }}
            transition={{ duration: 0.2, ease: EASE_OUT }}
            style={{ transformOrigin: "top right" }}
            className="hml-wrap hml-nav-mobile-drawer-wrap"
          >
            <nav id="landing-mobile-menu" aria-label="Mobile sections" className="hml-nav-mobile-drawer">
              <a href="#live-stage" onClick={() => setMenuOpen(false)}>
                Live Stage
              </a>
              <a href="#architecture" onClick={() => setMenuOpen(false)}>
                Architecture
              </a>
              <a href="#comparison" onClick={() => setMenuOpen(false)}>
                Comparison
              </a>
              <a href="#playbooks" onClick={() => setMenuOpen(false)}>
                Playbooks
              </a>
              <a href="#faq" onClick={() => setMenuOpen(false)}>
                FAQ
              </a>
              <div className="hml-nav-mobile-auth">
                <Link to="/login" onClick={() => setMenuOpen(false)}>
                  Sign In
                </Link>
                <Link to="/signup" className="hml-nav-mobile-cta" onClick={() => setMenuOpen(false)}>
                  Launch Console
                </Link>
              </div>
            </nav>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
}

/* ------------------------------------------------------------- Hero Asymmetric Split */
function HeroContent() {
  const ledger = [
    { val: "<50ms", label: "Graph Solve" },
    { val: "Yen K=5", label: "Reachability" },
    { val: "RFC1918", label: "Air-Gap Safe" },
  ];

  return (
    <section className="hml-hero hml-wrap">
      <div className="hml-hero-split">
        <div className="hml-hero-copy">
          <div className="hml-hero-tag">
            <Shield size={14} color="#187a5b" aria-hidden="true" />
            <span>Autonomous Exposure Forecasting</span>
          </div>

          <h1 className="hml-hero-title">
            See Your Network Through the Eyes of an Attacker.
          </h1>

          <p className="hml-hero-desc">
            Drishti maps reachable attack paths across your private topology, prices blast radius in deterministic dollars, and synthesizes defensive playbooks.
          </p>

          <div className="hml-hero-cta">
            <Link to="/signup" className="hml-btn-accent">
              <span>Launch Drishti Console</span>
              <ArrowRight size={17} aria-hidden="true" />
            </Link>
            <a href="#live-stage" className="hml-btn-secondary">
              Inspect Live Stage
            </a>
          </div>

          <div className="hml-hero-ledger" aria-label="Core architecture guarantees">
            {ledger.map((item) => (
              <div key={item.label} className="hml-hero-ledger-cell">
                <span className="hml-hero-ledger-val mono">{item.val}</span>
                <span className="hml-hero-ledger-label">{item.label}</span>
              </div>
            ))}
          </div>
        </div>

        <figure className="hml-ocular-frame">
          <div className="hml-ocular-viewport">
            <img
              src={heroBg}
              alt="Drishti cybernetic ocular threat aperture"
              loading="eager"
              {...({ fetchpriority: "high" } as Record<string, string>)}
              className="hml-ocular-img"
            />
          </div>
          <figcaption className="hml-ocular-hud">
            <span className="mono hml-hud-left">OPTICAL SURFACE WATCH · 192.168.1.0/24</span>
            <span className="mono hml-hud-right">
              <span className="hml-hud-beacon" aria-hidden="true" />
              <span>DEFENSIVE GRAPH ACTIVE</span>
            </span>
          </figcaption>
        </figure>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------- Comparison Section */
function ComparisonSection() {
  const rows = [
    {
      dim: "Attack Surface Representation",
      legacy: "Flat list of CVEs without topology context",
      drishti: "Directed topological graph with multi-hop lateral movement chains",
    },
    {
      dim: "Prioritization Logic",
      legacy: "Raw CVSS score treating isolated servers and crown jewels equally",
      drishti: "Graph centrality, reachable distance, and deterministic crown jewel value",
    },
    {
      dim: "Risk Quantification",
      legacy: "Abstract severity labels without financial meaning",
      drishti: "Deterministic dollar exposure ($ USD) board-ready metric",
    },
    {
      dim: "AI Integration Safety",
      legacy: "Unconstrained prompts prone to hallucinations and unverified actions",
      drishti: "Output-side offensive marker scanning with defensive-only verification",
    },
    {
      dim: "Scan Scope & Compliance",
      legacy: "Blind automated port probing across arbitrary subnets",
      drishti: "Strict RFC1918 private scope gate with explicit consent validation",
    },
  ];

  return (
    <section id="comparison" className="hml-section hml-wrap">
      <div className="hml-section-header">
        <h2 className="hml-section-title">Legacy Scanners vs. Drishti</h2>
        <p className="hml-section-desc">
          Why isolated vulnerability lists misrank exposure across connected enterprise networks.
        </p>
      </div>

      <div className="hml-table-wrap">
        <table className="hml-table">
          <thead>
            <tr>
              <th scope="col">Dimension</th>
              <th scope="col" style={{ color: "#be123c" }}>
                Legacy scanners
              </th>
              <th scope="col" style={{ color: "#187a5b" }}>
                Drishti platform
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.dim}>
                <td style={{ fontWeight: 700, color: "#0f211d" }}>{r.dim}</td>
                <td style={{ color: "#2d4640" }}>
                  <span className="hml-table-mobile-label" style={{ color: "#be123c" }}>
                    Legacy scanners
                  </span>
                  <span className="hml-table-cell-inline">
                    <X size={16} color="#be123c" style={{ flexShrink: 0, marginTop: "3px" }} aria-hidden="true" />
                    <span>{r.legacy}</span>
                  </span>
                </td>
                <td style={{ color: "#0f211d", fontWeight: 600 }}>
                  <span className="hml-table-mobile-label" style={{ color: "#187a5b" }}>
                    Drishti platform
                  </span>
                  <span className="hml-table-cell-inline">
                    <Check size={16} color="#156d49" style={{ flexShrink: 0, marginTop: "3px" }} aria-hidden="true" />
                    <span>{r.drishti}</span>
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------- Playbook Terminal */
function PlaybookTerminalSection() {
  const [activeTab, setActiveTab] = useState<"ansible" | "shell" | "aws">("ansible");
  const [copied, setCopied] = useState(false);

  const filenames = {
    ansible: "remediate_dmz_to_db.yml",
    shell: "isolate_dmz_node.sh",
    aws: "harden_sg_ingress.sh",
  };

  const playbooks = {
    ansible: `---
- name: Remediate Attack Vector (Hop 02 DMZ to Crown DB)
  hosts: dmz_web_servers
  become: true
  tasks:
    - name: Patch CVE-2024-4321 Vulnerable Dependency
      ansible.builtin.apt:
        name: libnginx-mod-http-auth
        state: latest
        update_cache: yes

    - name: Restrict PostgreSQL Egress to Explicit DB Subnet
      ansible.builtin.iptables:
        chain: OUTPUT
        destination: 10.0.0.5
        protocol: tcp
        destination_port: 5432
        jump: ACCEPT
        comment: "Drishti Defensive Guardrail Policy"

    - name: Drop All Other Lateral Pivoting Ports
      ansible.builtin.iptables:
        chain: OUTPUT
        destination: 10.0.0.0/24
        jump: DROP`,
    shell: `#!/usr/bin/env bash
# Drishti Automated Defensive Isolation Script
# Target: 192.168.1.10 (DMZ Web Node)

set -euo pipefail

echo "[*] Applying host firewall isolation rules..."
iptables -A OUTPUT -p tcp --dport 5432 -d 10.0.0.5 -j ACCEPT
iptables -A OUTPUT -d 10.0.0.0/24 -j DROP

echo "[*] Restarting hardened service daemon..."
systemctl restart nginx.service

echo "[+] Remediation verified. Path likelihood reduced to 0.04."`,
    aws: `# AWS Security Group Hardening Rule via AWS CLI
aws ec2 revoke-security-group-ingress \\
    --group-id sg-0123456789abcdef0 \\
    --protocol tcp \\
    --port 5432 \\
    --cidr 192.168.1.0/24

aws ec2 authorize-security-group-ingress \\
    --group-id sg-0123456789abcdef0 \\
    --protocol tcp \\
    --port 5432 \\
    --source-group sg-0fedcba9876543210 \\
    --description "Drishti Enforced Least-Privilege DB Access"`,
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(playbooks[activeTab]);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const renderHighlightedLine = (line: string, idx: number) => {
    const trimmed = line.trim();
    if (trimmed.startsWith("#") || trimmed === "---") {
      return (
        <div key={idx} style={{ color: "#4b665f" }}>
          {line || " "}
        </div>
      );
    }
    const colonIdx = line.indexOf(":");
    if (activeTab === "ansible" && colonIdx > 0 && !trimmed.startsWith("comment:")) {
      const keyPart = line.slice(0, colonIdx + 1);
      const valPart = line.slice(colonIdx + 1);
      return (
        <div key={idx}>
          <span style={{ color: "#187a5b", fontWeight: 600 }}>{keyPart}</span>
          <span style={{ color: valPart.includes("DROP") ? "#b3390a" : "#0f211d" }}>
            {valPart}
          </span>
        </div>
      );
    }
    if (trimmed.startsWith("iptables") || trimmed.startsWith("aws ec2") || trimmed.startsWith("systemctl")) {
      return (
        <div key={idx} style={{ color: "#187a5b", fontWeight: 600 }}>
          {line}
        </div>
      );
    }
    if (trimmed.includes("--") || trimmed.startsWith("echo")) {
      return (
        <div key={idx} style={{ color: "#b3390a" }}>
          {line}
        </div>
      );
    }
    return <div key={idx}>{line || " "}</div>;
  };

  return (
    <section id="playbooks" className="hml-section hml-wrap">
      <div className="hml-section-header">
        <h2 className="hml-section-title">Automated Defensive Playbooks</h2>
        <p className="hml-section-desc">
          Generate hardened configuration scripts ready for analyst review. Every playbook is screened to contain only defensive remediation commands.
        </p>
      </div>

      <div className="hml-terminal">
        <div className="hml-terminal-header">
          <div className="hml-terminal-meta">
            <span className="mono" style={{ fontSize: "13px", fontWeight: 700, color: "#0f211d" }}>
              {filenames[activeTab]}
            </span>
            <span className="mono" style={{ fontSize: "13px", color: "#156d49", fontWeight: 700 }}>
              Defensive scan: pass
            </span>
          </div>

          <div className="hml-terminal-actions">
            <div className="hml-segmented" role="tablist" aria-label="Playbook formats">
              {(["ansible", "shell", "aws"] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab}
                  className="hml-segmented-tab"
                  onClick={() => {
                    setActiveTab(tab);
                    setCopied(false);
                  }}
                >
                  {tab === "ansible" ? "Ansible YAML" : tab === "shell" ? "Bash Script" : "AWS CLI"}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={handleCopy}
              className="hml-copy-btn"
              aria-label={`Copy ${filenames[activeTab]} playbook`}
            >
              {copied ? <Check size={14} color="#156d49" aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
              <span>{copied ? "Copied" : "Copy"}</span>
            </button>
          </div>
        </div>

        <pre className="hml-terminal-body" role="tabpanel" aria-label={filenames[activeTab]}>
          <code>{playbooks[activeTab].split("\n").map(renderHighlightedLine)}</code>
        </pre>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------- Frequently Asked Questions */
function FaqSection() {
  const [openIdx, setOpenIdx] = useState<number | null>(0);

  const faqs = [
    {
      q: "How does Drishti avoid hallucinating breach impact numbers?",
      a: "Financial exposure is computed using fixed mathematical formulas: Likelihood x Asset Valuation x Multiplier + Base Cost. The language model only generates human-readable descriptions and defensive code remediations. It never calculates or alters risk metrics.",
    },
    {
      q: "Does Drishti ever execute active offensive exploits?",
      a: "Never. Drishti operates under a strict defensive posture. All synthesized code passes through an output-side scanner that blocks exploit modules, reverse shells, and offensive payloads so only defensive configurations and patches are produced.",
    },
    {
      q: "Can Drishti scan public internet IP addresses without authorization?",
      a: "No. Drishti enforces RFC1918 private address validation and requires explicit tenant authorization. Scanning unauthorized public internet subnets is blocked at the agent network layer.",
    },
    {
      q: "Which database backends are supported for graph state storage?",
      a: "Drishti supports PostgreSQL with transactional advisory locks for multi-user deployments, as well as async SQLite for local edge verification. All graph entities use 36-character UUIDs for portability.",
    },
  ];

  return (
    <section id="faq" className="hml-section hml-wrap">
      <div className="hml-section-header">
        <h2 className="hml-section-title">Frequently Asked Questions</h2>
        <p className="hml-section-desc">
          Details on Drishti&apos;s deterministic formulas, defensive guardrails, and storage architecture.
        </p>
      </div>

      <div className="hml-faq-list">
        {faqs.map((faq, i) => {
          const isOpen = openIdx === i;
          const btnId = `faq-trigger-${i}`;
          const panelId = `faq-panel-${i}`;
          return (
            <div key={faq.q} className={`hml-faq-item ${isOpen ? "hml-faq-item--open" : ""}`}>
              <button
                type="button"
                id={btnId}
                aria-expanded={isOpen}
                aria-controls={panelId}
                className="hml-faq-trigger"
                onClick={() => setOpenIdx(isOpen ? null : i)}
              >
                <span>{faq.q}</span>
                <motion.span
                  animate={{ rotate: isOpen ? 180 : 0 }}
                  transition={{ duration: 0.18, ease: EASE_OUT }}
                  style={{ display: "inline-flex", flexShrink: 0 }}
                  aria-hidden="true"
                >
                  <ChevronDown size={18} color="#4b665f" />
                </motion.span>
              </button>

              <AnimatePresence initial={false}>
                {isOpen && (
                  <motion.div
                    id={panelId}
                    role="region"
                    aria-labelledby={btnId}
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: "auto", opacity: 1 }}
                    exit={{ height: 0, opacity: 0, transition: { duration: 0.14, ease: EASE_OUT } }}
                    transition={{ duration: 0.2, ease: EASE_OUT }}
                    style={{ overflow: "hidden" }}
                  >
                    <div className="hml-faq-content">{faq.a}</div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          );
        })}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------- Call to Action Band */
function CtaBandSection() {
  return (
    <section className="hml-cta-band">
      <div className="hml-cta-inner">
        <h2 className="hml-section-title" style={{ marginBottom: "14px" }}>
          Ready to Map Your Attack Surface?
        </h2>
        <p className="hml-cta-desc">
          Run your first graph-theoretic threat topology audit inside the console without modifying production hosts.
        </p>
        <div className="hml-cta-actions">
          <Link to="/signup" className="hml-btn-accent">
            Launch Interactive Console
          </Link>
        </div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------- Footer Section */
function FooterSection() {
  return (
    <footer className="hml-footer">
      <div className="hml-wrap hml-footer-inner">
        <div className="hml-footer-brand">
          <Shield size={17} color="#187a5b" aria-hidden="true" />
          <span style={{ fontWeight: 800, color: "#0f211d" }}>DRISHTI</span>
          <span style={{ color: "#4b665f" }}>
            &copy; {new Date().getFullYear()} Drishti. All rights reserved.
          </span>
        </div>
        <div className="hml-footer-links">
          <a href="#live-stage">Live Stage</a>
          <a href="#architecture">Architecture</a>
          <a href="#comparison">Comparison</a>
          <a href="#playbooks">Playbooks</a>
          <a href="#faq">FAQ</a>
          <Link to="/login">Sign In</Link>
          <a
            href="https://github.com/soumyachk101/DrishtiNet"
            target="_blank"
            rel="noreferrer"
          >
            GitHub
          </a>
        </div>
      </div>
    </footer>
  );
}
