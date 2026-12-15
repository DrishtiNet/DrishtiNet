/**
 * [INPUT]: depends on GlassCard.css for Mint-Pearl soft neumorphic surface styling
 * [OUTPUT]: exports GlassCard container component with optional leading icon
 * [POS]: reusable UI card wrapper for Mint-Pearl and SeaGreen light-theme surfaces
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { type CSSProperties, type ReactNode } from "react";
import "./GlassCard.css";

interface GlassCardProps {
  children: ReactNode;
  accent?: string;
  icon?: ReactNode;
  hoverable?: boolean;
  className?: string;
  style?: CSSProperties;
}

export default function GlassCard({
  children,
  accent = "#187a5b",
  icon,
  hoverable = true,
  className = "",
  style = {},
}: GlassCardProps) {
  return (
    <div
      className={`glass-card ${hoverable ? "glass-card--hoverable" : ""} ${className}`}
      style={{ "--glass-accent": accent, ...style } as CSSProperties}
    >
      {icon && (
        <div className="glass-card__icon" style={{ color: accent }} aria-hidden="true">
          {icon}
        </div>
      )}
      {children}
    </div>
  );
}
