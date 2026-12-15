/**
 * Design tokens - DrishtiNet Mint-Pearl & Lighter SeaGreen Soft Neumorphism Theme.
 *
 * Maps Tailwind utilities to :root --dn-* RGB CSS custom properties in
 * src/styles/index.css (#06281e on-primary, #187a5b accent-400, #45b592 accent-500,
 * #36a682 accent-600, #76dec0 accent-300, #e4f8f0 accent-wash, #a5e3cb accent-border)
 * so opacity modifiers work cleanly and token updates propagate via Vite HMR.
 */
/** @type {import('tailwindcss').Config} */
const token = (name) => `rgb(var(--dn-${name}) / <alpha-value>)`;

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // SeaGreen Accent & Mint-Pearl Surfaces
        primary: token("accent-400"),
        "on-primary": token("on-primary"),
        "accent-blue": token("accent-400"),
        ink: token("ink"),
        "ink-muted": token("ink-muted"),
        canvas: token("canvas"),
        "surface-1": token("surface-1"),
        "surface-2": token("surface-2"),
        hairline: token("hairline"),
        "hairline-soft": token("inset"),
        "inverse-canvas": token("inverse-canvas"),
        "inverse-ink": token("inverse-ink"),

        // Subtle cool mint-pearl surface stops (non-neon)
        "gradient-magenta": token("inset"),
        "gradient-violet": token("accent-wash"),
        "gradient-orange": token("surface-2"),
        "gradient-coral": token("canvas"),
        "semantic-success": token("risk-safe"),

        // Soft semantic severity ramp (WCAG AA >= 5.17:1 on #e8f0ed and #ffffff)
        risk: {
          safe: token("risk-safe"),
          low: token("risk-low"),
          medium: token("risk-medium"),
          high: token("risk-high"),
          critical: token("risk-critical"),
          glow: "rgba(190, 18, 60, 0.09)",
        },
        status: {
          open: token("risk-critical"),
          remediating: token("risk-medium"),
          resolved: token("risk-safe"),
          info: token("risk-low"),
        },

        // Surface aliases mapped to CSS variable tokens
        bg: {
          base: token("canvas"),
          canvas: token("canvas"),
          surface: token("surface-1"),
          raised: token("surface-2"),
          inset: token("inset"),
        },
        edge: {
          subtle: token("hairline"),
          strong: token("edge-strong"),
        },

        // Text ramp
        "ink-primary": token("ink"),
        "ink-secondary": token("ink-secondary"),

        // SeaGreen accent ramp
        accent: {
          300: token("accent-300"),
          400: token("accent-400"),
          500: token("accent-500"),
          600: token("accent-600"),
          wash: token("accent-wash"),
          border: token("accent-border"),
          glow: "rgba(69, 181, 146, 0.20)",
        },
        md: {
          primary: token("accent-400"),
          "on-primary": token("on-primary"),
          "primary-container": token("surface-2"),
          "on-primary-container": token("ink"),
          secondary: token("ink-secondary"),
          "on-secondary": token("on-primary"),
          error: token("risk-critical"),
          background: token("canvas"),
          "on-background": token("ink"),
          surface: token("surface-1"),
          "surface-lowest": token("inset"),
        },
        // Named compatibility aliases mapped to Mint-Pearl & SeaGreen surfaces
        "cyber-cyan": token("accent-400"),
        "obsidian-dark": token("canvas"),
        "slate-card": token("surface-1"),
        "slate-hover": token("surface-2"),
        "graphite-ink": token("ink"),
      },
      ringColor: { DEFAULT: token("accent-400") },
      fontFamily: {
        display: ["Manrope", "system-ui", "sans-serif"],
        body: ["Manrope", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
        roboto: ["Manrope", "system-ui", "sans-serif"],
      },
      fontSize: {
        "display-xxl": ["110px", { lineHeight: "0.9", letterSpacing: "-0.04em", fontWeight: "600" }],
        "display-xl": ["85px", { lineHeight: "0.95", letterSpacing: "-0.035em", fontWeight: "600" }],
        "display-lg": ["62px", { lineHeight: "1.00", letterSpacing: "-0.03em", fontWeight: "600" }],
        "display-md": ["32px", { lineHeight: "1.13", letterSpacing: "-0.02em", fontWeight: "600" }],
        headline: ["22px", { lineHeight: "1.20", letterSpacing: "-0.015em", fontWeight: "700" }],
        subhead: ["24px", { lineHeight: "1.30", letterSpacing: "-0.01em", fontWeight: "500" }],
        "body-lg": ["18px", { lineHeight: "1.40", letterSpacing: "-0.008em", fontWeight: "400" }],
        "body-sm": ["14px", { lineHeight: "1.45", fontWeight: "500" }],
        button: ["14px", { lineHeight: "1.00", fontWeight: "600" }],
        small: ["0.8125rem", { lineHeight: "1.45" }],
        body: ["0.9375rem", { lineHeight: "1.5" }],
        h3: ["1.0625rem", { lineHeight: "1.3" }],
        h2: ["1.375rem", { lineHeight: "1.25", letterSpacing: "-0.01em" }],
        h1: ["1.75rem", { lineHeight: "1.2", letterSpacing: "-0.015em" }],
        display: ["2.25rem", { lineHeight: "1.1", letterSpacing: "-0.02em" }],
        "mono-data": ["0.9375rem", { lineHeight: "1.4" }],
        caption: ["13px", { lineHeight: "1.25", fontWeight: "500" }],
        micro: ["12px", { lineHeight: "1.30", fontWeight: "500" }],
      },
      borderRadius: {
        xs: "4px",
        sm: "6px",
        md: "10px",
        lg: "14px",
        xl: "18px",
        xxl: "24px",
        node: "12px",
        pill: "100px",
        full: "9999px",
      },
      spacing: {
        hair: "1px",
        xxs: "4px",
        xs: "8px",
        sm: "12px",
        md: "15px",
        lg: "20px",
        xl: "30px",
        xxl: "40px",
        section: "96px",
      },
      transitionTimingFunction: {
        out: "cubic-bezier(0.23, 1, 0.32, 1)",
        "in-out": "cubic-bezier(0.77, 0, 0.175, 1)",
        drawer: "cubic-bezier(0.32, 0.72, 0, 1)",
      },
      boxShadow: {
        "focus-ring": "0 0 0 2px #187a5b",
        "light-edge":
          "-4px -4px 10px rgba(255, 255, 255, 0.92), 4px 6px 14px rgba(15, 45, 38, 0.06), inset 0 1px 0 rgba(255, 255, 255, 0.96)",
        "accent-glow": "0 4px 14px -4px rgba(15, 45, 38, 0.10)",
        card: "-4px -4px 10px rgba(255, 255, 255, 0.92), 4px 6px 14px rgba(15, 45, 38, 0.06), inset 0 1px 0 rgba(255, 255, 255, 0.96)",
        inset:
          "inset 2px 2px 5px rgba(15, 45, 38, 0.065), inset -2px -2px 5px rgba(255, 255, 255, 0.84)",
        pop: "-4px -4px 14px rgba(255, 255, 255, 0.92), 0 16px 40px -8px rgba(15, 45, 38, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.98)",
        neo: "0 0 0 1px #d8e4df",
        "neo-md": "-4px -4px 10px rgba(255, 255, 255, 0.92), 4px 6px 14px rgba(15, 45, 38, 0.06)",
        "neo-lg": "-4px -4px 14px rgba(255, 255, 255, 0.92), 0 16px 40px -8px rgba(15, 45, 38, 0.14)",
      },
      keyframes: {
        "dash-flow": { to: { strokeDashoffset: "-16" } },
        shimmer: {
          "0%": { opacity: "0.45" },
          "50%": { opacity: "0.75" },
          "100%": { opacity: "0.45" },
        },
        "spin-slow": { from: { transform: "rotate(0deg)" }, to: { transform: "rotate(360deg)" } },
      },
      animation: {
        "dash-flow": "dash-flow 1.2s linear infinite",
        shimmer: "shimmer 1.6s ease-in-out infinite",
        "spin-slow": "spin-slow 10s linear infinite",
      },
    },
  },
  plugins: [],
};
