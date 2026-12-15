---
version: "2.3"
name: DrishtiNet-Mint-Pearl-SeaGreen
description: "Crisp Mint-Pearl & Lighter SeaGreen soft neumorphic daylight security console built on #f2f7f5 canvas, #fbfdfc/#ffffff extruded porcelain surfaces, #f6faf8 elevated header tints, #e8f0ed recessed inset wells, #0f211d deep spruce ink, and #45b592 / #187a5b SeaGreen interactive accents (#06281e on-primary) with Emil Kowalski custom easing."

colors:
  canvas: "#f2f7f5"
  surface-1: "#fbfdfc"
  surface-pure: "#ffffff"
  surface-2: "#f6faf8"
  bg-inset: "#e8f0ed"
  hairline: "#d8e4df"
  hairline-soft: "#e8f0ed"
  edge-strong: "#bfd1ca"
  inverse-canvas: "#0f211d"
  inverse-ink: "#f2f7f5"
  ink: "#0f211d"
  ink-primary: "#0f211d"
  ink-secondary: "#2d4640"
  ink-muted: "#4b665f"
  primary: "#187a5b"
  on-primary: "#06281e"
  accent-blue: "#187a5b"
  accent-300: "#76dec0"
  accent-400: "#187a5b"
  accent-500: "#45b592"
  accent-600: "#36a682"
  accent-wash: "#e4f8f0"
  accent-border: "#a5e3cb"
  semantic-success: "#156d49"
  risk-safe: "#156d49"
  risk-safe-wash: "#e4f8f0"
  risk-safe-border: "#a5e3cb"
  risk-low: "#1d4ed8"
  risk-low-wash: "#eff6ff"
  risk-low-border: "#bfdbfe"
  risk-medium: "#92400e"
  risk-medium-wash: "#fffbeb"
  risk-medium-border: "#fde68a"
  risk-high: "#b3390a"
  risk-high-wash: "#fff7ed"
  risk-high-border: "#fed7aa"
  risk-critical: "#be123c"
  risk-critical-wash: "#fff1f2"
  risk-critical-border: "#fecdd3"
  status-resolved: "#156d49"
  status-info: "#1d4ed8"
  status-remediating: "#92400e"
  status-open: "#be123c"

typography:
  display-xxl:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "110px"
    fontWeight: 600
    lineHeight: 0.9
    letterSpacing: "-0.04em"
  display-xl:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "85px"
    fontWeight: 600
    lineHeight: 0.95
    letterSpacing: "-0.035em"
  display-lg:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "62px"
    fontWeight: 600
    lineHeight: 1.0
    letterSpacing: "-0.03em"
  display:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "36px"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "-0.02em"
  display-md:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "32px"
    fontWeight: 600
    lineHeight: 1.13
    letterSpacing: "-0.02em"
  h1:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "28px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-0.015em"
  subhead:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "24px"
    fontWeight: 500
    lineHeight: 1.3
    letterSpacing: "-0.01em"
  h2:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "22px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.01em"
  body-lg:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "18px"
    fontWeight: 400
    lineHeight: 1.4
    letterSpacing: "-0.008em"
  h3:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "17px"
    fontWeight: 600
    lineHeight: 1.3
  body:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.5
  mono-data:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: "15px"
    fontWeight: 500
    lineHeight: 1.4
  body-sm:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 500
    lineHeight: 1.45
  button:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 600
    lineHeight: 1.0
  small:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 500
    lineHeight: 1.45
  micro:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 500
    lineHeight: 1.3
  label:
    fontFamily: "Manrope, system-ui, sans-serif"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "0.06em"
  legal:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: "10px"
    fontWeight: 500
    lineHeight: 1.2

rounded:
  xs: "4px"
  sm: "6px"
  control: "8px"
  md: "10px"
  node: "12px"
  lg: "14px"
  card: "14px"
  xl: "18px"
  xxl: "24px"
  pill: "100px"
  full: "9999px"

spacing:
  hair: "1px"
  xxs: "4px"
  xs: "8px"
  sm: "12px"
  md: "15px"
  lg: "20px"
  xl: "30px"
  xxl: "40px"
  section: "96px"

components:
  button-primary:
    backgroundColor: "{colors.accent-500}"
    textColor: "{colors.on-primary}"
    typography: "{typography.button}"
    rounded: "{rounded.lg}"
    padding: "10px 16px"
  button-primary-hover:
    backgroundColor: "{colors.accent-400}"
    textColor: "{colors.on-primary}"
    typography: "{typography.button}"
    rounded: "{rounded.lg}"
    padding: "10px 16px"
  button-ghost:
    backgroundColor: "{colors.surface-1}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.button}"
    rounded: "{rounded.lg}"
    padding: "10px 16px"
  button-danger:
    backgroundColor: "{colors.risk-critical-wash}"
    textColor: "{colors.risk-critical}"
    typography: "{typography.button}"
    rounded: "{rounded.lg}"
    padding: "10px 16px"
  card-surface:
    backgroundColor: "{colors.surface-1}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.body}"
    rounded: "{rounded.xl}"
    padding: "20px"
  text-input:
    backgroundColor: "{colors.bg-inset}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.md}"
    padding: "10px 14px"
  select-input:
    backgroundColor: "{colors.surface-1}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.small}"
    rounded: "{rounded.md}"
    padding: "6px 28px 6px 12px"
  drawer-panel:
    backgroundColor: "{colors.surface-1}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.body}"
    padding: "16px"
    width: "448px"
  toast-notification:
    backgroundColor: "{colors.surface-1}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.body}"
    rounded: "{rounded.lg}"
    padding: "10px 16px"
  code-block:
    backgroundColor: "{colors.bg-inset}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.mono-data}"
    rounded: "{rounded.md}"
    padding: "16px"
  risk-pill:
    backgroundColor: "{colors.surface-1}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.small}"
    rounded: "{rounded.full}"
    padding: "2px 10px"
  severity-badge:
    backgroundColor: "{colors.bg-inset}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.small}"
    rounded: "{rounded.xs}"
    padding: "2px 8px"
  stat-card:
    backgroundColor: "{colors.surface-1}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.h1}"
    rounded: "{rounded.xl}"
    padding: "20px"
---

# Design System: DrishtiNet

## Overview

**Creative North Star: "Mint-Pearl & SeaGreen Tactile Instrument"**

Dial: ENERGY 1 / RHYTHM 2 / MOTION 1

DrishtiNet is an autonomous threat forecasting and exposure management console crafted with subtle daylight neumorphism and Emil Kowalski interaction discipline. The workspace rests on a cool mint-pearl canvas (`#f2f7f5`), elevating interactive panels onto soft porcelain (`#fbfdfc` / `#ffffff`) with paired light-and-shadow bevels (`-4px -4px 10px rgba(255, 255, 255, 0.92), 4px 6px 14px rgba(15, 45, 38, 0.06)`) and recessing inputs, code wells, and metric trays into soft mint-slate (`#e8f0ed`) with subtle inset bevels.

All color tokens resolve through `:root --dn-*` RGB triplets in `frontend/src/styles/index.css` wired to `frontend/tailwind.config.js` via `rgb(var(--dn-...) / <alpha-value>)`, alongside explicit motion curves (`--ease-out`, `--ease-in-out`, `--ease-drawer`).

**Key Characteristics:**
- Cool mint-pearl canvas (`#f2f7f5`) paired with soft extruded `#fbfdfc` / `#ffffff` cards, `#f6faf8` header surfaces, and `#e8f0ed` recessed wells.
- Disciplined lighter SeaGreen accent (`#45b592` button fill with crisp `#06281e` deep spruce text at 6.22:1, `#36a682` hover at 5.21:1, `#187a5b` text/link/focus at 5.28:1, `#e4f8f0` wash, `#a5e3cb` border).
- Tactile soft neumorphic extrusions and recessed wells with crisp `1px` hairlines (`#d8e4df`), `active:scale-[0.97]` tactile presses, `scale(0.95)` popover entrances, and instant keyboard-triggered palette.
- Two-family typography pairing Manrope for display/UI text with JetBrains Mono for CVEs (`whitespace-nowrap` enforced), network telemetry, and scripts.

## Colors

The palette pairs cool mint-pearl neutrals with a lighter aqua-SeaGreen accent and five WCAG AA verified semantic severity tones with matching pastel washes.

### Primary
- **SeaGreen 500** (`#45b592`): Default fill for solid primary CTA buttons and active icon tiles paired with deep spruce foreground text (`#06281e`, 6.22:1 contrast) and top inner bevel highlight.
- **SeaGreen 600** (`#36a682`): Primary hover and active fill paired with `#06281e` text (`5.21:1` contrast).
- **SeaGreen 400** (`#187a5b`): Hyperlink ink, active sidebar label text, icon tint, and 2px keyboard focus ring (`5.28:1` on `#ffffff`, `4.88:1` on `#f2f7f5`, `4.56:1` on `#e8f0ed`).
- **SeaGreen Wash & Border** (`#e4f8f0` / `#a5e3cb`): Soft active navigation pill fill and selected frame (`4.78:1` with `#187a5b`, `15.12:1` with `#0f211d`).
- **Mint 300** (`#76dec0`): Subtle decorative stroke and non-text graph highlight only.

### Neutral
- **Mint-Pearl Canvas** (`#f2f7f5`): Primary page ground across public and console views.
- **Porcelain Surface** (`#fbfdfc` / `#ffffff`): Extruded cards, drawers, modals, popovers, and ghost buttons.
- **Mint Mist** (`#f6faf8`): Table headers, secondary panel headers, and subtle hover fills.
- **Mint Inset** (`#e8f0ed`): Recessed code blocks, input wells, mini-stats, and progress tracks.
- **Hairline Border** (`#d8e4df`): Default `1px` container border and divider.
- **Strong Edge** (`#bfd1ca`): Hovered card borders, scrollbar thumbs, and elevated control edges.
- **Deep Spruce Ink** (`#0f211d`): Primary headlines, metric numerals, body copy, and inverse ground (`16.37:1` on `#fbfdfc`).
- **Spruce Secondary** (`#2d4640`): Supporting descriptions, table labels, and secondary actions (`9.97:1` on `#fbfdfc`).
- **Spruce Muted** (`#4b665f`): Captions, timestamps, and tertiary metadata (`6.11:1` on `#fbfdfc`, `5.38:1` on `#e8f0ed`).

### Semantic
- **SeaGreen Safe** (`#156d49`, wash `#e4f8f0`, border `#a5e3cb`): Safe posture, resolved findings, positive reductions (`5.73:1` on wash).
- **Sapphire Low / Info** (`#1d4ed8`, wash `#eff6ff`, border `#bfdbfe`): Informational and low-severity indicators (`6.16:1` on wash).
- **Amber Medium** (`#92400e`, wash `#fffbeb`, border `#fde68a`): Medium risk and active remediation (`6.84:1` on wash).
- **Terracotta High** (`#b3390a`, wash `#fff7ed`, border `#fed7aa`): High risk and elevated blast radius (`5.64:1` on wash).
- **Crimson Critical** (`#be123c`, wash `#fff1f2`, border `#fecdd3`): Critical risk, open vulnerabilities, and errors (`5.72:1` on wash).

### Named Rules
**The Tactile Feedback Rule.** Every interactive button and clickable pill presses down cleanly (`active:scale-[0.97]`) with explicit `160ms` `--ease-out` property transitions (`transform`, `box-shadow`, `background-color`, `border-color`), never `transition: all`.

**The Zero-Bounce Entrance Rule.** Popovers and toasts enter from `scale(0.95)` and `opacity: 0` (never `scale(0)`), while keyboard-invoked overlays (`CommandPalette`) open instantaneously without entrance delay.

## Typography

**Display Font:** Manrope (fallback: `system-ui, sans-serif`)
**Body Font:** Manrope (fallback: `system-ui, sans-serif`)
**Label/Mono Font:** JetBrains Mono (fallback: `ui-monospace, monospace`)

**Character:** Manrope provides tight geometric poise across editorial headlines and console tables, while JetBrains Mono locks IP addresses, CVEs, telemetry counters, and scripts in fixed-width tabular alignment with `whitespace-nowrap` on CVE identifiers so hyphens never split across lines.

### Hierarchy
| Token | Size | Weight | Line Height | Letter Spacing | Use |
|---|---|---|---|---|---|
| `{typography.display-xxl}` | 110px | 600 | 0.90 | -0.04em | Monumental marketing display |
| `{typography.display-xl}` | 85px | 600 | 0.95 | -0.035em | Oversized section display |
| `{typography.display-lg}` | 62px | 600 | 1.00 | -0.03em | Hero display headline |
| `{typography.display}` | 36px | 700 | 1.10 | -0.02em | Console page title (`h1`) |
| `{typography.display-md}` | 32px | 600 | 1.13 | -0.02em | Auth and feature display title |
| `{typography.h1}` | 28px | 600 | 1.20 | -0.015em | Primary KPI numeral and section `h1` |
| `{typography.subhead}` | 24px | 500 | 1.30 | -0.01em | Large card lead statement |
| `{typography.h2}` | 22px | 700 | 1.25 | -0.01em | Panel heading (`h2`) |
| `{typography.body-lg}` | 18px | 400 | 1.40 | -0.008em | Lead paragraph copy |
| `{typography.h3}` | 17px | 600 | 1.30 | 0em | Sub-panel, drawer, and mini-stat title |
| `{typography.body}` | 15px | 400 | 1.50 | 0em | Standard body prose and toast copy |
| `{typography.mono-data}` | 15px | 500 | 1.40 | 0em | Tabular telemetry and exposure readouts |
| `{typography.body-sm}` | 14px | 500 | 1.45 | 0em | Dense UI text, table rows, primary button |
| `{typography.button}` | 14px | 600 | 1.00 | 0em | Button control label |
| `{typography.small}` | 13px | 500 | 1.45 | 0em | Helper copy, small buttons, badges, code |
| `{typography.micro}` | 12px | 500 | 1.30 | 0em | Compact metadata, compact button, chips |
| `{typography.label}` | 11px | 600 | 1.20 | 0.06em | Compact table headers, stat labels, dense selectors |
| `{typography.legal}` | 10px | 500 | 1.20 | 0.04em | Non-interactive technical micro-annotations only |

### Named Rules
**The Functional Floor Rule.** Interactive controls, table headers, labels, and navigation items stay at `11px` or larger (`12px`+ preferred; `14px` to `15px` for readable prose), using `tabular-nums` (`tnum`) and OpenType `cv01`, `cv05`, `cv09`, `cv11`, `ss03`, `ss07`, and `dlig` settings in body styles.

## Layout

Console views use a fluid workspace grid up to `1600px` wide (or `1200px` for settings and report reading flows) with responsive padding (`16px` mobile, `24px` tablet, `32px` to `48px` desktop). Related controls cluster on `8px` and `12px` gaps (`{spacing.xs}`, `{spacing.sm}`), card interiors breathe at `20px` (`{spacing.lg}`), and distinct sections separate on `24px` to `40px` (`{spacing.xxl}`) vertical rhythm.

## Elevation & Depth

Surface hierarchy relies on soft daylight neumorphic bevels pairing `#fbfdfc` / `#ffffff` extruded panels (`shadow-card`) against `#f2f7f5` canvas and `#e8f0ed` recessed inset wells (`shadow-inset`), bounded by `1px` `#d8e4df` hairlines.

### Shadow Vocabulary
- **Extruded Card** (`box-shadow: -4px -4px 10px rgba(255, 255, 255, 0.92), 4px 6px 14px rgba(15, 45, 38, 0.06), inset 0 1px 0 rgba(255, 255, 255, 0.96)`): Soft daylight lift for cards, panels, and porcelain ghost controls.
- **Recessed Inset** (`box-shadow: inset 2px 2px 5px rgba(15, 45, 38, 0.065), inset -2px -2px 5px rgba(255, 255, 255, 0.84)`): Soft depressed well for code blocks, search inputs, mini-stats, and progress tracks.
- **Pop Elevation** (`box-shadow: -4px -4px 14px rgba(255, 255, 255, 0.92), 0 16px 40px -8px rgba(15, 45, 38, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.98)`): Elevated overlay shadow for drawers, menus, command palette, and floating toasts.
- **Focus Ring** (`outline: 2px solid #187a5b; outline-offset: 2px`): High-contrast SeaGreen keyboard focus indicator across every interactive control.

### Named Rules
**The Daylight Depth Rule.** Never muddy soft neumorphic shadows with heavy grey blurs or dark halos; keep top-left highlights bright (`rgba(255, 255, 255, 0.92)`) and bottom-right ambient shadows crisp (`rgba(15, 45, 38, 0.06)`).

## Shapes

Radius scales communicate component hierarchy: crisp `4px` (`{rounded.xs}`) for inline badges, `6px` (`{rounded.sm}`) for tight tags, `8px` (`{rounded.control}`) for compact controls, `10px` (`{rounded.md}`) for inputs, code wells, React Flow controls, and compact buttons, `12px` (`{rounded.node}`) for topology graph nodes, `14px` (`{rounded.lg}` and `{rounded.card}`) for medium buttons, toasts, and landing cards, `18px` (`{rounded.xl}`) for console cards and panels, and `9999px` (`{rounded.full}`) for semantic risk pills and circular avatars.

## Components

### Buttons
- **Shape:** `14px` (`{rounded.lg}`) for medium actions; `10px` (`{rounded.md}`) for compact toolbar controls; `active:scale-[0.97]` tactile press.
- **Primary:** `#45b592` lighter SeaGreen background with `#06281e` deep spruce text (`6.22:1`) and top bevel highlight (`inset 0 1px 0 rgba(255,255,255,0.45)`), shifting to `#36a682` on hover/active (`5.21:1`); `10px 16px` padding. Never place `#ffffff` text on `#45b592`.
- **Ghost:** Extruded `#fbfdfc` porcelain background with `#0f211d` ink, `1px solid #d8e4df` border, and `shadow-card`, shifting to `#f6faf8` on hover and `shadow-inset` on active press.
- **Danger:** Soft `#be123c` ink on `#fff1f2` wash with `#fecdd3` border.

### Cards & Containers
- **Corner Style:** `18px` (`{rounded.xl}`) on console cards and panels; `14px` (`{rounded.card}`) on landing cards.
- **Background:** Extruded porcelain (`#fbfdfc` / `#ffffff`) over mint-pearl canvas (`#f2f7f5`), bordered by `1px solid #d8e4df` (`#bfd1ca` on hover).
- **Shadow Strategy:** Soft neumorphic `shadow-card` extrusion on panels and stat cards; recessed `shadow-inset` on `MiniStat` and metric trays.

### Inputs & Fields
- **Style:** Recessed `#e8f0ed` well (`shadow-inset`) or crisp `#fbfdfc` select (`shadow-card`), `1px solid #d8e4df` border, `#0f211d` text, `10px` (`{rounded.md}`) radius.
- **Focus:** Smooth lift to `#fbfdfc` with `#187a5b` border highlight and soft SeaGreen focus ring.

### Drawers, Toasts & Code Blocks
- **Drawer:** Extruded `#fbfdfc` panel with `#f6faf8` header bar, `border-l` hairline, `shadow-pop`, `--ease-drawer` (`cubic-bezier(0.32, 0.72, 0, 1)`) transition, light scrollbar, and `Escape` dismissal.
- **Toast:** Centered floating `#fbfdfc` card with `#bfd1ca` edge, `shadow-pop`, `scale(0.95)` `--ease-out` entrance, and semantic icon (`#156d49`, `#be123c`, or `#187a5b`).
- **Code Block:** Recessed `#e8f0ed` inset code well (`shadow-inset`) with `#f6faf8` header bar, `#0f211d` monospace text, and tactile copy toggle.

### Badges & Risk Indicators
- **Risk Pill:** Full capsule (`9999px`) with `whitespace-nowrap`, soft semantic wash (`#e4f8f0`, `#fffbeb`, `#fff7ed`, `#fff1f2`), matching border, semantic label (`Low`, `Medium`, `High`, `Critical`), and tabular score.
- **Severity Badge:** Crisp `4px` badge (`whitespace-nowrap`) on recessed `#e8f0ed` surface (`shadow-inset`) with semantic severity label and `#2d4640` CVSS numeral.

## Do's and Don'ts

### Do:
- **Do** reference `--dn-*` CSS variables and custom easing curves (`--ease-out`, `--ease-drawer`) via Tailwind utilities and `index.css`.
- **Do** apply `whitespace-nowrap shrink-0` to every CVE code, risk pill, and severity badge so identifiers never break across hyphens.
- **Do** pair `#06281e` dark spruce `on-primary` ink with `#45b592` (`6.22:1`) and `#36a682` (`5.21:1`) fills, and `#ffffff` only with verified deep fills (`#156d49`, `#be123c`, `#187a5b`).
- **Do** gate hover transforms under `@media (hover: hover) and (pointer: fine)` and disable transform motion under `@media (prefers-reduced-motion: reduce)`.

### Don't:
- **Don't** start entering animations from `scale(0)` (always `scale(0.95)` + `opacity: 0`) or animate keyboard-triggered `CommandPalette` openings.
- **Don't** place `#ffffff` text on `#45b592` / `#36a682` / `#76dec0` or light pearl/mint surfaces.
- **Don't** place decorative eyebrow kickers, pulsing dots, or one-sided accent stripes (`border-l-4`) onto cards or headings.
- **Don't** use `transition: all`, em dashes in generated UI copy, or murky dark neumorphic shadows.
