# 14 | Premium native experience and public website hardening

**IDs:** U01–U06. **Depends on:** available completed feature slices; may be implemented incrementally. Preserve the current brand and product website; no decorative redesign at the expense of working features.

## Execute

- **U01 Desktop navigation:** capability-aware native shell for Overview, Monitoring, Devices/Fleet, Capture Review, Topology/Evidence, Attack Paths, Vulnerabilities, Forecast, Twin, Copilot, Remediation, Reports, Recovery, Diagnostics and Settings as each feature is available. Avoid broken navigation, dummy buttons and fake security metrics.
- **U02 Professional UX:** use existing design primitives, restrained light/dark themes, neutral surfaces, precise typography, compact data density, semantic risk colors, accessible tables and high-quality technical graphs. Implement meaningful empty/loading/offline/permission/partial/error states, context actions, selection, keyboard shortcuts and useful search/resizable panes where justified. Inspect real rendered workflows at practical sizes.
- **U03 Accessibility and performance:** test keyboard/focus, contrast, reduced motion, screen reader semantics, resizing, long labels, graph/large-list behavior and cancellation. Optimize measured bottlenecks, not speculative animation infrastructure. Preserve functionality under low resources.
- **U04 Website:** preserve landing page, dot-matrix design, docs/search/downloads and footer. Verify mobile responsiveness, deep-link routing/static-host fallback, SEO metadata, canonical URL configuration, sitemap/robots, OG/favicon, font loading and canvas visibility/reduced motion. Do not invent domain names, endorsements or released features.
- **U05 Download and rights:** preserve empty-by-default reviewed installer inventory, exact candidate metadata, HTTPS and digest-bound approval. Never expose a link merely because an environment variable exists. Audit new artwork/font/dev tooling rights; keep private photos/metadata and build-only tooling out of public assets. Review `.gitignore` behavior for new legitimate files.
- **U06 Tests:** build both renderer and website, run appropriate regression/routing/installer-selection checks, inspect screenshots or browser fixtures where available, and verify actual UI clicks on native target separately. Record measured performance and unresolved visual/permission constraints.

## Acceptance

- Available workflows are functional and discoverable; unqualified or unsupported features are truthfully labeled.
- Premium, consistent, accessible native UI with real evidence and meaningful failure states; no mock dashboards presented as working product.
- Website deploys independently as static assets, with truthful docs and secure approved downloads; no private assets or secrets in outputs.
- Rendered UI evidence, accessibility and native click-through limitations documented.

**Handoff:** 15_WINDOWS_PARITY.md. Do not endlessly polish visual details while functional requirements are unfinished.
