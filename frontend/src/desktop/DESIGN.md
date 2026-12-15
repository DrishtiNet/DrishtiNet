# DrishtiNet desktop design system

The workstation serves analysts who switch between monitoring, investigation and evidence review. The workspace keeps controls close to their inputs and separates native approvals from ordinary navigation. A screen should show what was measured, what is unavailable and which scope supplied each result.

## Appearance

Use neutral slate surfaces in light mode and graphite surfaces in dark mode. Clear mint identifies the selected route and approved primary actions. Reserve blue for information, amber for incomplete coverage or attention, and red for native error or denial states. Pair every semantic color with a label. Preserve exact native and stored classifications.

`workspace.css` owns desktop overrides of the shared semantic RGB tokens. The canvas, sidebar, content surface and inset form distinguish persistent navigation, primary work and nested detail. Flat borders establish the layout. Elevation is reserved for a dialog that temporarily requires focus.

Use the bundled sans stack for application text and the existing mono stack for paths, digests, and exact counters. Use tabular numerals where values align. A view title uses a restrained size, section headings use weight, and table metadata uses the subordinate text token. Use a 4 px spacing unit with 8 to 16 px gaps inside dense sections and 16 to 28 px between sections.

## Layout and interaction

- A labeled sidebar separates Operations, Analysis and Workspace. The narrow rail retains the same routes. Compact windows use one disclosure and the same keyboard focus and escape behavior.
- The toolbar groups the workspace identity, view search, native monitoring and notification shortcuts, and runtime readiness. The command palette indexes authorized renderer routes. Navigation invokes the normal scoped view behavior.
- A list/detail screen shows a bounded list with identity and summary state, followed by a selected evidence inspector. At narrow widths, stack the detail after the list and move focus intentionally. A table can scroll within its labeled region when exact columns no longer fit.
- Use the shared Button, Select, Panel and state primitives. Prefer unadorned toolbar controls and border-separated data rows to nested cards. Menu, tab and disclosure state require an accessible name, an explicit selected/expanded state, visible focus, and a keyboard route in and out.
- Permission, empty, partial, stale, unavailable and error states remain distinct. Show the exact fact supported by the current generation. Save, replay, consent, cancellation and export retain their individual native or workspace contracts.
- Keep transitions short and limited to state changes. Reduced motion suppresses nonessential movement. The palette opens without an entrance delay.

## Graphs and evidence

Label stored and observed sources where they are selected. Preserve source time, cutoff, scope, coverage and uncertainty in nearby metadata. Directional links need a consistent arrow and an accessible list representation. Inference and counterfactual simulation use explicit labels and retain their separate snapshots. A gap in the observations stays a gap in any chart.

[PROTOCOL]: Update this header on change, then check AGENTS.md
