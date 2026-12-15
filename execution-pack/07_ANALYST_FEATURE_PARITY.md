# 07 | Native analyst feature parity and capture workflows

**IDs:** A01–A06. **Depends on:** 02; use evidence contracts from 03–06 as available. Read the live parity matrix, the legacy routes and actual renderer. Do not merely copy browser screens or make the native product depend on the legacy login/server.

## Execute

- **A01 Audit parity:** map each useful legacy operation to an existing or missing native workflow and scoped typed contract. Prioritize missing read-only asset details, vulnerability detail, ranked attack paths, blast radius, configuration analysis and report workflows. Preserve legacy compatibility. Mark platform gaps explicitly.
- **A02 Capture review:** preserve bounded Ethernet PCAP/PCAPNG and CSV review (baseline 32 MiB, 250,000 packets, 256 directional flows and 5,120 CSV rows where applicable). Add only justified formats, pagination or richer bounded summaries with parser/resource tests. Distinguish transient flow details from saved aggregate history. Save additional metadata only under explicit user authorization, with provenance, retention and compatible recovery.
- **A03 Analyst views:** implement scoped stored-evidence reads and functional detail navigation, filters, search, report generation and redacted export. Make stale, unavailable, partial and empty states explicit. Use the actual graph/forecast contracts; do not fabricate risk scores or claim imported captures are live telemetry.
- **A04 URL Trust and configuration:** reuse existing local-only analysis where supported; optional online reputation or notifications require a separately reviewed destination, user authorization and strict outbound policy. No arbitrary URL fetch bridge or uncontrolled scanning; reject private/internal destinations for external lookups as appropriate.
- **A05 Workflow integrity:** test native picker grants, cancellation, malformed imports, input/output boundaries, data scope, stale engine results, export redaction and offline behavior. Verify report content against selected real evidence.
- **A06 Parity closure:** reconcile every applicable legacy row in `docs/FEATURE_PARITY_MATRIX.md` with acceptance evidence, dependencies and remaining native gaps. For work dependent on 08–13, link the exact requirement instead of duplicating implementation.

## Acceptance

- Native analyst workflows provide actual useful scoped operations, without mandatory legacy infrastructure or synthetic data.
- Supported capture/CSV imports, history and exports are bounded, recoverable and truthful; unsupported formats fail clearly.
- Local-only workflows function without AI or external network traffic. Online workflows are optional and explicitly authorized.
- Every applicable legacy feature has a mapped native implementation/remaining ticket and exact verification evidence.

**Handoff:** 08_GRAPH_CONDITIONED_ML.md. Continue other independent work if required capture or live-device evidence remains unqualified.
