# 16 / Performance, capacity and resource budgets

Scale locally: increase supported device/flow counts within a single machine's measured limits rather than design for centralized traffic. Initial scope is one active workspace, one monitored endpoint, approved inventory, offline imports. Optional LAN helper and large enterprise graphs require separate evidence. Targets below are **proposed engineering budgets, not measured performance or promises**. Confirm reference hardware and revise from actual baseline; never falsify metrics to meet targets.

## Reference profiles

- Baseline candidate: macOS Apple Silicon, 8 GiB RAM, SSD, CPU inference, no optional LLM. Record exact chip/OS/storage, power mode and background workload.
- Secondary candidate: Windows x64 laptop, 16 GiB RAM, SSD, CPU-only; record hardware and driver/webview. Linux profile when supported.
- Fixture A: 1 local monitored endpoint, 100 inventory assets, 500 edges, 10 metadata events/s sustained for 30 min.
- Fixture B: 1,000 inventory assets, 5,000 graph edges, 100 events/s synthetic bounded ingestion for 30 min (not real LAN capture claim).
- Fixture C: authorized 100 MiB import ceiling, malformed/empty/oversized cases, burst of 1,000 events/s for 10 s to exercise overload behavior.

| Metric | Initial target on baseline A (unless specified) | Evidence |
|---|---|---|
| Native shell visible | <= 3 s cold start | p50/p95 from 20 launches |
| Engine ready | <= 15 s warm, <= 30 s cold, excluding displayed first migration | actual native lifecycle timestamps |
| Idle CPU | <= 2% of one logical core average over 5 min | OS sampler, collector paused |
| Typical monitoring CPU | <= 20% of one logical core average over 30 min | capture source and workload documented |
| Memory | <= 600 MiB idle without loaded ML; <= 1.5 GiB total working set with baseline ML | whole process tree; report RSS/working set method |
| Ingest durable ACK | p95 <= 1.5 s at fixture A | commit timestamp, queue depth |
| UI data freshness | p95 <= 3 s when healthy | event observation to renderer, excluding offline spool |
| Basic query | p95 <= 300 ms at A, page <= 200 | warm/cold separate |
| Graph rebuild | <= 3 s at A; <= 20 s at B or cancellable degraded result | topology size, path caps, runtime |
| Forecast | p95 <= 3 s per supported window after warmup; no claim if not measured | model/version/horizon/features, CPU only |
| Graceful quit | <= 10 s under normal load | durable ACK and process cleanup |
| Default workspace | 2 GiB quota + explicit artifact/backup sizes | 7/30/90 day retention projection |

Initial package target <= 1 GiB compressed, report real PyTorch dependency size; do not sacrifice correctness or strip required libraries just to meet size. Optional LLM excluded from default budget; require separate resource profile and explicit install. Battery: compare paused vs active on matched 30-min sessions, report power draw/CPU and limitations; set threshold after baseline rather than invent battery life.

## Optimization sequence

Profile first: process tree, native capture cost, Python feature extraction, graph enumeration, DB queries, UI render, ML warmup. Preserve bounded Yen path caps and add time budgets/cancellation. Batch writes, use indexed aggregates, limit chart updates, split React components, coalesce graph updates, set Torch/BLAS thread caps, lazily load model. Use streaming parsers with bounded temporary storage. Only adopt DuckDB, ONNX or Rust hot-path rewrite when profiler and parity tests justify. Hardware acceleration optional and validated; no required GPU. Overload mode degrades heavy analytics or pauses input with visible gaps, not silent loss.

## Measurement protocol

Use scripted local fixtures (not unauthorized traffic), fixed seeds, versioned manifests and reference OS builds. Separate cold/warm runs; report sample counts, p50/p95/max, CPU normalization, memory units, duration, disk growth, dropped events, cancellation and coverage. Run baseline before and after change with same data and hardware; save redacted results in status evidence. For fixture B/C report measured capacity and graceful degradation, not guaranteed targets. External beta gate requires stable offline A, no unbounded growth, clean shutdown/recovery and an agreed validated capacity statement.
