# Forecast CSV fixtures

| Files | Use |
| --- | --- |
| `benign_traffic.csv` | Input for the isolated API baseline and the bundled desktop CPU forecast smoke test. |
| `cicids2017_sample.csv`, `cicids2018_sample.csv`, `darpa_sample.csv`, `lanl_sample.csv`, `unsw_nb15_sample.csv` | Named preview inputs selected by the [legacy forecast API](../app/api/forecast.py). |
| `cicids_sample.csv`, `ciciot2023_sample.csv`, `ctu13_sample.csv`, `unsw_sample.csv` | Additional checked-in flow samples. |
| `edge_cases/empty.csv`, `edge_cases/single_flow.csv`, `edge_cases/malformed.csv` | Small inputs for empty, single-flow and malformed cases. |

The [desktop packaging recipe](../../packaging/engine/drishtinet_engine.spec) bundles the benign fixture with the pinned checkpoint. Use the [offline evaluation protocol](../../docs/L15_OFFLINE_EVALUATION.md) for performance claims on independent data.
