/**
 * [INPUT]: depends on shared forecast contracts from ../../api/types
 * [OUTPUT]: re-exports forecast results, provenance, steps, attribution, and ATT&CK types
 * [POS]: typed API boundary for the forecast feature
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
export type {
  ForecastAttribution,
  ForecastModelContractV1,
  ForecastResult,
  ForecastScenario,
  ForecastStep,
  MitreKillChainItem,
  MitreTechnique,
} from "../../api/types";
