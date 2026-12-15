/**
 * [INPUT]: Uses the ready macOS engine generation and the native active workspace selection.
 * [OUTPUT]: Renders Evidence and enables package review only for the current primary workspace.
 * [POS]: Connects stored evidence and counterfactual readers without exposing review in a recovered workspace.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useState } from "react";
import { CounterfactualPanel } from "./CounterfactualPanel";
import { cancelCounterfactual, previewCounterfactual, readAssetDetail, readEvidenceGraph } from "./desktopClient";
import { EvidenceGraphPanel } from "./EvidenceGraphPanel";
import { readRecoverySelection } from "./recovery/recoveryClient";

export function ScopedEvidenceView({ generation }: { generation: number }) {
  const [primaryGeneration, setPrimaryGeneration] = useState<number | null>(null);
  useEffect(() => {
    let current = true;
    void readRecoverySelection().then((selection) => {
      if (!current) return;
      if (selection?.active_recovery_id === null && selection.active_paired_recovery_id === null
        && selection.active_selection_invalid === false) {
        setPrimaryGeneration(generation);
      }
    }, () => {});
    return () => { current = false; };
  }, [generation]);

  return <EvidenceGraphPanel generation={generation} readSnapshot={readEvidenceGraph} readAssetDetail={readAssetDetail}
    allowAssetPackageReview={primaryGeneration === generation}
    renderPreview={(graph) => <CounterfactualPanel generation={generation} graph={graph}
      preview={previewCounterfactual} cancel={cancelCounterfactual} />} />;
}
