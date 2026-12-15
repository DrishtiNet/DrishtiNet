/**
 * [INPUT]: depends on react-router-dom, lucide-react, AssetDetailPanel
 * [OUTPUT]: exports AssetDetailPage wrapper for /app/assets/:id route
 * [POS]: standalone detail route page for inspecting an inventoried asset
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { ArrowLeft } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { AssetDetailPanel } from "./AssetDetailPanel";

export function AssetDetailPage() {
  const { id } = useParams<{ id: string }>();
  return (
    <div className="mx-auto max-w-2xl p-6">
      <Link
        to="/app/assets"
        className="mb-4 inline-flex items-center gap-1.5 text-small text-ink-secondary transition-colors hover:text-ink-primary"
      >
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> All assets
      </Link>
      {id && <AssetDetailPanel assetId={id} showViewOnMap />}
    </div>
  );
}
