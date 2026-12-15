/**
 * [INPUT]: depends on react-router-dom, lucide-react, PathDetailPanel
 * [OUTPUT]: exports PathDetailPage wrapper for /app/paths/:id route
 * [POS]: standalone detail route page for viewing a single ranked attack path
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { ArrowLeft } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { PathDetailPanel } from "./PathDetailPanel";

export function PathDetailPage() {
  const { id } = useParams<{ id: string }>();
  return (
    <div className="mx-auto max-w-2xl p-6">
      <Link
        to="/app/paths"
        className="mb-4 inline-flex items-center gap-1.5 text-small text-ink-secondary transition-colors hover:text-ink-primary"
      >
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> All paths
      </Link>
      {id && <PathDetailPanel pathId={id} />}
    </div>
  );
}
