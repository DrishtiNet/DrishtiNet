"""
[INPUT]: Reads scoped inventory, directed connections, and saved upload forecasts from a leased SQLite snapshot.
[OUTPUT]: Provides render_workspace_report for a standalone, redacted HTML report.
[POS]: Summarizes workspace evidence for desktop export without running inference.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import sqlite3
from datetime import datetime, timezone
from html import escape

from app.schemas.forecast import ForecastModelContractV1

_WORKSPACE_COUNTS = """
    WITH scoped_assets AS (
        SELECT id, status FROM main.assets WHERE org_id = :org_id
    ), scoped_links AS (
        SELECT DISTINCT c.from_asset_id, c.to_asset_id
        FROM main.connections c
        JOIN scoped_assets source ON source.id = c.from_asset_id
        JOIN scoped_assets target ON target.id = c.to_asset_id
        WHERE c.org_id = :org_id
    ), connected AS (
        SELECT from_asset_id FROM scoped_links
        UNION SELECT to_asset_id FROM scoped_links
    )
    SELECT (SELECT COUNT(*) FROM scoped_assets),
           (SELECT COUNT(*) FROM scoped_assets WHERE status = 'online'),
           (SELECT COUNT(*) FROM connected),
           (SELECT COUNT(*) FROM scoped_links)
"""

_LATEST_UPLOAD = """
    SELECT CASE WHEN length(created_at) BETWEEN 19 AND 35
                THEN strftime('%Y-%m-%d %H:%M:%SZ', created_at) END,
           status = 'completed',
           CASE WHEN risk_score BETWEEN 0 AND 1 THEN risk_score END,
           CASE lower(risk_level)
               WHEN 'low' THEN 'Low'
               WHEN 'medium' THEN 'Medium'
               WHEN 'high' THEN 'High'
               WHEN 'critical' THEN 'Critical'
           END,
           CASE WHEN length(result_json) <= 262144 THEN result_json END
    FROM main.forecast_jobs
    WHERE org_id = :org_id AND scenario IN ('imported_capture', 'custom_upload', 'upload')
    ORDER BY julianday(created_at) DESC, created_at DESC, id DESC
    LIMIT 1
"""


def _forecast_provenance(result_json: str | None) -> str:
    if result_json is None:
        return "<p>Model version is unavailable.</p>"
    try:
        stored = json.loads(result_json)
        if not isinstance(stored, dict):
            raise ValueError
        contract = ForecastModelContractV1.model_validate(stored.get("model_contract"))
    except (TypeError, ValueError, RecursionError):
        return "<p>Model version is unavailable.</p>"

    topology = (
        "Stored topology has an unverified model input contract."
        if contract.graph_reason == "unverified_topology_contract"
        else "Stored topology was unavailable for this result."
    )
    return f"""<p>Experimental temporal model. {topology} Evidence is insufficient for operational forecasting.</p>
        <dl>
          <dt>Model ID</dt><dd>{escape(contract.model_id)}</dd>
          <dt>Feature revision</dt><dd>{escape(contract.feature_schema)}</dd>
          <dt>Checkpoint SHA-256</dt><dd>{escape(contract.artifact_sha256)}</dd>
        </dl>
    """


def _forecast_summary(connection: sqlite3.Connection, org_id: str) -> str:
    row = connection.execute(_LATEST_UPLOAD, {"org_id": org_id}).fetchone()
    if row is None:
        return "<p>No saved forecast from an imported capture is available for this workspace.</p>"

    created_at, completed, score, band, result_json = row
    saved = f"<p>Saved capture forecast. Recorded time {escape(created_at or 'Unavailable')}.</p>"
    limitations = "<p>Forecast step duration is unverified.</p>" + _forecast_provenance(result_json)
    if not completed:
        return saved + "<p>The saved forecast is incomplete.</p>" + limitations

    score_text = "Unavailable" if score is None else f"{score:.4f}"
    coverage = ""
    if None in (created_at, score, band):
        coverage = "<p>The saved forecast is missing summary fields.</p>"
    return f"""{saved}
        <dl>
          <dt>Uncalibrated risk score (0–1)</dt><dd>{escape(score_text)}</dd>
          <dt>Saved risk band</dt><dd>{escape(band or "Unavailable")}</dd>
        </dl>
        {coverage}
        <p>The risk score and band are model estimates. Breach probability is unavailable.</p>
        {limitations}
    """


def render_workspace_report(connection: sqlite3.Connection, org_id: str) -> str:
    """Render a fixed-size summary from the caller's read-only snapshot."""
    asset_count, online_count, connected_count, link_count = connection.execute(
        _WORKSPACE_COUNTS, {"org_id": org_id}
    ).fetchone()
    schema_revision, = connection.execute("PRAGMA main.user_version").fetchone()
    generated_at = datetime.now(timezone.utc).isoformat(sep=" ", timespec="seconds")

    node_count = connected_count if link_count else online_count
    inventory_note = "" if asset_count else "<p>No assets are stored in this workspace.</p>"
    if not node_count:
        topology_note = "<p>No stored topology is available.</p>"
    elif not link_count:
        topology_note = "<p>The topology counts online assets. The workspace has no stored directed connections.</p>"
    elif node_count < asset_count:
        topology_note = "<p>Some inventory assets have no stored connections in this workspace.</p>"
    else:
        topology_note = "<p>Every inventory asset appears in a stored connection.</p>"

    forecast = _forecast_summary(connection, org_id)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DrishtiNet Workspace Report</title>
  <style>
    body {{ margin: 2rem auto; max-width: 44rem; padding: 0 1rem; font: 1rem/1.5 system-ui, sans-serif; color: #18232f; background: #fff; }}
    section {{ border-top: 1px solid #c8d0d9; margin-top: 1.5rem; }}
    dt {{ font-weight: 600; }}
    dd {{ margin: 0 0 0.5rem; }}
  </style>
</head>
<body>
  <main>
    <h1>DrishtiNet Workspace Report</h1>
    <p>Generated from the local workspace at {escape(generated_at)}.
    Workspace schema revision {escape(str(schema_revision) if schema_revision else "unavailable")}.</p>
    <section>
      <h2>Inventory</h2>
      <dl><dt>Stored assets</dt><dd>{escape(str(asset_count))}</dd></dl>
      {inventory_note}
    </section>
    <section>
      <h2>Stored topology</h2>
      <dl>
        <dt>Nodes</dt><dd>{escape(str(node_count))}</dd>
        <dt>Distinct directed connections</dt><dd>{escape(str(link_count))}</dd>
      </dl>
      {topology_note}
      <p>Live network coverage and the observation cutoff are unavailable.</p>
    </section>
    <section>
      <h2>Latest saved forecast</h2>
      {forecast}
    </section>
    <section>
      <h2>Redaction</h2>
      <p>This export omits paths, filenames, hostnames, addresses, credentials, and raw records.</p>
    </section>
  </main>
</body>
</html>
"""
