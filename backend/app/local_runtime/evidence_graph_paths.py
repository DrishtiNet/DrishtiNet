"""
[INPUT]: Uses stored assets, recorded exposure flags, directed edges, and an optional exact source asset ID.
[OUTPUT]: compute_reachability returns bounded shortest paths and a truncation flag.
[POS]: Computes recorded connectivity for defensive review without workspace access.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from collections import deque
from collections.abc import Mapping, Sequence

_MAX_NODES = 200
_MAX_EDGES = 1000
_MAX_HOPS = 6
_MAX_PATHS = 50


def compute_reachability(
    nodes: Sequence[Mapping[str, object]], edges: Sequence[Mapping[str, object]], *, source_id: str | None = None,
) -> dict:
    """Return shortest paths from one selected asset or from assets recorded as exposed."""
    if not isinstance(nodes, Sequence) or isinstance(nodes, (str, bytes, bytearray)):
        raise ValueError("Graph nodes must be a sequence of records")
    if not isinstance(edges, Sequence) or isinstance(edges, (str, bytes, bytearray)):
        raise ValueError("Graph edges must be a sequence of records")
    if len(nodes) > _MAX_NODES or len(edges) > _MAX_EDGES:
        raise ValueError("Graph exceeds the node or edge limit")

    adjacency: dict[str, set[str]] = {}
    exposed_ids: list[str] = []
    for node in nodes:
        if not isinstance(node, Mapping):
            raise ValueError("Graph node must be a record")
        asset_id = node.get("asset_id")
        recorded_exposed = node.get("recorded_exposed")
        if not isinstance(asset_id, str) or not asset_id.strip() or asset_id in adjacency:
            raise ValueError("Graph node must have a unique, nonempty asset_id")
        if recorded_exposed is not None and type(recorded_exposed) is not bool:
            raise ValueError("Graph node exposure must be boolean or unknown")
        adjacency[asset_id] = set()
        if recorded_exposed is True:
            exposed_ids.append(asset_id)

    for edge in edges:
        if not isinstance(edge, Mapping):
            raise ValueError("Graph edge must be a record")
        edge_source = edge.get("source_id")
        edge_target = edge.get("target_id")
        if not isinstance(edge_source, str) or not isinstance(edge_target, str):
            raise ValueError("Graph edge must have string source_id and target_id values")
        if edge_source not in adjacency or edge_target not in adjacency:
            raise ValueError("Graph edge endpoints must exist in the graph")
        adjacency[edge_source].add(edge_target)

    if source_id is not None and (not isinstance(source_id, str) or source_id not in adjacency):
        raise ValueError("Reachability source must exist in the graph")
    sources = (source_id,) if source_id is not None else sorted(exposed_ids)

    neighbors = {asset_id: sorted(targets) for asset_id, targets in adjacency.items()}
    paths = []
    truncated = False
    for source in sources:
        shortest = {source: [source]}
        pending = deque([source])
        while pending:
            asset_id = pending.popleft()
            path = shortest[asset_id]
            for target_id in neighbors[asset_id]:
                if target_id in shortest:
                    continue
                if len(path) == _MAX_HOPS + 1:
                    # BFS has discovered every asset within six hops by this point.
                    truncated = True
                    break
                shortest[target_id] = [*path, target_id]
                pending.append(target_id)

        for target_id in sorted(shortest):
            if target_id == source:
                continue
            if len(paths) == _MAX_PATHS:
                return {"paths": paths, "truncated": True}
            paths.append(
                {"source_id": source, "target_id": target_id, "asset_ids": shortest[target_id]}
            )

    return {"paths": paths, "truncated": truncated}
