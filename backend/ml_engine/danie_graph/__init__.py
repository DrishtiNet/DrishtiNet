"""
[INPUT]: Imports the DANIE graph, novelty, persistence, and fusion contracts.
[OUTPUT]: Exports the pure functions used by mechanics tests and later callers.
[POS]: Package entry for DN-G01 through DN-G04. It does not load the temporal forecast model.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from .causal import (
    MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES,
    CausalGraph,
    NodeRef,
    RelationEvent,
    build_causal_graph,
)
from .fusion import (
    MIN_COHORT,
    CalibrationManifest,
    FusionResult,
    ProfileError,
    calibration_manifest,
    fuse_components,
)
from .novelty import (
    MAX_VOCABULARY,
    OTHER_CATEGORY,
    CategoryEvent,
    NoveltyResult,
    NoveltyWindow,
    freeze_vocabulary,
    score_novelty,
)
from .prediction import (
    SCALE_FLOOR,
    Z_CAP,
    BehaviourWindow,
    PersistenceReplay,
    predict_next,
    replay_persistence,
)

__all__ = [
    "MAX_GRAPH_EDGES",
    "MAX_GRAPH_NODES",
    "MAX_VOCABULARY",
    "MIN_COHORT",
    "OTHER_CATEGORY",
    "SCALE_FLOOR",
    "Z_CAP",
    "BehaviourWindow",
    "CalibrationManifest",
    "CategoryEvent",
    "CausalGraph",
    "FusionResult",
    "NodeRef",
    "NoveltyResult",
    "NoveltyWindow",
    "PersistenceReplay",
    "ProfileError",
    "RelationEvent",
    "build_causal_graph",
    "calibration_manifest",
    "freeze_vocabulary",
    "fuse_components",
    "predict_next",
    "replay_persistence",
    "score_novelty",
]
