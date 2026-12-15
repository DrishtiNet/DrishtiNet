"""
[INPUT]: Uses Pydantic and the world model's forecast field contract.
[OUTPUT]: Provides the prediction, versioned model provenance, and forecast response schemas.
[POS]: Shares validation between legacy routes and the desktop preview.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    FiniteFloat,
    PositiveInt,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
)


class MatchedAsset(BaseModel):
    id: str
    name: str
    ip: str | None
    criticality: int
    risk_score: float


class MatchedPath(BaseModel):
    path_id: str
    entry_label: str
    target_asset_id: str
    target_name: str
    path_risk: FiniteFloat
    impact_usd: FiniteFloat | None


ModelScore = Annotated[float, Field(ge=0, le=1)]


class ForecastTechnique(BaseModel):
    technique_id: str
    technique_name: str
    tactic_id: str
    tactic: str
    risk_level: str
    url: str


class ForecastStep(BaseModel):
    step: PositiveInt
    predicted_class: str
    probability: ModelScore = Field(description="Legacy rollout confidence after horizon decay.")
    threat_score: ModelScore = Field(description="Uncalibrated non-normal model score.")
    prediction_confidence: ModelScore
    confidence_raw: ModelScore
    latent_vector: list[FiniteFloat]
    mitre: ForecastTechnique | None


class AttributionFeature(BaseModel):
    feature: str
    contribution: ModelScore


class ForecastAttribution(BaseModel):
    method: Literal["gradient_saliency"]
    status: Literal["available", "unavailable"]
    features: list[AttributionFeature]
    step: Literal[1]


class ForecastModelContractV1(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    schema_version: Literal[1]
    model_id: Literal["drishtinet-baseline-cpu"]
    artifact_sha256: Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")]
    feature_schema: Literal["drishtinet-temporal-v1"]
    graph_schema: None
    graph_mode: Literal["temporal_only"]
    graph_reason: Literal["no_topology", "unverified_topology_contract"]
    score_semantics: Literal["uncalibrated_score"]

    @field_validator("schema_version", mode="before")
    @classmethod
    def _validate_schema_version(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("schema_version must be an integer")
        return value


class ForecastInputCoverage(BaseModel):
    observed_flows: PositiveInt
    flow_windows: PositiveInt


class ForecastPrediction(BaseModel):
    risk_score: ModelScore = Field(description="Uncalibrated non-normal model score.")
    threat_probability: None
    prediction_confidence: ModelScore
    calibration_status: Literal["uncalibrated"]
    graph_coverage: Literal["unavailable"]
    risk_level: str
    predicted_tactic: str
    rollout_steps: Annotated[list[ForecastStep], Field(min_length=1)]
    attribution: ForecastAttribution
    affected_hosts: list[str]
    mitre_techniques: list[str]
    model_contract: ForecastModelContractV1 | None = None
    input_coverage: ForecastInputCoverage | None = None
    evidence_status: Literal["insufficient_evidence"] | None = None


class ForecastResponse(ForecastPrediction):
    job_id: str | None = None
    status: Literal["completed"] = "completed"
    recommended_action: Literal["NONE"] = "NONE"
    matched_assets: list[MatchedAsset] = Field(default_factory=list)
    matched_paths: list[MatchedPath] = Field(default_factory=list)
    unresolved_hosts: list[str] = Field(default_factory=list)
    graph_exposure_usd: float | None = Field(
        default=None, description="Stored graph impact summed after deduplicating targets."
    )
    recalculated_exposure_usd: float = Field(
        default=0.0, description="Legacy alias for graph_exposure_usd, with zero for unavailable."
    )
    remediation_action_id: None = None

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler):
        result = handler(self)
        for field in ("model_contract", "input_coverage", "evidence_status"):
            if getattr(self, field) is None:
                result.pop(field, None)
        return result
