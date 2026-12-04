"""Application settings loaded from environment variables / .env."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class GatewaySettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gateway_host: str = "0.0.0.0"
    gateway_port: int = 8000
    gateway_log_level: str = "INFO"

    upstream_base_url: str = "https://api.deepseek.com/v1"
    upstream_api_key: str = ""
    upstream_timeout_seconds: float = 60.0

    rules_file_path: str = "config/rules.yaml"
    rules_reload_interval_seconds: float = 3.0
    enable_injection_detector: bool = True
    enable_semantic_detection: bool = False
    embedding_model_name: str = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
    embedding_backend_type: str = "sentence_transformers"  # "sentence_transformers" | "onnx"
    onnx_model_path: str = ""
    onnx_tokenizer_path: str = ""

    enable_stage4_judge: bool = False
    judge_backend_type: str = "openai"  # "openai" | "local_classifier"
    judge_base_url: str = ""
    judge_api_key: str = ""
    judge_model: str = "deepseek-chat"
    local_classifier_model_name: str = "protectai/deberta-v3-base-prompt-injection-v2"
    local_classifier_threshold: float = 0.50
    judge_gray_zone_low: float = 0.45
    judge_gray_zone_high: float = 0.65
    judge_timeout_seconds: float = 3.0
    judge_min_confidence: float = 0.70
    judge_fail_closed: bool = False

    enable_pii_masking: bool = True
    enable_tool_guard: bool = True
    enable_session_guard: bool = True
    enable_rag_sanitizer: bool = True
    session_tracking_mode: str = "hybrid"  # "hybrid" | "header_only"
    session_ttl_seconds: int = 900
    rag_indirect_mode: str = "block"
    enable_rag_spotlighting: bool = False
    enable_presidio: bool = False
    pii_stream_window_chunks: int = 4
    pii_presidio_entities: str = "PERSON,ORGANIZATION"
    pii_presidio_score_threshold: float = 0.65

    # v3.x runtime security switches (enabled by default in v3.1+; toggleable for ablation)
    enable_dynamic_threshold: bool = True
    enable_adaptive_risk: bool = True
    enable_taint_tracker: bool = True
    enable_intent_aligner: bool = True
    enable_distilled_rules: bool = True
    distilled_rules_file_path: str = "config/rules_distilled.yaml"

    enable_rate_limit: bool = True
    rate_limit_window_seconds: float = 60.0
    default_rate_limit_qpm: int = 60
    default_max_input_chars: int = 12000
    max_request_body_bytes: int = 2_097_152
    trust_proxy_headers: bool = False
    enable_audit_log: bool = True
    audit_db_path: str = "data/audit.db"
    audit_max_rows: int = 50_000
    gateway_api_keys: str = ""
    admin_api_key: str = ""
    allow_unauthenticated_admin: bool = False


settings = GatewaySettings()
