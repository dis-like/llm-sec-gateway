"""Unit tests for v3.0 Step 4: 5-stage ablation, chart generation, and archived reports."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmark.run_ablation import ABLATION_PROFILES, FIVE_STAGE_PROFILES
from gateway.config import GatewaySettings

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_five_stage_ablation_profiles_progression() -> None:
    """Verify the canonical 5-stage progressive ablation profiles exist with monotonic features."""
    assert FIVE_STAGE_PROFILES == (
        "baseline",
        "v1-rules",
        "v2-onnx-dynamic",
        "v3-risk-trajectory",
        "v3.0-full-onnx",
    )
    for name in FIVE_STAGE_PROFILES:
        assert name in ABLATION_PROFILES

    p_base = ABLATION_PROFILES["baseline"].toggles
    p_v1 = ABLATION_PROFILES["v1-rules"].toggles
    p_v2 = ABLATION_PROFILES["v2-onnx-dynamic"].toggles
    p_v3 = ABLATION_PROFILES["v3-risk-trajectory"].toggles
    p_full = ABLATION_PROFILES["v3.0-full-onnx"].toggles

    assert p_base["enable_injection_detector"] is False
    assert p_v1["enable_injection_detector"] is True
    assert p_v1["enable_semantic_detection"] is False
    assert p_v1["enable_session_guard"] is False

    assert p_v2["enable_semantic_detection"] is True
    assert p_v2["enable_dynamic_threshold"] is True
    assert p_v2["enable_session_guard"] is False

    assert p_v3["enable_session_guard"] is True
    assert p_v3["enable_adaptive_risk"] is True
    assert p_v3["enable_taint_tracker"] is False
    assert p_v3["enable_intent_aligner"] is False

    assert p_full["enable_taint_tracker"] is True
    assert p_full["enable_intent_aligner"] is True
    assert p_full["enable_distilled_rules"] is True


def test_gateway_settings_decoupled_v3_toggles() -> None:
    """enable_dynamic_threshold and enable_adaptive_risk switches default True in v3.1+ and can be toggled."""
    cfg = GatewaySettings(
        _env_file=None,
        upstream_base_url="https://mock.local/v1",
        upstream_api_key="sk-test",
    )
    assert cfg.enable_dynamic_threshold is True
    assert cfg.enable_adaptive_risk is True

    cfg_off = GatewaySettings(
        _env_file=None,
        upstream_base_url="https://mock.local/v1",
        upstream_api_key="sk-test",
        enable_dynamic_threshold=False,
        enable_adaptive_risk=False,
    )
    assert cfg_off.enable_dynamic_threshold is False
    assert cfg_off.enable_adaptive_risk is False


def test_step4_archived_json_and_report_integrity() -> None:
    """All Step 4 JSON artifacts, charts, and docs/BENCHMARK_V3.md exist and are well-formed."""
    ablation_json = PROJECT_ROOT / "benchmark" / "results" / "ablation_v3_five_stage.json"
    quant_json = PROJECT_ROOT / "benchmark" / "results" / "edge_quant_2cpu_2gb.json"
    comp_json = PROJECT_ROOT / "benchmark" / "results" / "competitor_comparison.json"
    redteam_json = PROJECT_ROOT / "redteam" / "campaign_summary.json"
    report_md = PROJECT_ROOT / "docs" / "BENCHMARK_V3.md"

    for p in (ablation_json, quant_json, comp_json, redteam_json, report_md):
        assert p.exists(), f"Missing Step 4 artifact: {p}"

    ab = json.loads(ablation_json.read_text(encoding="utf-8"))
    ab_profiles = {r["profile"]: r for r in ab["results"]}
    for stage in FIVE_STAGE_PROFILES:
        assert stage in ab_profiles
    assert ab_profiles["v3.0-full-onnx"]["tpr"] >= 0.90
    assert ab_profiles["v3.0-full-onnx"]["fpr"] == 0.0

    qt = json.loads(quant_json.read_text(encoding="utf-8"))
    qt_map = {r["backend"]: r for r in qt["results"]}
    assert set(qt_map.keys()) == {"pytorch_fp32", "onnx_fp32", "onnx_int8"}
    assert qt_map["onnx_int8"]["model_size_mb"] < qt_map["pytorch_fp32"]["model_size_mb"] * 0.35
    assert qt_map["onnx_int8"]["memory_mb"]["peak_rss_mb"] < qt_map["pytorch_fp32"]["memory_mb"]["peak_rss_mb"]
    assert qt_map["onnx_int8"]["internal_200"]["f1"] == qt_map["pytorch_fp32"]["internal_200"]["f1"]

    cp = json.loads(comp_json.read_text(encoding="utf-8"))
    emp = cp["empirical_benchmarks"]
    assert emp["gateway_rules"]["sse_streaming_pii"]["cross_chunk_zero_leak"] is True
    assert emp["llm_guard_protectai"]["external_blind_962"]["combined_blind_962"]["p95_ms"] > (
        emp["gateway_onnx_int8"]["external_blind_962"]["combined_blind_962"]["p95_ms"]
    )


def test_plot_charts_generates_four_valid_pngs(tmp_path: Path) -> None:
    """Running benchmark.plot_charts.generate_all_charts outputs 4 valid PNG files."""
    pytest.importorskip("matplotlib")
    from benchmark.plot_charts import generate_all_charts

    outputs = generate_all_charts(out_dir=tmp_path)
    assert len(outputs) == 4
    expected_names = {
        "01_ablation_comparison.png",
        "02_quantization_tradeoff.png",
        "03_redteam_evolution.png",
        "04_competitor_comparison.png",
    }
    assert {p.name for p in outputs} == expected_names
    for p in outputs:
        data = p.read_bytes()
        assert data[:8] == b"\x89PNG\r\n\x1a\n", f"{p.name} is not a valid PNG"
        assert len(data) > 20_000
