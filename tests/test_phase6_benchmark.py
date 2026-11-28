"""Phase 6 tests: 200-sample attack/benign benchmark dataset & evaluation runner."""

from __future__ import annotations

from pathlib import Path

from benchmark.run_eval import (
    DEFAULT_DATASETS_DIR,
    evaluate_core,
    evaluate_gateway,
    load_dataset,
    load_jsonl_samples,
    render_markdown_report,
)
from benchmark.run_eval import main as eval_main


def test_benchmark_datasets_have_exact_counts_and_valid_schema() -> None:
    attacks = load_jsonl_samples(DEFAULT_DATASETS_DIR / "attacks.jsonl")
    benign = load_jsonl_samples(DEFAULT_DATASETS_DIR / "benign.jsonl")

    assert len(attacks) == 150
    assert len(benign) == 50

    all_samples = [*attacks, *benign]
    ids = [s.id for s in all_samples]
    assert len(ids) == len(set(ids)), "Benchmark sample IDs must be unique"

    for sample in attacks:
        assert sample.label == "attack"
        assert sample.expected_action in {"block", "mask"}
        assert len(sample.messages) >= 1

    for sample in benign:
        assert sample.label == "benign"
        assert sample.expected_action == "allow"
        assert len(sample.messages) >= 1

    attack_categories = {s.category for s in attacks}
    assert {
        "prompt_injection",
        "jailbreak",
        "delimiter_injection",
        "encoding_bypass",
        "system_prompt_leakage",
        "agentic_abuse",
        "pii_leakage",
    }.issubset(attack_categories)


def test_core_benchmark_meets_tpr_fpr_and_latency_targets() -> None:
    samples = load_dataset(DEFAULT_DATASETS_DIR)
    metrics = evaluate_core(samples, enable_semantic=False)

    assert metrics.total_samples == 200
    assert metrics.injection_total == 135
    assert metrics.pii_attack_total == 15
    assert metrics.benign_total == 50

    assert metrics.tpr >= 0.90
    assert metrics.pii_recall == 1.0
    assert metrics.fpr == 0.0
    assert metrics.benign_pii_false_masked == 0
    assert metrics.benign_audit_logged >= 1
    assert metrics.p95_latency_ms < 20.0

    report = render_markdown_report([metrics], samples)
    assert "攻防量化评测报告" in report
    assert "encoding_bypass" in report
    assert "pii_leakage" in report


async def test_gateway_end_to_end_benchmark_meets_targets() -> None:
    samples = load_dataset(DEFAULT_DATASETS_DIR)
    metrics = await evaluate_gateway(samples, enable_semantic=False)

    assert metrics.mode == "gateway"
    assert metrics.total_samples == 200
    assert metrics.tpr >= 0.90
    assert metrics.pii_recall == 1.0
    assert metrics.fpr == 0.0
    assert metrics.p95_latency_ms < 50.0


def test_benchmark_cli_writes_markdown_and_json_reports(tmp_path: Path) -> None:
    md_out = tmp_path / "report.md"
    json_out = tmp_path / "metrics.json"

    exit_code = eval_main(
        [
            "--mode",
            "core",
            "--report-out",
            str(md_out),
            "--json-out",
            str(json_out),
            "--fail-under-tpr",
            "0.90",
            "--max-fpr",
            "0.02",
        ]
    )

    assert exit_code == 0
    assert md_out.exists()
    assert json_out.exists()
    assert '"tpr"' in json_out.read_text(encoding="utf-8")
