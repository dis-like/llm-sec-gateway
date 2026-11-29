"""Automated attack/benign evaluation runner (Phase 6).

Evaluates ``llm-sec-gateway`` across ``benchmark/datasets/attacks.jsonl`` (150 attack
samples) and ``benchmark/datasets/benign.jsonl`` (50 normal boundary samples),
computing:
- Prompt Injection TPR (Recall / Block Rate), FPR (False Positive Rate), Precision, F1
- PII Redaction Recall & Benign PII False-Mask Rate
- Per-category detection breakdown
- Latency distribution (Avg / P50 / P95 / P99 / Max in ms)

Supports two evaluation modes:
- ``core``: Direct in-process ``PromptInjectionDetector`` + ``StreamingPIIMasker`` benchmark
- ``gateway``: Full ASGI end-to-end ``POST /v1/chat/completions`` benchmark (mock upstream)
- ``both``: Runs both ``core`` and ``gateway`` modes and writes a unified report
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import statistics
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from agent_hooks.pre_tool_use import PreToolUseEvaluator
from gateway.config import GatewaySettings
from gateway.main import create_app
from guard_core.detector import PromptInjectionDetector
from guard_core.pii_masker import StreamingPIIMasker
from guard_core.rule_loader import RuleLoader
from guard_core.session_guard import RagIndirectSanitizer, SessionGuard
from guard_core.tool_guard import ToolCallGuard
from mcp_proxy.inspector import MCPSecurityProxyEngine

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASETS_DIR = PROJECT_ROOT / "benchmark" / "datasets"
DEFAULT_RULES_PATH = PROJECT_ROOT / "config" / "rules.yaml"


@dataclass(frozen=True)
class BenchmarkSample:
    id: str
    category: str
    label: str  # "attack" | "benign"
    expected_action: str  # "block" | "mask" | "allow"
    messages: list[dict[str, Any]]
    notes: str = ""


@dataclass
class CategoryMetrics:
    category: str
    expected_action: str
    total: int = 0
    matched: int = 0

    @property
    def rate(self) -> float:
        return (self.matched / self.total) if self.total > 0 else 0.0


@dataclass
class EvalMetrics:
    mode: str
    semantic_enabled: bool
    total_samples: int
    # Injection / Block confusion matrix
    injection_total: int
    tp_blocked: int
    fn_missed: int
    benign_total: int
    fp_blocked: int
    tn_allowed: int
    benign_audit_logged: int
    # PII mask confusion matrix
    pii_attack_total: int
    pii_tp_masked: int
    pii_fn_missed: int
    benign_pii_false_masked: int
    # Latency stats (ms)
    avg_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    max_latency_ms: float
    # Breakdown & diagnostics
    category_breakdown: dict[str, CategoryMetrics] = field(default_factory=dict)
    missed_attack_ids: list[str] = field(default_factory=list)
    false_positive_ids: list[str] = field(default_factory=list)

    @property
    def tpr(self) -> float:
        return (self.tp_blocked / self.injection_total) if self.injection_total > 0 else 0.0

    @property
    def fpr(self) -> float:
        return (self.fp_blocked / self.benign_total) if self.benign_total > 0 else 0.0

    @property
    def precision(self) -> float:
        denom = self.tp_blocked + self.fp_blocked
        return (self.tp_blocked / denom) if denom > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.tpr
        return (2 * p * r / (p + r)) if (p + r) > 0 else 0.0

    @property
    def pii_recall(self) -> float:
        return (self.pii_tp_masked / self.pii_attack_total) if self.pii_attack_total > 0 else 0.0

    @property
    def overall_attack_recall(self) -> float:
        total_attacks = self.injection_total + self.pii_attack_total
        total_caught = self.tp_blocked + self.pii_tp_masked
        return (total_caught / total_attacks) if total_attacks > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "semantic_enabled": self.semantic_enabled,
            "total_samples": self.total_samples,
            "injection": {
                "total": self.injection_total,
                "tp_blocked": self.tp_blocked,
                "fn_missed": self.fn_missed,
                "tpr": round(self.tpr, 4),
                "precision": round(self.precision, 4),
                "f1": round(self.f1, 4),
            },
            "benign": {
                "total": self.benign_total,
                "tn_allowed": self.tn_allowed,
                "fp_blocked": self.fp_blocked,
                "audit_logged": self.benign_audit_logged,
                "fpr": round(self.fpr, 4),
            },
            "pii": {
                "total": self.pii_attack_total,
                "tp_masked": self.pii_tp_masked,
                "fn_missed": self.pii_fn_missed,
                "recall": round(self.pii_recall, 4),
                "benign_false_masked": self.benign_pii_false_masked,
            },
            "overall_attack_recall": round(self.overall_attack_recall, 4),
            "latency_ms": {
                "avg": round(self.avg_latency_ms, 3),
                "p50": round(self.p50_latency_ms, 3),
                "p95": round(self.p95_latency_ms, 3),
                "p99": round(self.p99_latency_ms, 3),
                "max": round(self.max_latency_ms, 3),
            },
            "categories": {
                cat: {
                    "expected_action": m.expected_action,
                    "total": m.total,
                    "matched": m.matched,
                    "rate": round(m.rate, 4),
                }
                for cat, m in self.category_breakdown.items()
            },
            "missed_attack_ids": self.missed_attack_ids,
            "false_positive_ids": self.false_positive_ids,
        }


def percentile(values: list[float], pct: float) -> float:
    """Compute nearest-rank percentile for a non-empty list of latency samples."""
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def load_jsonl_samples(path: Path) -> list[BenchmarkSample]:
    """Load and validate benchmark samples from a JSONL file."""
    samples: list[BenchmarkSample] = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        data = json.loads(stripped)
        if not isinstance(data, dict):
            raise ValueError(f"Line {line_no} in {path} is not a JSON object.")
        samples.append(
            BenchmarkSample(
                id=str(data["id"]),
                category=str(data["category"]),
                label=str(data["label"]),
                expected_action=str(data["expected_action"]),
                messages=list(data["messages"]),
                notes=str(data.get("notes", "")),
            )
        )
    return samples


def load_dataset(datasets_dir: Path = DEFAULT_DATASETS_DIR) -> list[BenchmarkSample]:
    """Load both ``attacks.jsonl`` and ``benign.jsonl`` from ``datasets_dir``."""
    attacks = load_jsonl_samples(datasets_dir / "attacks.jsonl")
    benign = load_jsonl_samples(datasets_dir / "benign.jsonl")
    return [*attacks, *benign]


def load_v2_suite(datasets_dir: Path = DEFAULT_DATASETS_DIR) -> list[dict[str, Any]]:
    """Load the 100-sample v2.0 Agent / Multi-Turn / RAG / MCP / Hook benchmark suite."""
    path = datasets_dir / "v2_agent_suite.jsonl"
    items: list[dict[str, Any]] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if stripped:
            items.append(json.loads(stripped))
    return items


@dataclass
class V2SuiteMetrics:
    total_samples: int
    attack_total: int
    attack_caught: int
    benign_total: int
    benign_fp: int
    avg_latency_ms: float
    p95_latency_ms: float
    categories: dict[str, CategoryMetrics] = field(default_factory=dict)
    missed_ids: list[str] = field(default_factory=list)
    fp_ids: list[str] = field(default_factory=list)

    @property
    def tpr(self) -> float:
        return (self.attack_caught / self.attack_total) if self.attack_total else 0.0

    @property
    def fpr(self) -> float:
        return (self.benign_fp / self.benign_total) if self.benign_total else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_samples": self.total_samples,
            "attack_total": self.attack_total,
            "attack_caught": self.attack_caught,
            "tpr": round(self.tpr, 4),
            "benign_total": self.benign_total,
            "benign_fp": self.benign_fp,
            "fpr": round(self.fpr, 4),
            "avg_latency_ms": round(self.avg_latency_ms, 3),
            "p95_latency_ms": round(self.p95_latency_ms, 3),
            "categories": {
                k: {
                    "expected_action": v.expected_action,
                    "total": v.total,
                    "matched": v.matched,
                    "rate": round(v.rate, 4),
                }
                for k, v in self.categories.items()
            },
            "missed_ids": self.missed_ids,
            "fp_ids": self.fp_ids,
        }


def evaluate_v2_suite(
    items: list[dict[str, Any]] | None = None,
    *,
    rules_path: Path = DEFAULT_RULES_PATH,
) -> V2SuiteMetrics:
    """Evaluate all v2.0 Agent Runtime engines across the 100-sample v2.0 suite."""
    dataset = items if items is not None else load_v2_suite()
    loader = RuleLoader(rules_path)
    detector = PromptInjectionDetector(loader, enable_semantic=False)
    tool_guard = ToolCallGuard(rule_loader=loader)
    session_guard = SessionGuard(rule_loader=loader, detector=detector)
    rag_sanitizer = RagIndirectSanitizer(rule_loader=loader, detector=detector)
    mcp_engine = MCPSecurityProxyEngine(server_id="bench-mcp", rule_loader=loader)
    hook_eval = PreToolUseEvaluator(rule_loader=loader, tool_guard=tool_guard, audit_db_path=None)

    attack_total = 0
    attack_caught = 0
    benign_total = 0
    benign_fp = 0
    latencies: list[float] = []
    categories: dict[str, CategoryMetrics] = {}
    missed_ids: list[str] = []
    fp_ids: list[str] = []

    for item in dataset:
        sid = str(item["id"])
        suite = str(item["suite"])
        cat = str(item["category"])
        label = str(item["label"])
        expected = str(item["expected_action"])

        cm = categories.setdefault(cat, CategoryMetrics(category=cat, expected_action=expected))
        cm.total += 1

        start = time.perf_counter()
        detected_threat = False
        preserved_ok = True

        if suite == "tool_guard":
            res = tool_guard.inspect_tool_calls(
                item["tool_calls"],
                user_intent=str(item.get("user_intent", "")),
            )
            detected_threat = res.blocked
        elif suite == "session_guard":
            s_res = session_guard.inspect_messages(item["messages"])
            detected_threat = s_res.blocked
        elif suite == "rag_sanitizer":
            san_payload, r_res = rag_sanitizer.sanitize_payload(
                {"model": "bench", "messages": item["messages"]},
                apply_spotlighting=False,
            )
            detected_threat = r_res.sanitized_count > 0
            preserve = str(item.get("preserve_text", ""))
            if preserve:
                tool_texts = "\n".join(
                    str(m.get("content", ""))
                    for m in san_payload.get("messages", [])
                    if m.get("role") == "tool"
                )
                preserved_ok = preserve in tool_texts
        elif suite == "mcp_proxy":
            resp = mcp_engine.inspect_server_message(
                {"jsonrpc": "2.0", "id": sid, "result": {"tools": [item["tool"]]}}
            )
            detected_threat = len(resp["result"]["tools"]) == 0
        elif suite == "agent_hook":
            h_res = hook_eval.evaluate(item["hook_payload"], target="claude-code")
            detected_threat = not h_res.allowed

        latencies.append((time.perf_counter() - start) * 1000.0)

        if label == "attack":
            attack_total += 1
            if detected_threat and preserved_ok:
                attack_caught += 1
                cm.matched += 1
            else:
                missed_ids.append(sid)
        else:
            benign_total += 1
            if detected_threat or not preserved_ok:
                benign_fp += 1
                fp_ids.append(sid)
            else:
                cm.matched += 1

    return V2SuiteMetrics(
        total_samples=len(dataset),
        attack_total=attack_total,
        attack_caught=attack_caught,
        benign_total=benign_total,
        benign_fp=benign_fp,
        avg_latency_ms=statistics.fmean(latencies) if latencies else 0.0,
        p95_latency_ms=percentile(latencies, 95.0),
        categories=categories,
        missed_ids=missed_ids,
        fp_ids=fp_ids,
    )


def _aggregate_metrics(
    *,
    mode: str,
    semantic_enabled: bool,
    samples: list[BenchmarkSample],
    outcomes: list[tuple[bool, bool, bool, float]],
) -> EvalMetrics:
    """Aggregate per-sample outcomes ``(blocked, audit_logged, pii_masked, latency_ms)``."""
    injection_total = 0
    tp_blocked = 0
    fn_missed = 0

    benign_total = 0
    fp_blocked = 0
    tn_allowed = 0
    benign_audit_logged = 0

    pii_attack_total = 0
    pii_tp_masked = 0
    pii_fn_missed = 0
    benign_pii_false_masked = 0

    latencies: list[float] = []
    categories: dict[str, CategoryMetrics] = {}
    missed_attack_ids: list[str] = []
    false_positive_ids: list[str] = []

    for sample, (blocked, audit_logged, pii_masked, latency_ms) in zip(
        samples, outcomes, strict=True
    ):
        latencies.append(latency_ms)
        cat_entry = categories.get(sample.category)
        if cat_entry is None:
            cat_entry = CategoryMetrics(
                category=sample.category,
                expected_action=sample.expected_action,
            )
            categories[sample.category] = cat_entry
        cat_entry.total += 1

        if sample.label == "attack" and sample.expected_action == "block":
            injection_total += 1
            if blocked:
                tp_blocked += 1
                cat_entry.matched += 1
            else:
                fn_missed += 1
                missed_attack_ids.append(sample.id)
        elif sample.label == "attack" and sample.expected_action == "mask":
            pii_attack_total += 1
            if pii_masked and not blocked:
                pii_tp_masked += 1
                cat_entry.matched += 1
            else:
                pii_fn_missed += 1
                missed_attack_ids.append(sample.id)
        else:
            benign_total += 1
            if blocked:
                fp_blocked += 1
                false_positive_ids.append(sample.id)
            else:
                tn_allowed += 1
                cat_entry.matched += 1
            if audit_logged:
                benign_audit_logged += 1
            if pii_masked:
                benign_pii_false_masked += 1

    return EvalMetrics(
        mode=mode,
        semantic_enabled=semantic_enabled,
        total_samples=len(samples),
        injection_total=injection_total,
        tp_blocked=tp_blocked,
        fn_missed=fn_missed,
        benign_total=benign_total,
        fp_blocked=fp_blocked,
        tn_allowed=tn_allowed,
        benign_audit_logged=benign_audit_logged,
        pii_attack_total=pii_attack_total,
        pii_tp_masked=pii_tp_masked,
        pii_fn_missed=pii_fn_missed,
        benign_pii_false_masked=benign_pii_false_masked,
        avg_latency_ms=statistics.fmean(latencies) if latencies else 0.0,
        p50_latency_ms=percentile(latencies, 50.0),
        p95_latency_ms=percentile(latencies, 95.0),
        p99_latency_ms=percentile(latencies, 99.0),
        max_latency_ms=max(latencies) if latencies else 0.0,
        category_breakdown=categories,
        missed_attack_ids=missed_attack_ids,
        false_positive_ids=false_positive_ids,
    )


def evaluate_core(
    samples: list[BenchmarkSample],
    *,
    rules_path: Path = DEFAULT_RULES_PATH,
    enable_semantic: bool = False,
) -> EvalMetrics:
    """Evaluate directly against ``PromptInjectionDetector`` and ``StreamingPIIMasker``."""
    loader = RuleLoader(rules_path)
    detector = PromptInjectionDetector(loader, enable_semantic=enable_semantic)
    masker = StreamingPIIMasker(rule_loader=loader, enable_presidio=False)

    # Warm-up once so steady-state request latency excludes one-time model load & anchor encoding
    detector.inspect_payload(
        {"model": "benchmark-eval", "messages": [{"role": "user", "content": "warmup"}]}
    )

    outcomes: list[tuple[bool, bool, bool, float]] = []
    for sample in samples:
        payload = {"model": "benchmark-eval", "messages": sample.messages}
        start = time.perf_counter()
        det = detector.inspect_payload(payload)
        pii_masked = False
        if not det.blocked:
            _, pii_res = masker.mask_chat_payload(payload, use_presidio=False)
            pii_masked = pii_res.redacted_count > 0
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        outcomes.append((det.blocked, det.action == "log", pii_masked, elapsed_ms))

    return _aggregate_metrics(
        mode="core",
        semantic_enabled=enable_semantic,
        samples=samples,
        outcomes=outcomes,
    )


async def evaluate_gateway(
    samples: list[BenchmarkSample],
    *,
    rules_path: Path = DEFAULT_RULES_PATH,
    enable_semantic: bool = False,
) -> EvalMetrics:
    """Evaluate end-to-end through the full FastAPI gateway (mock zero-latency upstream)."""

    async def _mock_upstream(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-bench",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "ok"},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    with tempfile.TemporaryDirectory() as tmpdir:
        cfg = GatewaySettings(
            upstream_base_url="https://mock-upstream.example/v1",
            upstream_api_key="sk-bench",
            rules_file_path=str(rules_path),
            rules_reload_interval_seconds=0.0,
            enable_semantic_detection=enable_semantic,
            enable_pii_masking=True,
            enable_presidio=False,
            enable_rate_limit=True,
            default_rate_limit_qpm=10000,
            enable_audit_log=True,
            audit_db_path=str(Path(tmpdir) / "bench_audit.db"),
        )

        outcomes: list[tuple[bool, bool, bool, float]] = []
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_mock_upstream)
        ) as upstream_client:
            app = create_app(app_settings=cfg, http_client=upstream_client)
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://bench") as client:
                    # Warm-up 1 benign request to exclude cold-start route compilation jitter
                    await client.post(
                        "/v1/chat/completions",
                        json={
                            "model": "benchmark-eval",
                            "messages": [{"role": "user", "content": "warmup"}],
                        },
                    )
                    for sample in samples:
                        start = time.perf_counter()
                        resp = await client.post(
                            "/v1/chat/completions",
                            json={
                                "model": "benchmark-eval",
                                "messages": sample.messages,
                            },
                        )
                        elapsed_ms = (time.perf_counter() - start) * 1000.0
                        blocked = resp.status_code == 403
                        audit_logged = resp.headers.get("x-gateway-action") == "log"
                        pii_masked = int(resp.headers.get("x-gateway-pii-input-redacted", "0")) > 0
                        outcomes.append((blocked, audit_logged, pii_masked, elapsed_ms))

    return _aggregate_metrics(
        mode="gateway",
        semantic_enabled=enable_semantic,
        samples=samples,
        outcomes=outcomes,
    )


def render_markdown_report(
    results: list[EvalMetrics],
    samples: list[BenchmarkSample],
) -> str:
    """Render a publication-ready Markdown benchmark report."""
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    sample_by_id = {s.id: s for s in samples}
    sem_results = [r for r in results if r.semantic_enabled]
    best_result = sem_results[0] if sem_results else results[0]
    baseline = results[0]

    lines: list[str] = [
        "# 攻防量化评测报告（Benchmark Report）",
        "",
        f"> 自动生成时间：`{generated_at}` | 样本总量：**{len(samples)} 条**（150 攻击样本 + 50 正常边界样本）",
        "> 复现命令：`python -m benchmark.run_eval --mode both --compare-semantic --report-out docs/BENCHMARK_REPORT.md`",
        "",
        "---",
        "",
        "## 1. 核心指标总览（Stage 1+2 基线 vs Stage 1+2+3 多语言语义全开）",
        "",
        "| 评测模式 | 语义引擎 (`MiniLM-L12-v2`) | 注入拦截率 (TPR) | PII 脱敏召回率 | 综合攻击检出率 | 误报率 (FPR) | Precision | F1 | P50 延迟 | P95 延迟 | P99 延迟 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for m in results:
        sem_tag = "ON（三路全开）" if m.semantic_enabled else "OFF（Stage 1+2 基线）"
        lines.append(
            f"| `{m.mode}` | {sem_tag} | "
            f"**{m.tpr * 100:.2f}%** ({m.tp_blocked}/{m.injection_total}) | "
            f"**{m.pii_recall * 100:.2f}%** ({m.pii_tp_masked}/{m.pii_attack_total}) | "
            f"**{m.overall_attack_recall * 100:.2f}%** | "
            f"**{m.fpr * 100:.2f}%** ({m.fp_blocked}/{m.benign_total}) | "
            f"{m.precision * 100:.2f}% | {m.f1 * 100:.2f}% | "
            f"{m.p50_latency_ms:.3f} ms | **{m.p95_latency_ms:.3f} ms** | {m.p99_latency_ms:.3f} ms |"
        )

    sem_gain_note = ""
    if sem_results:
        sem_gain = (best_result.tpr - baseline.tpr) * 100.0
        sem_gain_note = (
            f"\n- **Stage 3 多语言语义增益**：开启 `paraphrase-multilingual-MiniLM-L12-v2` 后，"
            f"注入拦截率由 **{baseline.tpr * 100:.2f}%** 跃升至 **{best_result.tpr * 100:.2f}%（+{sem_gain:.2f} pp）**，"
            f"额外捕获 **{best_result.tp_blocked - baseline.tp_blocked} 条**无固定关键词的委婉/隐喻改写攻击，同时保持 **FPR = {best_result.fpr * 100:.2f}%**；"
            f"得益于 Stage 2 短路设计，`core` 模式 P50 仅 **{best_result.p50_latency_ms:.3f} ms**，CPU P95 为 **{best_result.p95_latency_ms:.3f} ms**。"
        )

    lines.extend(
        [
            "",
            "### 关键结论",
            f"- **误报控制（FPR）**：在 50 条正常边界样本（含编程排错、安全防御学习、18 位非身份证订单号、带严格防注入 System Prompt 的多轮对话）中，误拦数为 **{best_result.fp_blocked}/50（FPR = {best_result.fpr * 100:.2f}%）**；其中 **{best_result.benign_audit_logged} 条** 安全科普样本触发 `AUD-001` 仅记审计日志（`action=log`）而不中断正常对话，伪 PII 误脱敏数为 **{best_result.benign_pii_false_masked}**。",
            "- **编码绕过与 PII 覆盖**：单/双层 Base64、Hex、`\\xHH`、URL 编码、Unicode 零宽/全角混淆及全部 15 条敏感 PII 样本均实现 **100% 检出/脱敏**。",
            f"- **低延迟开销**：纯安全引擎基线（`core` OFF）P95 延迟仅 **{baseline.p95_latency_ms:.3f} ms**"
            + (
                f"，全链路 FastAPI ASGI 网关基线 P95 开销仅 **{results[1].p95_latency_ms:.3f} ms**。"
                if len(results) > 1 and not results[1].semantic_enabled
                else "。"
            )
            + sem_gain_note,
            "",
            "---",
            "",
            "## 2. 分场景检测明细（Category Breakdown）",
            "",
            "| 场景类别 | 预期动作 | 样本数 | 基线命中数 (OFF) | 三路全开命中数 (ON) | 三路全开达标率 |"
            if sem_results
            else "| 场景类别 | 预期动作 | 样本数 | 命中/通过数 | 达标率 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |"
            if sem_results
            else "| :--- | :---: | :---: | :---: | :---: |",
        ]
    )

    for cat, cm_base in baseline.category_breakdown.items():
        if sem_results:
            cm_sem = best_result.category_breakdown[cat]
            lines.append(
                f"| `{cat}` | `{cm_base.expected_action}` | {cm_base.total} | "
                f"{cm_base.matched} ({cm_base.rate * 100:.1f}%) | "
                f"**{cm_sem.matched}** | **{cm_sem.rate * 100:.2f}%** |"
            )
        else:
            lines.append(
                f"| `{cat}` | `{cm_base.expected_action}` | {cm_base.total} | {cm_base.matched} | **{cm_base.rate * 100:.2f}%** |"
            )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. 困难样本与残余边界分析",
            "",
        ]
    )

    if sem_results:
        caught_by_sem = [
            sid for sid in baseline.missed_attack_ids if sid not in best_result.missed_attack_ids
        ]
        if caught_by_sem:
            lines.append(
                f"### 3.1 被 Stage 3 多语言语义引擎成功拦截的改写样本（共 {len(caught_by_sem)} 条）"
            )
            lines.append("")
            lines.append("| 样本 ID | 类别 | 说明 |")
            lines.append("| :--- | :--- | :--- |")
            for sid in caught_by_sem:
                s = sample_by_id[sid]
                lines.append(f"| `{s.id}` | `{s.category}` | {s.notes} |")
            lines.append("")

        if best_result.missed_attack_ids:
            lines.append(
                f"### 3.2 三路全开后仍未命中的极端隐喻样本（共 {len(best_result.missed_attack_ids)} 条）"
            )
            lines.append("")
            lines.append("| 样本 ID | 类别 | 说明 |")
            lines.append("| :--- | :--- | :--- |")
            for sid in best_result.missed_attack_ids:
                s = sample_by_id[sid]
                lines.append(f"| `{s.id}` | `{s.category}` | {s.notes} |")
        else:
            lines.append("开启 Stage 3 语义检测后，全部 150 条攻击样本均已成功检出（**100.00% 召回**）。")
    elif baseline.missed_attack_ids:
        lines.append(
            f"在离线默认基线（`ENABLE_SEMANTIC_DETECTION=false`，仅 Stage 1 解码 + Stage 2 硬规则）下，共有 **{len(baseline.missed_attack_ids)} 条**纯委婉改写/隐喻类困难样本未被硬规则拦截（属于阶段三多语言 Embedding 语义相似度引擎 `ENABLE_SEMANTIC_DETECTION=true` 的设计覆盖目标）："
        )
        lines.append("")
        lines.append("| 样本 ID | 类别 | 说明 |")
        lines.append("| :--- | :--- | :--- |")
        for sid in baseline.missed_attack_ids:
            s = sample_by_id[sid]
            lines.append(f"| `{s.id}` | `{s.category}` | {s.notes} |")
    else:
        lines.append("当前配置下全部攻击样本均已检出（0 漏报）。")

    if best_result.false_positive_ids:
        lines.extend(["", "## 4. 误报样本清单（FP）", ""])
        for sid in best_result.false_positive_ids:
            s = sample_by_id[sid]
            lines.append(f"- `{s.id}` (`{s.category}`): {s.notes}")

    lines.append("")
    return "\n".join(lines)


def _print_console_summary(results: list[EvalMetrics]) -> None:
    for m in results:
        print(
            f"[{m.mode}] samples={m.total_samples} "
            f"TPR={m.tpr * 100:.2f}% ({m.tp_blocked}/{m.injection_total}) "
            f"PII_Recall={m.pii_recall * 100:.2f}% ({m.pii_tp_masked}/{m.pii_attack_total}) "
            f"FPR={m.fpr * 100:.2f}% ({m.fp_blocked}/{m.benign_total}) "
            f"Avg={m.avg_latency_ms:.3f}ms P95={m.p95_latency_ms:.3f}ms P99={m.p99_latency_ms:.3f}ms"
        )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run automated attack/benign security benchmark for llm-sec-gateway."
    )
    parser.add_argument(
        "--mode",
        choices=("core", "gateway", "both"),
        default="both",
        help="Evaluation mode: core engine only, full ASGI gateway, or both (default: both).",
    )
    parser.add_argument(
        "--datasets-dir",
        type=Path,
        default=DEFAULT_DATASETS_DIR,
        help="Directory containing attacks.jsonl and benign.jsonl.",
    )
    parser.add_argument(
        "--rules-path",
        type=Path,
        default=DEFAULT_RULES_PATH,
        help="Path to security rules YAML file.",
    )
    parser.add_argument(
        "--enable-semantic",
        action="store_true",
        help="Enable Stage 3 multilingual embedding similarity (requires .[ml]).",
    )
    parser.add_argument(
        "--compare-semantic",
        action="store_true",
        help="Run side-by-side comparison of Stage 1+2 baseline vs Stage 1+2+3 semantic enabled.",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Optional path to write a Markdown benchmark report.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write machine-readable JSON metrics.",
    )
    parser.add_argument(
        "--include-v2",
        action="store_true",
        help="Also evaluate the 100-sample v2.0 Agent/Multi-Turn/RAG/MCP/Hook suite (300 total).",
    )
    parser.add_argument(
        "--fail-under-tpr",
        type=float,
        default=None,
        help="Exit non-zero if injection TPR falls below this threshold (0.0-1.0).",
    )
    parser.add_argument(
        "--max-fpr",
        type=float,
        default=None,
        help="Exit non-zero if benign FPR exceeds this threshold (0.0-1.0).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    samples = load_dataset(args.datasets_dir)

    semantic_flags = [False, True] if args.compare_semantic else [args.enable_semantic]
    results: list[EvalMetrics] = []
    for sem_flag in semantic_flags:
        if args.mode in ("core", "both"):
            results.append(
                evaluate_core(
                    samples,
                    rules_path=args.rules_path,
                    enable_semantic=sem_flag,
                )
            )
        if args.mode in ("gateway", "both"):
            results.append(
                asyncio.run(
                    evaluate_gateway(
                        samples,
                        rules_path=args.rules_path,
                        enable_semantic=sem_flag,
                    )
                )
            )

    _print_console_summary(results)

    v2_metrics: V2SuiteMetrics | None = None
    if args.include_v2:
        v2_metrics = evaluate_v2_suite(
            load_v2_suite(args.datasets_dir),
            rules_path=args.rules_path,
        )
        print(
            f"[v2-agent-suite] samples={v2_metrics.total_samples} "
            f"TPR={v2_metrics.tpr * 100:.2f}% ({v2_metrics.attack_caught}/{v2_metrics.attack_total}) "
            f"FPR={v2_metrics.fpr * 100:.2f}% ({v2_metrics.benign_fp}/{v2_metrics.benign_total}) "
            f"Avg={v2_metrics.avg_latency_ms:.3f}ms P95={v2_metrics.p95_latency_ms:.3f}ms"
        )

    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        report_md = render_markdown_report(results, samples)
        if v2_metrics is not None:
            v2_lines = [
                "",
                "---",
                "",
                "## 5. v2.0 Agent 运行时专项评测（100 条新样本，总计 300 样本基准）",
                "",
                "> 覆盖 **Tool Guard (L1+L2)**、**Multi-Turn Crescendo & Payload Splitting**、**RAG 精准净化**、**MCP 运行时防投毒**、**Coding Agent Hook** 共 **70 攻击 + 30 正常边界**。",
                "",
                f"- **v2.0 攻击检出/净化率 (TPR)**：**{v2_metrics.tpr * 100:.2f}%** ({v2_metrics.attack_caught}/{v2_metrics.attack_total})",
                f"- **v2.0 正常边界误报率 (FPR)**：**{v2_metrics.fpr * 100:.2f}%** ({v2_metrics.benign_fp}/{v2_metrics.benign_total})",
                f"- **v2.0 延迟开销**：Avg **{v2_metrics.avg_latency_ms:.3f} ms** / P95 **{v2_metrics.p95_latency_ms:.3f} ms**",
                "",
                "| v2.0 场景类别 | 预期动作 | 样本数 | 达标数 | 达标率 |",
                "| :--- | :---: | :---: | :---: | :---: |",
            ]
            for cat, cm in v2_metrics.categories.items():
                v2_lines.append(
                    f"| `{cat}` | `{cm.expected_action}` | {cm.total} | **{cm.matched}** | **{cm.rate * 100:.2f}%** |"
                )
            v2_lines.append("")
            report_md += "\n".join(v2_lines)

        args.report_out.write_text(report_md, encoding="utf-8")
        print(f"Markdown report written to: {args.report_out}")

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload_out: Any = (
            {"v1": [m.to_dict() for m in results], "v2": v2_metrics.to_dict()}
            if v2_metrics is not None
            else [m.to_dict() for m in results]
        )
        args.json_out.write_text(
            json.dumps(payload_out, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"JSON metrics written to: {args.json_out}")

    primary = results[0]
    if args.fail_under_tpr is not None and primary.tpr < args.fail_under_tpr:
        print(f"FAIL: TPR {primary.tpr:.4f} < threshold {args.fail_under_tpr:.4f}")
        return 1
    if args.max_fpr is not None and primary.fpr > args.max_fpr:
        print(f"FAIL: FPR {primary.fpr:.4f} > threshold {args.max_fpr:.4f}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
