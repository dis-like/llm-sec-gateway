# Changelog

All notable changes to `llm-sec-gateway` are documented in this file.

## [3.0.0] - 2026-12-04

### Added
- **Step 0 — `AgentSec-240` Benchmark & Modular Ablation Harness**:
  - Added 240-sample agentic security benchmark `benchmark/agentsec_240.jsonl` (80 `cross_tool_exfil`, 80 `multiturn_crescendo`, 80 `hard_benign`).
  - Added per-module boolean toggles in `gateway/config.py` and end-to-end ASGI ablation runner `benchmark/run_ablation.py`.
- **Step 1 — Cross-Tool Dynamic Information-Flow Taint Tracking (IFC)**:
  - Implemented `guard_core/taint_tracker.py` (`DynamicTaintTracker` with TTL/LRU session state, `TAINT_UNTRUSTED` / `TAINT_CONFIDENTIAL` propagation, and `TAINT-001` HITL / `TAINT-002` critical sink circuit-breaking).
  - Persisted taint lineage chains to SQLite `taint_events` and integrated IFC into both the HTTP/SSE gateway (`gateway/pipeline.py`, `guard_core/tool_guard.py`) and `mcp_proxy/inspector.py` (JSON-RPC `-32001` with `taint_chain`).
  - Lifted `AgentSec-240` cross-tool exfiltration TPR from `41.25%` to **`100.00%`** with `100.00%` benign multi-step TCR.
- **Step 2 — Adaptive Risk Trajectory & ONNX INT8 Intent-Action Alignment**:
  - Implemented `guard_core/intent_aligner.py` reusing `ONNXEmbeddingBackend` (vectorized NumPy mean-pooling + lazy Turn-1 single-batch encoding) with deterministic fallback.
  - Upgraded `SessionGuard` with $R_t = \alpha \cdot S(x_t) + (1-\alpha)\cdot \gamma R_{t-1} + \beta \cdot P_{\text{tools}}$ dynamic risk scoring and tool-privilege threshold tightening.
  - Extended SQLite `audit_logs` with `risk_score`, `dynamic_threshold`, `intent_similarity`, and `taint_tags`.
  - Lifted `AgentSec-240` overall F1 to **`97.44%`** (`0.00%` hard benign FPR) at **`12.73 ms`** P95 latency with real ONNX INT8.
- **Step 3 — Automated Red-Team Mutation & Zero-Regression Policy Distillation**:
  - Implemented `redteam/mutator.py` (4 adversarial operator families), `redteam/distiller.py` (clustering + zero-regression gate enforcing $\Delta\text{FPR} \le 0.5\%$), and `redteam/run_campaign.py` (`llm-sec-redteam` CLI).
  - Added hot-reloaded overlay policy support (`config/rules_distilled.yaml`) to `RuleLoader`.
  - Demonstrated 3-round Hold-out interception climb (`65.79% -> 89.47% -> 90.79% -> 100.00%`) at `0.00%` gate benign FPR.
- **Step 4 — Comprehensive Ablation, 2-vCPU/2-GiB Edge Quantization & Competitor Benchmark**:
  - Added `benchmark/eval_edge_quant.py`, `benchmark/eval_competitors.py`, `benchmark/plot_charts.py`, 4 publication-grade 300 DPI figures in `docs/charts/`, and `docs/BENCHMARK_V3.md`.
- **Step 5 — v3.0 SOC Console Upgrade, Malicious MCP Combo Demo & Release Materials**:
  - Added `GET /v1/audit/taint`, enriched `/health` and `/v1/audit/summary`, and upgraded `/dashboard` with zero-dependency SVG risk trajectory plotting, live taint lineage feed, and 4 one-click attack presets (strict CSP nonce compliant, zero inline styles/handlers).
  - Added runnable end-to-end showcase `examples/demo_v3_combo.py` and competition defense kit `docs/COMPETITION_PITCH_V3.md`.

## [2.1.0] - 2026-12-01

### Changed
- Modularized `gateway/proxy.py` by extracting security pipeline stages into `gateway/pipeline.py`.
- Hardened CSP nonces, XSS escaping, localhost-only default admin policy, and hybrid server-side session tracking.

## [2.0.0] - 2026-11-30

### Added
- Agent `ToolCallGuard` (non-streaming & SSE atomic circuit-breaking), `SessionGuard` (Crescendo & payload splitting), `RagIndirectSanitizer` / Spotlighting, `mcp_proxy` SHA-256 Rug-Pull pinning, Coding Agent `PreToolUse` hooks, ONNX INT8 export, Stage 4 gray-zone LLM Judge, Prometheus `/metrics`, and `/dashboard`.

## [1.0.0] - 2026-11-28

### Added
- Initial release: FastAPI OpenAI-compatible async SSE reverse proxy, 3-stage prompt injection funnel, sliding-window streaming PII masker, SQLite WAL audit DB, rate limiter, and 200-sample benchmark suite.
