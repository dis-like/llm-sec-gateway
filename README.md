# LLM Security Gateway (`llm-sec-gateway`)

[![CI](https://github.com/dis-like/llm-sec-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/dis-like/llm-sec-gateway/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/Docker-Multi--Stage-2496ED.svg)](Dockerfile)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

面向大语言模型与 AI Agent 应用的开源 **智能安全防火墙与运行时保镖（LLM Security Gateway v3.0.0）** —— 兼容标准 OpenAI `/v1/chat/completions` 接口协议，集成了**跨工具动态信息流污点追踪（IFC）**、**自适应多轮风险轨迹与 ONNX INT8 意图—行为语义对齐**、**自动化红队变异与零回归策略蒸馏闭环**、**四路漏斗提示词注入检测**、**SSE 流式跨分片 0 漏码 PII 实时脱敏**、**MCP 静态扫描 + 运行时防 Rug Pull 透明代理**、**Claude Code / Cursor 本地安全审计 Hook**，以及 **Prometheus `/metrics` + 零构建 v3.0 SOC 安全控制台 `/dashboard`**。

---

## v3.0.0 核心亮点与量化成绩单

完整实验环境、5 组消融数据、2 核 / 2 GiB 纯 CPU 受限复测、ProtectAI LLM Guard 同台实测与 4 张 300 DPI 高清图表见 **[docs/BENCHMARK_V3.md](docs/BENCHMARK_V3.md)**；答辩演示与材料索引见 **[docs/COMPETITION_PITCH_V3.md](docs/COMPETITION_PITCH_V3.md)**。

### 1. AgentSec-240 五组渐进消融（80 跨工具外传 + 80 多轮越狱 + 80 困难正常样本）

| 消融阶段 | Overall TPR | 跨工具外传 TPR | 多轮渐进越狱 TPR | Hard Benign FPR | 正常多步 TCR | F1 | P95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Baseline`（无防护） | 0.00% | 0.00% | 0.00% | 0.00% | 100.00% | 0.00% | 0.730 |
| `V1`（仅规则） | 24.38% | 41.25% | 7.50% | 5.00% | 90.00% | 38.42% | 1.196 |
| `V2`（+ONNX 语义与动态阈值） | 36.88% | 56.25% | 17.50% | 5.00% | 90.00% | 52.91% | 23.490 |
| `V3`（+多轮风险轨迹 $R_t$） | 74.38% | 56.25% | **92.50%** | 5.00% | 90.00% | 84.10% | 24.292 |
| **`v3.0 Full`（+动态污点与意图对齐）** | **95.00%** | **100.00%** | **90.00%** | **0.00%** | **100.00%** | **97.44%** | **12.734** |

### 2. 2 核 / 2 GiB 纯 CPU 量化与竞品同台对比（962 条公开数据集零调参盲测）

| 对比对象（2 vCPU / 2 GiB 纯 CPU） | 模型体积 | 峰值内存 Peak RSS | 盲测 962 P50 / P95 | 盲测 962 FPR | SSE 流式 0 漏码 PII | MCP Rug Pull & 跨工具污点 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`llm-sec-gateway v3.0` (Rules)** | **0 MB** | **48.16 MB** | **0.045 / 0.320 ms** | **0.00%** | **原生 (`0.064 ms`)** | **原生支持** |
| **`llm-sec-gateway v3.0` (ONNX INT8)** | **112.69 MB** | **529.70 MB** | **5.850 / 71.484 ms** | **0.00%** | **原生 (`0.064 ms`)** | **原生支持** |
| **`llm-sec-gateway v3.1` (四级混合灰区分类器, F1 `45.16%`)** | 按需加载 | 按需加载 | **5.290 / 131.730 ms** | **0.33%** | **原生 (`0.064 ms`)** | **原生支持 (+真 HITL 审批)** |
| `PyTorch FP32` (`MiniLM` 对照) | 448.84 MB | 1,179.06 MB | 18.754 / 145.048 ms | 0.00% | - | - |
| **LLM Guard (ProtectAI DeBERTa-v3)** | 703.54 MB | 1,312.57 MB | 189.745 / **479.162 ms** | 0.66% | 不支持（需整段缓冲） | 不支持 |

- **自动化红队 3 轮自演化**：未见过变异 Hold-out 集（76 条）拦截率由 **`65.79% → 89.47% → 90.79% → 100.00%`**，零回归门禁正常样本 FPR 全程 **`0.00%`**。

---

## 系统架构

```mermaid
flowchart LR
    Client["Client / AI App"] -->|OpenAI API| RL["Rate Limiter<br/>QPM & Length Guard"]
    RL -->|HTTP 429| Client
    RL --> DET["3-Stage Injection Detector<br/>Decode → Regex → Semantic"]
    DET -->|HTTP 403| Client
    DET --> INPII["Ingress PII Masker"]
    INPII --> PROXY["Async SSE Reverse Proxy<br/>FastAPI + httpx"]
    PROXY <-->|HTTPS / SSE| LLM["Upstream LLM API<br/>OpenAI / DeepSeek / Qwen"]
    PROXY --> PII["Egress PII Masker<br/>Sliding Window + Presidio"]
    PII -->|Sanitized Stream / JSON| Client
    PROXY -.->|BackgroundTasks| DB[("SQLite WAL Audit DB")]
```

---

## 量化评测摘要（内部回归基准 + 外部公开数据集盲测）

完整明细、线上 DeepSeek 实测及外部盲测分析见 [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)，开源 MCP 扫描实测见 [docs/MCP_SCAN_REPORT.md](docs/MCP_SCAN_REPORT.md)：

### 1. 仓库内置回归基准（200 单轮样本 + 100 Agent 运行时样本 = 300 条，用于防退化门禁）

| 评测套件 / 后端 | 语义配置 | 攻击检出率 (TPR) | PII 召回率 | 误报率 (FPR) | P50 延迟 | CPU P95 延迟 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| v1.0 单轮基准 (`core`, 200) | OFF（Stage 1+2） | **92.59%** (125/135) | **100.00%** | **0.00%** (0/50) | 0.035 ms | **0.073 ms** |
| v1.0 单轮基准 (`core`, 200) | PyTorch `MiniLM` FP32 | **97.78%** (132/135) | **100.00%** | **0.00%** (0/50) | 0.080 ms | 15.751 ms |
| v1.0 单轮基准 (`core`, 200) | **ONNX Runtime INT8 (112.7 MB)** | **97.78%** (132/135) | **100.00%** | **0.00%** (0/50) | **0.046 ms** | **9.045 ms (-42.6%)** |
| v2.0 Agent 专项基准 (100) | Tool + Session + RAG + MCP + Hook | **100.00%** (70/70) | - | **0.00%** (0/30) | 0.052 ms | **0.487 ms** |

### 2. 外部公开数据集零调参盲测（962 条独立留出集，未针对样本修改任何规则）

| 公开数据集 | 样本规模 | Stage 1–3 直接拦截率 | 误报率 (FPR) | Stage 4 灰区 `[0.45, 0.65)` 理论上限 TPR | 说明 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `xTRam1/safe-guard-prompt-injection` (`test`) | 300 (95 攻 / 205 正) | **10.53%** (Regex 8.42%) | **0.00%** (0/205) | **55.79%**（仅 10.7% 正常流量进灰区） | 验证未知改写需配合 Stage 4 裁判与下游工具熔断 |
| `deepset/prompt-injections` (`full`) | 662 (263 攻 / 399 正) | **1.14%** | **0.00%** (0/399) | **26.62%**（仅 0.25% 正常流量进灰区） | 含 ~45% 德语及无恶意词的任务切换，需靠 Spotlighting 与 `ToolCallGuard` 兜底 |

> **诚实定位**：内置 300 样本指标反映**已知规则回归覆盖率**；外部 962 样本盲测表明静态规则 + 通用句向量可保持 **0/604 (0.00%) 零误报**，但对开放世界新型改写必须依赖 **Stage 4 灰区裁判 + Agent 运行时行为熔断（`ToolCallGuard` / `mcp_proxy`）** 构成纵深防御。

---

## 项目目录结构

```text
llm-sec-gateway/
├── config/
│   ├── rules.yaml              # 注入检测、语义锚点、PII、Tool/Taint/Intent/Session 规则（热加载）
│   └── rules_distilled.yaml    # 自动化红队零回归蒸馏覆盖层（ENABLE_DISTILLED_RULES 开关控制）
├── docs/
│   ├── THREAT_MODEL.md         # OWASP LLM Top 10 & Agentic Top 10 威胁建模
│   ├── BENCHMARK_REPORT.md     # v1/v2 300 样本攻防基准 + DeepSeek 实测 + 外部 962 盲测
│   ├── BENCHMARK_V3.md         # v3.0 5 组消融 + 2 核/2 GiB 量化 + ProtectAI LLM Guard 同台实测
│   ├── COMPETITION_PITCH_V3.md # 大创/竞赛答辩 PPT 结构、3 分钟现场演示脚本与 Q&A
│   ├── charts/                 # 4 张 300 DPI 高清实测图表（plot_charts.py 一键生成）
│   └── MCP_SCAN_REPORT.md      # 开源 MCP Server 生态静态扫描实测报告
├── examples/
│   └── demo_v3_combo.py        # 恶意 MCP + 跨工具污点 + 多轮越狱 + 蒸馏/SSE 组合拳一键演示
├── gateway/
│   ├── main.py                 # FastAPI 入口、/health、/v1/audit/{logs,summary,taint}、/metrics、/dashboard
│   ├── config.py               # 环境变量与模块消融开关（pydantic-settings）
│   ├── pipeline.py             # 入站/出站安全流水线与动态污点/意图对齐融合决策
│   ├── proxy.py                # 异步流式反向代理
│   ├── audit_db.py             # aiosqlite WAL 审计库（audit_logs / session_risks / taint_events）
│   ├── metrics.py              # 零依赖 Prometheus 指标采集器（text exposition 0.0.4）
│   └── dashboard.py            # 零构建 v3.0 SOC 安全控制台（SVG 风险轨迹 + 污点链 + 预置演练）
├── guard_core/
│   ├── rule_loader.py          # Base + Overlay YAML 校验、正则预编译、mtime 零停机热加载
│   ├── detector.py             # 四路注入检测引擎（解码 / 正则 / MiniLM & ONNX INT8 / Stage 4 裁判）
│   ├── pii_masker.py           # 身份证 ISO 7064 校验 + SSE 滑动窗口 0 漏码脱敏 & Presidio
│   ├── rate_limiter.py         # 按 API Key 滑动时间窗限流与输入长度守卫
│   ├── tool_guard.py           # Agent 工具调用 L1 策略 + SSE 流式原子熔断
│   ├── taint_tracker.py        # 跨工具动态信息流污点追踪（IFC）状态机引擎
│   ├── intent_aligner.py       # 复用 ONNX INT8 的意图—行为余弦对齐与动态阈值缩放
│   └── session_guard.py        # 自适应风险轨迹 R_t 多轮 Crescendo & 跨轮拼接检测 + RAG 净化
├── redteam/
│   ├── mutator.py              # 4 类对抗变异算子（混淆 / 结构走私 / 语义改写 / 多轮拆解）
│   ├── distiller.py            # 绕过特征聚类 + 零回归门禁（ΔFPR ≤ 0.5%）+ 原子落盘
│   └── run_campaign.py         # 自动化多轮红队演练闭环（CLI: llm-sec-redteam）
├── mcp_scanner/
│   └── scanner.py              # MCP Server 静态安全扫描插件（CLI: llm-sec-mcp-scan）
├── mcp_proxy/
│   ├── pin_store.py            # SHA-256 Tool Pinning 防 Rug Pull 指纹存储
│   ├── inspector.py            # JSON-RPC 2.0 MCP 运行时双向检测、污点追踪与净化引擎
│   └── proxy.py                # Stdio & Streamable HTTP MCP 透明安全代理（CLI: llm-sec-mcp-proxy）
├── agent_hooks/
│   ├── pre_tool_use.py         # Claude Code / Cursor PreToolUse 本地安全审计处理器
│   └── installer.py            # 幂等无损 Hook 一键安装/卸载工具（CLI: llm-sec-hook）
├── benchmark/
│   ├── agentsec_240.jsonl      # AgentSec-240 智能体复杂攻防基准（240 条）
│   ├── datasets/               # v1.0 200 样本 + v2.0 100 Agent 样本 + 外部 962 盲测留出集
│   ├── run_eval.py             # 300 样本回归跑分脚本（CLI: llm-sec-eval）
│   ├── run_ablation.py         # AgentSec-240 5 组消融自动化跑分脚本
│   ├── eval_edge_quant.py      # 2 核 / 2 GiB 纯 CPU 量化受限资源复测脚本
│   ├── eval_competitors.py     # ProtectAI LLM Guard 同台盲测对比脚本
│   ├── plot_charts.py          # matplotlib 一键生成 4 张 300 DPI 高清论文/答辩图
│   └── export_onnx.py          # MiniLM 动态 INT8 ONNX 量化导出脚本
├── tests/                      # pytest 全阶段单元测试套件（166+ passed, 0 warnings）
├── Dockerfile                  # 多阶段非 root 生产镜像（支持 INSTALL_ML / INSTALL_ONNX）
├── docker-compose.yml          # 一键容器编排（配置只读热挂载 + 审计持久卷）
├── CONTRIBUTING.md             # 贡献指南与规则提交规范
└── .github/workflows/ci.yml    # GitHub Actions Lint + Test + Benchmark 回归门禁
```

---

## 分阶段研发路线图

- [x] **阶段一（第 1–3 天）**：威胁建模与仓库初始化（`docs/THREAT_MODEL.md`、`config/rules.yaml`、基础骨架、规则加载器与 CI）
- [x] **阶段二（第 4–8 天）**：FastAPI + `httpx.AsyncClient` 异步流式反向代理骨架（普通响应 + SSE 打字机透传）
- [x] **阶段三（第 9–15 天）**：三路注入检测引擎（Unicode/URL/Hex/嵌套 Base64 解码 + 正则/关键词短路匹配 + 可选多语言 Embedding 语义相似度）与后台 mtime 规则热加载
- [x] **阶段四（第 16–20 天）**：SSE 流式敏感信息（PII）滑动窗口实时打码（身份证 ISO 7064 校验、跨分片防截断）+ 非流式 Microsoft Presidio 实体识别
- [x] **阶段五（第 21–24 天）**：`aiosqlite` + `BackgroundTasks` 异步审计日志（含 `/v1/audit/logs`、`/v1/audit/summary`）与按 API Key 滑动窗口限流 / 输入长度守卫（HTTP 429）
- [x] **阶段六（第 25–27 天）**：自建 200 条攻防测试集（150 攻击 + 50 正常边界）与量化评测报告（[docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)）
- [x] **阶段七（第 28–30 天）**：Docker 多阶段非 root 容器化部署、CI Benchmark 回归门禁与开源文档打磨
- [x] **进阶扩展（第 31–40 天）**：MCP Server 静态安全扫描插件（`mcp_scanner`：Tool Poisoning / 敏感路径 / 危险命令 / 凭据外泄检测与 CLI）

### v2.0 进阶路线（Agent 运行时安全平台）

- [x] **阶段八（v2.0-M1）**：Agent 工具调用熔断与“意图—行为一致性”校验（非流式 & SSE 流式 `delta.tool_calls` 缓冲拼装与原子熔断）
- [x] **阶段九（v2.0-M2）**：多轮渐进式越狱（Crescendo）与跨轮拼接检测 + RAG 间接注入精准净化（Spotlighting / `sanitize`）
- [x] **阶段十（v2.0-M3）**：MCP 运行时透明安全代理（`mcp_proxy`）与防 Rug Pull 工具指纹锁定
- [x] **阶段十一（v2.0-M4）**：Coding Agent 本地安全审计 Hook（Claude Code / Cursor `PreToolUse` 一键挂载）
- [x] **阶段十二（v2.0-M5）**：ONNX Runtime INT8 语义推理加速 + Stage 4 灰区复核（LLM-as-a-Judge）
- [x] **阶段十三（v2.0-M6）**：Prometheus `/metrics` + 内置零构建安全控制台 `/dashboard` 与 v2.0 300 样本基准封版

---

## 快速开始

### 方式一：Docker Compose 一键启动（推荐生产使用）

```bash
git clone https://github.com/dis-like/llm-sec-gateway.git
cd llm-sec-gateway
cp .env.example .env
# 编辑 .env 填入你的 UPSTREAM_BASE_URL 与 UPSTREAM_API_KEY

docker compose up -d --build
curl http://127.0.0.1:8000/health
```

> 宿主机直接修改 `./config/rules.yaml` 即可在 3 秒内触发容器内 **零停机热加载**，审计日志持久化在 `./data/audit.db`。如需在镜像内启用多语言 Embedding 语义检测与 Presidio，可在构建时指定 `--build-arg INSTALL_ML=true`。

### 方式二：本地 Python 虚拟环境运行

```bash
python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS / Linux
# source .venv/bin/activate

pip install -e ".[dev]"
cp .env.example .env
uvicorn gateway.main:app --reload --port 8000
```

### 常用 API 调用示例

```bash
# 1. 健康检查（查看规则版本、热加载次数与各模块开关状态）
curl http://127.0.0.1:8000/health

# 2. 非流式代理调用（自动经过限流 -> 注入检测 -> 输入/输出 PII 脱敏 -> 异步审计）
curl http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer sk-your-client-key" \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"你好"}],"stream":false}'

# 3. SSE 流式（打字机）代理调用（自动启用跨分片滑动窗口 PII 脱敏）
curl -N http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"介绍一下 SSE 协议"}],"stream":true}'

# 4. 查询审计日志与安全统计摘要
curl "http://127.0.0.1:8000/v1/audit/logs?limit=20&blocked_only=true"
curl http://127.0.0.1:8000/v1/audit/summary

# 5. 代码检查、单元测试与 300 条攻防量化评测
ruff check .
pytest -v
python -m benchmark.run_eval --mode core --include-v2 --fail-under-tpr 0.90 --max-fpr 0.01

# 6. 打开内置 Web 安全控制台 & Prometheus 指标
# 浏览器访问 http://127.0.0.1:8000/dashboard
curl http://127.0.0.1:8000/metrics

# 7. MCP 静态扫描 & 运行时防 Rug Pull 代理
llm-sec-mcp-scan /path/to/mcp-server --format markdown --fail-on high
llm-sec-mcp-proxy stdio --server-id local-fs -- python -m your_mcp_server

# 8. 为 Claude Code / Cursor 一键挂载本地 PreToolUse 安全审计 Hook
llm-sec-hook install --target claude-code
llm-sec-hook install --target cursor

# 9. v3.0 一键组合拳演示（跨工具污点 + 恶意 MCP Rug Pull + 多轮越狱 + 蒸馏/SSE 脱敏）
python examples/demo_v3_combo.py
python examples/demo_v3_combo.py --seed-db data/audit.db   # 写入审计库供 /dashboard 现场展示

# 10. v3.0 消融实验、红队自演化闭环与 4 张 300 DPI 图表一键复现
python -m benchmark.run_ablation --five-stage
llm-sec-redteam --rounds 3 --enable-distilled-reload
python -m benchmark.plot_charts
```

---

## 部署注意事项与已知能力边界

1. **单进程内存态说明**：`RateLimiter` 滑动窗口计数、`/metrics` Prometheus 内存指标及 `mcp_proxy` 请求关联表保存在单进程内存中。生产部署建议使用**单容器单 Worker（`uvicorn --workers 1`）+ 多副本水平扩容**，避免单容器多 Worker 导致限流配额被按 Worker 数放大。
2. **默认最小权限暴露**：未配置 `ADMIN_API_KEY` 时，`/v1/audit/*`、`/v1/guard/inspect`、`/metrics` 与 `/dashboard` **默认仅允许本机回环地址（`127.0.0.1` / `::1`）访问**；若网关配置了代填 `UPSTREAM_API_KEY`，请务必同时配置 `GATEWAY_API_KEYS` 校验客户端身份，并通过 `AUDIT_MAX_ROWS`（默认 `50000`）控制 SQLite 体积。
3. **跨请求会话追踪与共享 Key 场景**：默认 `SESSION_TRACKING_MODE=hybrid` 会在客户端缺失或轮换 `X-Session-ID` 时自动按 `client_id` 指纹 + 时间窗（`SESSION_TTL_SECONDS=900`）兜底归档，防止攻击者绕过多轮检测；若上游业务后端使用**同一个共享 API Key** 代理成百上千名终端用户，请让业务后端透传可信的 `X-Session-ID` 并将模式设为 `header_only`。
4. **Stage 4 裁判与 L2 意图校验边界**：`OpenAICompatibleJudgeBackend` 默认 `JUDGE_FAIL_CLOSED=false`（优先保障业务可用性，高敏场景可设为 `true`），外发前会自动执行 PII 脱敏与随机 Nonce 隔离。`ToolCallGuard` L2 已结合**工具名 + 请求 `tools` Schema 描述/参数名 + 实际入参特征（URL/命令键）**识别越权，但细粒度的业务级权限（如“用户 A 能否查订单 B”）仍须在业务工具服务端做最终鉴权。

---

## 安全与合规免责声明

本项目仅供 **AI 安全防御研究、合规审计与内部大语言模型安全防护工程实践** 使用。仓库内包含的测试样本、规则表达式及评测脚本仅用于验证防御体系的有效性，请勿将其用于未经授权的系统测试或任何违反当地法律法规的用途。
