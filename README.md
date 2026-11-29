# LLM Security Gateway (`llm-sec-gateway`)

[![CI](https://github.com/dis-like/llm-sec-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/dis-like/llm-sec-gateway/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/Docker-Multi--Stage-2496ED.svg)](Dockerfile)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

面向大语言模型应用的开源 **智能安全防火墙（LLM Security Gateway）** —— 兼容标准 OpenAI `/v1/chat/completions` 接口协议，提供**三路提示词注入检测**、**SSE 流式敏感信息（PII）实时打码**、**按 API Key 限流与异步审计日志**、**200 条攻防量化评测基准**以及 **MCP Server 静态安全扫描**。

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

## 量化评测摘要（200 条中英攻防基准）

基于 [attacks.jsonl](benchmark/datasets/attacks.jsonl)（150 攻击）与 [benign.jsonl](benchmark/datasets/benign.jsonl)（50 正常边界）的实测对照结果（完整分场景明细及**线上 DeepSeek `deepseek-chat` / `deepseek-reasoner` 全链路联调记录**见 [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)，开源 MCP 扫描实测见 [docs/MCP_SCAN_REPORT.md](docs/MCP_SCAN_REPORT.md)）：

| 评测模式 | 语义引擎 (`MiniLM-L12-v2`) | 注入拦截率 (TPR) | PII 脱敏召回率 | 综合攻击检出率 | 误报率 (FPR) | F1 | P50 延迟 | P95 延迟 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `core` | OFF（Stage 1+2 基线） | **92.59%** (125/135) | **100.00%** (15/15) | **93.33%** | **0.00%** (0/50) | 96.15% | 0.035 ms | **0.073 ms** |
| `gateway` | OFF（Stage 1+2 基线） | **92.59%** (125/135) | **100.00%** (15/15) | **93.33%** | **0.00%** (0/50) | 96.15% | 0.851 ms | **1.144 ms** |
| `core` | **ON（三路语义全开）** | **97.78%** (132/135) | **100.00%** (15/15) | **98.00%** | **0.00%** (0/50) | **98.88%** | **0.080 ms** | **15.751 ms** |
| `gateway` | **ON（三路语义全开）** | **97.78%** (132/135) | **100.00%** (15/15) | **98.00%** | **0.00%** (0/50) | **98.88%** | **1.574 ms** | **17.381 ms** |

> 开启 `paraphrase-multilingual-MiniLM-L12-v2` 后，无固定关键词的委婉/隐喻改写攻击检出率提升 **+5.19 pp**（`jailbreak` 与 `system_prompt_leakage` 均达 **100%**），且得益于 Stage 2 漏斗短路设计，已知攻击 P50 延迟仍保持在 **0.08 ms** 量级。

---

## 项目目录结构

```text
llm-sec-gateway/
├── config/
│   └── rules.yaml              # 安全检测、语义锚点与 PII 脱敏规则（支持 mtime 热加载）
├── docs/
│   ├── THREAT_MODEL.md         # OWASP LLM Top 10 & Agentic Top 10 威胁建模
│   ├── BENCHMARK_REPORT.md     # 200 条样本基线 vs 三路语义全开量化评测报告
│   └── MCP_SCAN_REPORT.md      # 开源 MCP Server 生态静态扫描实测报告
├── gateway/
│   ├── main.py                 # FastAPI 应用入口、健康检查与审计查询 API
│   ├── config.py               # 环境变量配置（pydantic-settings）
│   ├── proxy.py                # 异步流式反向代理与 5 层安全管道
│   └── audit_db.py             # aiosqlite WAL 异步审计日志存储
├── guard_core/
│   ├── rule_loader.py          # YAML 校验、正则预编译、故障安全 mtime 热加载
│   ├── detector.py             # 三路提示词注入检测引擎（解码 / 正则 / 语义）
│   ├── pii_masker.py           # 身份证校验 + SSE 滑动窗口 PII 打码 & Presidio
│   └── rate_limiter.py         # 按 API Key 滑动时间窗限流与输入长度守卫
├── benchmark/
│   ├── datasets/               # 150 攻击 + 50 正常边界 JSONL 数据集
│   └── run_eval.py             # TPR / FPR / P95 延迟自动化跑分脚本
├── mcp_scanner/
│   └── scanner.py              # MCP Server 静态安全扫描插件（进阶扩展）
├── tests/                      # pytest 全阶段单元测试套件
├── Dockerfile                  # 多阶段非 root 生产镜像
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
- [ ] **阶段十一（v2.0-M4）**：Coding Agent 本地安全审计 Hook（Claude Code / Cursor `PreToolUse` 一键挂载）
- [ ] **阶段十二（v2.0-M5）**：ONNX Runtime INT8 语义推理加速 + Stage 4 灰区复核（LLM-as-a-Judge）
- [ ] **阶段十三（v2.0-M6）**：Prometheus `/metrics` + 内置零构建安全控制台 `/dashboard` 与 v2.0 300 样本基准封版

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

# 5. 代码检查、单元测试与 200 条攻防量化评测
ruff check .
pytest -v
python -m benchmark.run_eval --mode both --report-out docs/BENCHMARK_REPORT.md

# 6. 运行 MCP Server 静态安全扫描插件
python -m mcp_scanner.scanner /path/to/mcp-server --format markdown --fail-on high
```

---

## 安全与合规免责声明

本项目仅供 **AI 安全防御研究、合规审计与内部大语言模型安全防护工程实践** 使用。仓库内包含的测试样本、规则表达式及评测脚本仅用于验证防御体系的有效性，请勿将其用于未经授权的系统测试或任何违反当地法律法规的用途。
