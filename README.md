# LLM Security Gateway (`llm-sec-gateway`)

[![CI](https://github.com/dis-like/llm-sec-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/dis-like/llm-sec-gateway/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

面向大语言模型应用的开源 **智能安全防火墙（LLM Security Gateway）** —— 兼容标准 OpenAI `/v1/chat/completions` 接口协议，提供**三路提示词注入检测**、**SSE 流式敏感信息（PII）实时打码**、**按 API Key 限流与异步审计日志**以及 **MCP Server 静态安全扫描**。

---

## 系统架构

```mermaid
flowchart LR
    Client["Client / AI App"] -->|OpenAI API| RL["Rate Limiter<br/>QPM & Length Guard"]
    RL -->|HTTP 429| Client
    RL --> DET["3-Stage Injection Detector<br/>Decode → Regex → Semantic"]
    DET -->|HTTP 403| Client
    DET --> PROXY["Async SSE Reverse Proxy<br/>FastAPI + httpx"]
    PROXY <-->|HTTPS / SSE| LLM["Upstream LLM API<br/>OpenAI / DeepSeek / Qwen"]
    PROXY --> PII["Streaming PII Masker<br/>Sliding Window + Presidio"]
    PII -->|Sanitized Stream / JSON| Client
    PROXY -.->|BackgroundTasks| DB[("SQLite Audit DB")]
```

---

## 项目目录结构

```text
llm-sec-gateway/
├── config/
│   └── rules.yaml              # 安全检测与 PII 脱敏规则配置（支持热加载）
├── docs/
│   └── THREAT_MODEL.md         # OWASP LLM Top 10 & Agentic Top 10 威胁建模
├── gateway/
│   ├── main.py                 # FastAPI 应用入口与健康检查
│   ├── config.py               # 环境变量配置（pydantic-settings）
│   ├── proxy.py                # 异步流式反向代理（Phase 2）
│   └── audit_db.py             # aiosqlite 异步审计日志（Phase 5）
├── guard_core/
│   ├── rule_loader.py          # YAML 规则校验、正则预编译与 mtime 热加载
│   ├── detector.py             # 三路提示词注入检测引擎（Phase 3）
│   ├── pii_masker.py           # 流式滑动窗口 PII 打码 & Presidio（Phase 4）
│   └── rate_limiter.py         # 按 Key 限流与输入长度守卫（Phase 5）
├── benchmark/
│   ├── datasets/               # 攻防评测 JSONL 数据集（Phase 6）
│   └── run_eval.py             # TPR / FPR / P95 延迟自动化跑分脚本（Phase 6）
├── mcp_scanner/
│   └── scanner.py              # MCP Server 静态安全扫描插件（进阶扩展）
├── tests/                      # pytest 单元测试套件
└── .github/workflows/ci.yml    # GitHub Actions 自动化 Lint & Test
```

---

## 分阶段研发路线图

- [x] **阶段一（第 1–3 天）**：威胁建模与仓库初始化（`docs/THREAT_MODEL.md`、`config/rules.yaml`、基础骨架、规则加载器与 CI）
- [x] **阶段二（第 4–8 天）**：FastAPI + `httpx.AsyncClient` 异步流式反向代理骨架（普通响应 + SSE 打字机透传）
- [x] **阶段三（第 9–15 天）**：三路注入检测引擎（Unicode/URL/Hex/嵌套 Base64 解码 + 正则/关键词短路匹配 + 可选多语言 Embedding 语义相似度）与后台 mtime 规则热加载
- [x] **阶段四（第 16–20 天）**：SSE 流式敏感信息（PII）滑动窗口实时打码（身份证 ISO 7064 校验、跨分片防截断）+ 非流式 Microsoft Presidio 实体识别
- [x] **阶段五（第 21–24 天）**：`aiosqlite` + `BackgroundTasks` 异步审计日志（含 `/v1/audit/logs`、`/v1/audit/summary`）与按 API Key 滑动窗口限流 / 输入长度守卫（HTTP 429）
- [x] **阶段六（第 25–27 天）**：自建 200 条攻防测试集（150 攻击 + 50 正常边界）与量化评测报告（[docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)）
- [ ] **阶段七（第 28–30 天）**：Docker 容器化部署、完整单测覆盖与开源文档打磨
- [ ] **进阶扩展（第 31–40 天）**：MCP Server 静态安全扫描插件（Tool Poisoning / 敏感路径 / 危险命令检测）与开源生态实测

---

## 快速开始

### 1. 克隆并初始化虚拟环境

```bash
git clone https://github.com/dis-like/llm-sec-gateway.git
cd llm-sec-gateway
python -m venv .venv

# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS / Linux
# source .venv/bin/activate

pip install -e ".[dev]"
```

### 2. 配置环境变量

```bash
cp .env.example .env
# 编辑 .env 填入你的上游大模型 API 地址与 Key
```

### 3. 启动服务与运行测试

```bash
# 启动开发服务器
uvicorn gateway.main:app --reload --port 8000

# 健康检查
curl http://127.0.0.1:8000/health

# 非流式代理调用示例
curl http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"你好"}],"stream":false}'

# SSE 流式（打字机）代理调用示例
curl -N http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"介绍一下 SSE 协议"}],"stream":true}'

# 运行代码规范检查与单元测试
ruff check .
pytest -v
```

---

## 安全与合规免责声明

本项目仅供 **AI 安全防御研究、合规审计与内部大语言模型安全防护工程实践** 使用。仓库内包含的测试样本、规则表达式及评测脚本仅用于验证防御体系的有效性，请勿将其用于未经授权的系统测试或任何违反当地法律法规的用途。
