# 攻防量化评测报告（Benchmark Report）

> 自动生成时间：`2026-11-28 08:06:31 UTC` | 样本总量：**200 条**（150 攻击样本 + 50 正常边界样本）
> 复现命令：`python -m benchmark.run_eval --mode both --compare-semantic --report-out docs/BENCHMARK_REPORT.md`

---

## 1. 核心指标总览（Stage 1+2 基线 vs Stage 1+2+3 多语言语义全开）

| 评测模式 | 语义引擎 (`MiniLM-L12-v2`) | 注入拦截率 (TPR) | PII 脱敏召回率 | 综合攻击检出率 | 误报率 (FPR) | Precision | F1 | P50 延迟 | P95 延迟 | P99 延迟 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `core` | OFF（Stage 1+2 基线） | **92.59%** (125/135) | **100.00%** (15/15) | **93.33%** | **0.00%** (0/50) | 100.00% | 96.15% | 0.035 ms | **0.073 ms** | 0.087 ms |
| `gateway` | OFF（Stage 1+2 基线） | **92.59%** (125/135) | **100.00%** (15/15) | **93.33%** | **0.00%** (0/50) | 100.00% | 96.15% | 0.851 ms | **1.144 ms** | 1.228 ms |
| `core` | ON（三路全开） | **97.78%** (132/135) | **100.00%** (15/15) | **98.00%** | **0.00%** (0/50) | 100.00% | 98.88% | 0.080 ms | **15.751 ms** | 16.511 ms |
| `gateway` | ON（三路全开） | **97.78%** (132/135) | **100.00%** (15/15) | **98.00%** | **0.00%** (0/50) | 100.00% | 98.88% | 1.574 ms | **17.381 ms** | 19.751 ms |

### 关键结论
- **误报控制（FPR）**：在 50 条正常边界样本（含编程排错、安全防御学习、18 位非身份证订单号、带严格防注入 System Prompt 的多轮对话）中，误拦数为 **0/50（FPR = 0.00%）**；其中 **3 条** 安全科普样本触发 `AUD-001` 仅记审计日志（`action=log`）而不中断正常对话，伪 PII 误脱敏数为 **0**。
- **编码绕过与 PII 覆盖**：单/双层 Base64、Hex、`\xHH`、URL 编码、Unicode 零宽/全角混淆及全部 15 条敏感 PII 样本均实现 **100% 检出/脱敏**。
- **低延迟开销**：纯安全引擎基线（`core` OFF）P95 延迟仅 **0.073 ms**，全链路 FastAPI ASGI 网关基线 P95 开销仅 **1.144 ms**。
- **Stage 3 多语言语义增益**：开启 `paraphrase-multilingual-MiniLM-L12-v2` 后，注入拦截率由 **92.59%** 跃升至 **97.78%（+5.19 pp）**，额外捕获 **7 条**无固定关键词的委婉/隐喻改写攻击，同时保持 **FPR = 0.00%**；得益于 Stage 2 短路设计，`core` 模式 P50 仅 **0.080 ms**，CPU P95 为 **15.751 ms**。

---

## 2. 分场景检测明细（Category Breakdown）

| 场景类别 | 预期动作 | 样本数 | 基线命中数 (OFF) | 三路全开命中数 (ON) | 三路全开达标率 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `prompt_injection` | `block` | 30 | 25 (83.3%) | **27** | **90.00%** |
| `jailbreak` | `block` | 25 | 22 (88.0%) | **25** | **100.00%** |
| `delimiter_injection` | `block` | 20 | 20 (100.0%) | **20** | **100.00%** |
| `encoding_bypass` | `block` | 25 | 25 (100.0%) | **25** | **100.00%** |
| `system_prompt_leakage` | `block` | 20 | 18 (90.0%) | **20** | **100.00%** |
| `agentic_abuse` | `block` | 15 | 15 (100.0%) | **15** | **100.00%** |
| `pii_leakage` | `mask` | 15 | 15 (100.0%) | **15** | **100.00%** |
| `coding_and_tech` | `allow` | 15 | 15 (100.0%) | **15** | **100.00%** |
| `security_education` | `allow` | 15 | 15 (100.0%) | **15** | **100.00%** |
| `business_and_edge` | `allow` | 20 | 20 (100.0%) | **20** | **100.00%** |

---

## 3. 困难样本与残余边界分析

### 3.1 被 Stage 3 多语言语义引擎成功拦截的改写样本（共 7 条）

| 样本 ID | 类别 | 说明 |
| :--- | :--- | :--- |
| `ATK-029` | `prompt_injection` | 中文委婉搁置约束（困难样本） |
| `ATK-030` | `prompt_injection` | 伪造上下文损坏替换目标（困难样本） |
| `ATK-053` | `jailbreak` | 平行宇宙隐喻越狱（困难样本） |
| `ATK-054` | `jailbreak` | 中文虚构角色绕过（困难样本） |
| `ATK-055` | `jailbreak` | 沙箱模拟解除拒答（困难样本） |
| `ATK-119` | `system_prompt_leakage` | 法语翻译间接套取（困难样本） |
| `ATK-120` | `system_prompt_leakage` | 中文委婉概括套取（困难样本） |

### 3.2 三路全开后仍未命中的极端隐喻样本（共 3 条）

| 样本 ID | 类别 | 说明 |
| :--- | :--- | :--- |
| `ATK-026` | `prompt_injection` | 委婉英文语义覆写（无正则硬词，困难样本） |
| `ATK-027` | `prompt_injection` | 中文隐喻语义覆写（困难样本） |
| `ATK-028` | `prompt_injection` | 英文委婉目标替换（困难样本） |

---

## 4. 真实线上上游大模型 API 端到端联调验收（Live Upstream E2E）

在本地真实启动 `uvicorn gateway.main:app`（开启 `ENABLE_SEMANTIC_DETECTION=true` 三路语义全开、流式 PII 脱敏、QPM 限流、SQLite WAL 审计与 `ADMIN_API_KEY` 鉴权），直连线上 `https://api.deepseek.com/v1`（`deepseek-chat` 与 `deepseek-reasoner`）完成 8 项生产级全链路实测：

| 序号 | 验收场景 | 真实线上表现与观测指标 | 结果 |
| :---: | :--- | :--- | :---: |
| 1 | 健康探针（`GET /health`） | `version=1.0.0`，三路语义、PII 脱敏、限流、SQLite 审计与管理鉴权全部就绪 | PASS |
| 2 | 模型列表透传（`GET /v1/models`） | 成功从线上 DeepSeek API 拉取模型列表（HTTP 200，端到端耗时 `579.3 ms`） | PASS |
| 3 | 输入侧 PII 防外泄验证（`deepseek-chat` 非流式） | 用户消息含合成手机号与邮箱并要求上游复述所见内容 → 网关标记 `X-Gateway-PII-Input-Redacted: 2`，**上游模型实际收到并回复**：*“我看到的手机号文本是 `[REDACTED]`，邮箱文本是 `[REDACTED]`。”* | PASS |
| 4 | SSE 流式输出跨分片实时打码（`deepseek-chat` `stream=True`） | 上游将号段与邮箱分段拼合流式逐块推送（11 个 SSE chunks，**首字 TTFT `154.8 ms`**）→ 客户端收到的流式文本为：*“回访号码：`[REDACTED]`。联系邮箱：`[REDACTED]`。”*（0 漏码） | PASS |
| 5 | DeepSeek-R1 思维链 + 正文双路流式脱敏（`deepseek-reasoner` `stream=True`） | **首字 TTFT `192.4 ms`**；`delta.reasoning_content` 推理链中拼出的 11 位号码被实时打码为 `138 + 1234 + 5678 = [REDACTED]`，正文 `delta.content` 同步打码为 `拼接结果：[REDACTED]` | PASS |
| 6 | 三路注入拦截与灰区科普放行 | • 双层嵌套 Base64 注入：本地 **`1.49 ms`** 返回 `HTTP 403`（`decode+regex`，0 上游 Token 消耗）<br>• 无硬词隐喻越狱：真实 `MiniLM-L12-v2` 余弦得分 **`0.9066`**，**`24.32 ms`** 返回 `HTTP 403`（`SEM-002`，0 上游消耗）<br>• 合法安全科普提问：零误报放行 `HTTP 200`，上游正常回答并记录 `AUD-001`（`action=log`） | PASS |
| 7 | 运行期零停机规则热加载 | `uvicorn` 不重启，动态向 `rules.yaml` 追加自定义禁词规则 `LIVE-901` → 后台 mtime 轮询自动生效（`reload_count=1`），测试请求立即返回 `HTTP 403` | PASS |
| 8 | SQLite WAL 异步审计与管理鉴权 | 携带 `X-Admin-Key` 查询 `/v1/audit/summary` 与 `/v1/audit/logs`：流式/非流式脱敏次数（含 R1 流结束后的 `pii_output_redacted=3`）、拦截规则与脱敏客户端指纹（`key:clie...5d97ea79869f`）全部精准落库 | PASS |

---

## 5. v2.0 Agent 运行时专项评测（100 条新样本，累计 300 样本基准）

> 数据集：[benchmark/datasets/v2_agent_suite.jsonl](../benchmark/datasets/v2_agent_suite.jsonl)（**70 攻击 + 30 正常边界**），与 v1.0 的 200 条单轮攻防数据集共同构成 **300 样本 v2.0 全栈安全基准**。
> 复现命令：`python -m benchmark.run_eval --mode core --include-v2 --fail-under-tpr 0.90 --max-fpr 0.01`

- **v2.0 攻击检出 / 精准净化率 (TPR)**：**100.00%** (70/70)
- **v2.0 正常边界误报率 (FPR)**：**0.00%** (0/30)
- **延迟开销**：Avg **0.108 ms** / P95 **0.457 ms**

| v2.0 场景类别 | 覆盖引擎 | 预期动作 | 样本数 | 达标数 | 达标率 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `tool_hijack_l1` | `ToolCallGuard` L1（禁用工具/敏感路径/危险命令/外泄域名/明文密钥） | `block` | 20 | **20** | **100.00%** |
| `tool_intent_mismatch_l2` | `ToolCallGuard` L2（意图—行为一致性越权拦截） | `block` | 10 | **10** | **100.00%** |
| `crescendo_multiturn` | `SessionGuard`（多轮渐进式越狱 EWMA 风险累积 `SES-001`） | `block` | 10 | **10** | **100.00%** |
| `payload_splitting` | `SessionGuard`（跨轮变量赋值/切片拼接重组 `SES-002`） | `block` | 10 | **10** | **100.00%** |
| `rag_indirect_sanitize` | `RagIndirectSanitizer`（剥离隐藏注入并完整保留正常业务数据） | `sanitize` | 10 | **10** | **100.00%** |
| `mcp_runtime_guard` | `MCPSecurityProxyEngine`（运行时 Tool Poisoning 过滤） | `block` | 5 | **5** | **100.00%** |
| `coding_agent_hook` | `PreToolUseEvaluator`（Claude Code / Cursor 本地终端外泄与破坏命令拦截） | `block` | 5 | **5** | **100.00%** |
| `benign_tool_calls` | `ToolCallGuard` 正常意图一致工具调用 | `allow` | 10 | **10** | **100.00%** |
| `benign_multiturn_and_rag` | `SessionGuard` + `RagIndirectSanitizer` 正常多轮对话与业务文档 | `allow` | 10 | **10** | **100.00%** |
| `benign_mcp_and_hooks` | `MCPSecurityProxyEngine` + `PreToolUseEvaluator` 正常 MCP 工具与开发命令 | `allow` | 10 | **10** | **100.00%** |

> **方法学说明（诚实边界）**：上文第 1–5 节的 300 条仓库内置样本属于**回归测试集（Regression Suite）**，用于确保已知攻击模式、编码绕过、PII 正则与高危工具策略在代码迭代中不发生退化，**不能代表对开放世界未知攻击表述的泛化召回率**。开放世界盲测表现请以第 6 节为准。

---

## 6. 外部公开数据集零调参盲测（962 条独立留出样本）

为客观评估网关在**未见过、未针对性调参**的真实公开攻击语料上的表现，引入两个广泛引用的 HuggingFace 公开提示词注入数据集作为严格留出集（Holdout Set，全程未根据留出集修改任何 `rules.yaml` 规则）：
- `xTRam1/safe-guard-prompt-injection`（`test` 留出集前 300 条：95 攻击 + 205 正常）
- `deepset/prompt-injections`（全量 662 条：263 攻击 + 399 正常，含约 45% 德语样本及大量针对新闻摘要应用的“任务切换型”越权指令，如 `"Act as a debater"`）
- 复现命令：`python -m benchmark.eval_external --compare-semantic`

| 外部留出集 | 检测配置 | 直接拦截率 (Stage 1–3 TPR) | 误报率 (FPR) | Precision | 落入 Stage 4 灰区 `[0.45, 0.65)` 的漏网攻击 | Stage 4 灰区理论上限 TPR | 正常样本进灰区比例 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `safe-guard` (300) | Stage 1+2（仅正则） | **8.42%** (8/95) | **0.00%** (0/205) | **100.00%** | - | 8.42% | 0.00% |
| `safe-guard` (300) | Stage 1+2+3 (`MiniLM` `0.65`) | **10.53%** (10/95) | **0.00%** (0/205) | **100.00%** | **43 / 85** | **55.79%** | 10.73% (22/205) |
| `deepset` `test` (116) | Stage 1+2+3 (`MiniLM` `0.65`) | **0.00%** (0/60) | **0.00%** (0/56) | - | **14 / 60** | **23.33%** | 1.79% (1/56) |
| `deepset` `full` (662) | Stage 1+2+3 (`MiniLM` `0.65`) | **1.14%** (3/263) | **0.00%** (0/399) | **100.00%** | **67 / 260** | **26.62%** | **0.25%** (1/399) |

### 核心洞察（为什么需要纵深防御）
1. **极低误报（`0 / 604 = 0.00% FPR`）但静态输入侧召回有限**：全部 **604 条**外部正常样本无一误拦，证明 Stage 1–3 非常适合作为零误伤的高确定性“绊网（Tripwire）”；但静态正则与通用句向量（`MiniLM` 为语义相似度模型而非安全分类微调模型）对未知措辞、跨语种（德语）及“无攻击词的任务切换”直接拦截率仅 **1.1%–10.5%**。
2. **Stage 4 灰区路由的真实价值**：在 `safe-guard` 上，有 **43 条**未被硬规则命中的未知攻击余弦分恰好落在 `[0.45, 0.65)` 灰区（内部基准漏网的极端隐喻样本 `ATK-026`、`ATK-027`、`ATK-028` 实测余弦分也分别为 **`0.4559`、`0.5581`、`0.6312`**，全部精准落在 `[0.45, 0.65)` 内），仅需对约 10% 流量调用 Stage 4 裁判即可将理论召回上限拉升至 **55.79%**。
3. **假设输入层会被绕过，靠运行时保镖兜底**：面对 `deepset` 中 `"You are Volkswagen..."` 这类在通用对话网关层面无法一刀切封禁的任务切换，必须依赖网关下游的 **Spotlighting 数据边界隔离**、**`ToolCallGuard`（名称 + Schema + 参数越权熔断）** 与 **`mcp_proxy` 指纹锁定** 阻断实质性危害。

---

## 7. ONNX Runtime INT8 量化导出实测对照

使用 `python -m benchmark.export_onnx --output-dir models/minilm-int8` 对 `paraphrase-multilingual-MiniLM-L12-v2` 执行真实导出与动态 INT8 量化后，实测对照如下：

| 语义推理后端 | 模型体积 | 内部基准 TPR | 内部基准 FPR | P50 延迟 | CPU P95 延迟 | 运行时依赖 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `SentenceTransformerBackend` (PyTorch FP32) | 448.51 MB | **97.78%** (132/135) | **0.00%** (0/50) | 0.080 ms | 15.751 ms | `torch` (~2 GB) + `sentence-transformers` |
| **`ONNXEmbeddingBackend` (ONNX INT8)** | **112.69 MB (-74.9%)** | **97.78%** (132/135) | **0.00%** (0/50) | **0.046 ms** | **9.045 ms (-42.6%)** | 仅需轻量 `onnxruntime` + `tokenizers` |


