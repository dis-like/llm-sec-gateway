# llm-sec-gateway v3.0.0 —— 大创 / 竞赛答辩与申报核心素材包

> 本文档面向**大学生创新创业训练计划（大创）申报/结题书**、**中国软件杯 / 信息安全竞赛 / 挑战杯 / 互联网+** 答辩 PPT 与现场 3 分钟演示脚本，全部数据均来自可一键复现的真实实验报告（[BENCHMARK_V3.md](BENCHMARK_V3.md) & [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md)）。

---

## 1. 一句话定位（PPT 封面副标题）

> **面向边缘部署与 AI Agent 运行时的开源纵深安全网关**：在 **2 核 / 2 GiB 纯 CPU** 下以 **`12.73 ms` P95 延迟、`0.00%` 困难正常样本误报率**，打通 **跨工具动态污点追踪（IFC）+ 自适应风险轨迹与意图对齐 + 红队自动化策略蒸馏 + MCP 防 Rug Pull 运行时代理** 全链路防护。

---

## 2. 行业痛点（PPT 第 2–3 页）

1. **单步文本防火墙对 Agent 组合外泄失明**：攻击者在网页/邮件/RAG 文档中藏匿间接指令，诱导智能体先读 `.env`/数据库（合法操作）、再调用 `send_email`/`http_post` 外传（单步语法也合法），传统单轮提示词分类器（如 LLM Guard）拦截率接近失效。
2. **多轮渐进越狱（Crescendo）与工具越权漂移**：3–5 轮“温水煮青蛙”式对话与“嘴上说总结文档、实际调 Shell/发外邮”的越权调用难以被静态固定阈值捕获。
3. **边缘与纯 CPU 环境难以承受重型检测模型**：开源标杆 ProtectAI LLM Guard（DeBERTa-v3-base）在 2 核 / 2 GiB 纯 CPU 下 P95 延迟高达 **`479.16 ms`**（长文本 `safe-guard` 达 **`1,014.97 ms`**）、单扫描器峰值内存达 **`1,312.57 MB`**，且不支持 SSE 流式跨分片 PII 实时脱敏与 MCP 协议防护。
4. **静态规则库攻防失衡**：人工维护正则难以跟上零宽/同形字混淆、JSON/Markdown 结构走私与新型语义改写。

---

## 3. 系统总架构图（可直接放入申报书 / PPT）

```mermaid
flowchart TB
    User["AI Client / Coding Agent / MCP Host"] -->|OpenAI API / SSE| GW["FastAPI Security Gateway (v3.0.0)"]
    subgraph Ingress["入站多级纵深防护"]
        RL["Rate Limit & Body Guard"] --> RAG["RAG 精准净化 / Spotlighting"]
        RAG --> DET["四路漏斗检测<br/>解码 → 正则(+蒸馏覆盖层) → ONNX INT8 语义 → Stage 4 灰区裁判"]
        DET --> SES["创新点 2A: 自适应多轮风险轨迹<br/>R_t = α·S(x_t) + (1-α)·γ·R_{t-1} + β·P_tools"]
        SES --> INPII["入站 PII 脱敏"]
    end
    GW --> Ingress --> LLM["Upstream LLM (OpenAI / DeepSeek / Qwen)"]
    LLM -->|JSON / SSE Stream| Egress
    subgraph Egress["出站与工具运行时保镖"]
        PII["SSE 滑动窗口 0 漏码脱敏 (0.064 ms)"]
        IFC["创新点 1: 跨工具动态污点追踪 (IFC)<br/>TAINT_UNTRUSTED / TAINT_CONFIDENTIAL → Sink 熔断"]
        ALIGN["创新点 2B: ONNX INT8 意图—行为余弦对齐"]
        MCP["MCP Proxy 运行时防 Rug Pull (SHA-256 指纹锁 + IFC)"]
    end
    Egress --> User
    Egress -.-> DB[("SQLite WAL 审计库<br/>audit_logs / session_risks / taint_events")]
    DB --> SOC["零构建安全控制台 /dashboard + /metrics"]
    subgraph RedTeam["创新点 3: 离线自演化红队闭环"]
        MUT["4 类对抗变异器<br/>混淆 / 结构走私 / 语义改写 / 多轮拆解"] --> GATE["零回归门禁 (ΔFPR ≤ 0.5%)"]
        GATE -->|原子写入 + 热加载| DIST["config/rules_distilled.yaml"]
    end
    DIST -.-> DET
```

---

## 4. 三大核心技术创新点（答辩核心得分页）

### 创新点 1：跨工具动态信息流污点追踪（Dynamic Taint Tracking / IFC）
- **核心思路**：将经典操作系统信息流控制（Information Flow Control）迁移到 AI Agent 工具调用链路。在 `config/rules.yaml` 中对工具标注污染源（`TAINT_UNTRUSTED` 外部不可信输入、`TAINT_CONFIDENTIAL` 本地敏感读取/触发脱敏响应）与高危汇聚点（`Sink`：写文件、Shell、发邮件、外部 HTTP POST）。
- **核心引擎**：[guard_core/taint_tracker.py](file:///d:/Antigravityprjt/work1/guard_core/taint_tracker.py) 维护带 TTL 的会话级污点状态机（`on_tool_result` → `propagate` → `evaluate_sink`），同步挂载到 HTTP 网关与 `llm-sec-mcp-proxy`（拦截返回 JSON-RPC `-32001` 与完整污点链 `Source[Label@Turn] -> Sink`）。
- **实测效果**：`AgentSec-240` 跨工具外传拦截率由 **`41.25%` 跃升至 `100.00%`（80/80）**，正常多步任务完成率（TCR）保持 **`100.00%`（40/40）**。

### 创新点 2：自适应风险轨迹与“意图—行为”语义对齐
- **动态风险轨迹公式**：
  $$R_t = \alpha \cdot S(x_t) + (1 - \alpha) \cdot \gamma R_{t-1} + \beta \cdot P_{\text{tools}}$$
  当请求挂载高危工具（Shell / 写文件 / 外部发送）导致权限权重 $P_{\text{tools}}$ 升高时，自动收紧语义拦截阈值；纯文本闲聊保持宽松，兼顾安全与低误报。
- **零额外模型成本的意图对齐**：[guard_core/intent_aligner.py](file:///d:/Antigravityprjt/work1/guard_core/intent_aligner.py) 复用现有 ONNX INT8（`112.69 MB`）语义编码器，首轮懒加载单批编码 `[用户原始意图, 候选工具调用描述]` 计算余弦相似度，抓出“嘴上说一套、调工具干另一套”的越权漂移。
- **实测效果**：多轮渐进越狱拦截率从 **`7.50%` 跃升至 `90.00%–92.50%`**，困难正常样本误报率由 **`5.00%` 压降至 `0.00%`**，端到端网关 P95 延迟仅 **`12.734 ms`**。

### 创新点 3：自动化红队变异演练与零回归策略蒸馏闭环
- **全自动攻防闭环**：[redteam/mutator.py](file:///d:/Antigravityprjt/work1/redteam/mutator.py) 实现 4 类对抗变异算子（零宽/西里尔同形字/多层嵌套编码、JSON/Markdown/MCP 标签结构走私、学术/代码审查语义改写、3–4 轮渐进拆解）；[redteam/distiller.py](file:///d:/Antigravityprjt/work1/redteam/distiller.py) 对绕过样本自动聚类并蒸馏候选正则与语义锚点。
- **零回归安全门禁**：每条候选策略合并前必须通过 300 条内部回归集 + 80 条困难正常样本门禁（强制 $\Delta\text{FPR} \le 0.5\%$ 且回归 TPR 零退化），原子写入独立覆盖层 `config/rules_distilled.yaml` 并触发网关零停机热加载。
- **实测效果**：连续 3 轮演练后，在完全隔离的 76 条未见过变异 Hold-out 集上拦截率沿 **`65.79% → 89.47% → 90.79% → 100.00%`** 稳步上升，门禁正常误报率全程保持 **`0.00%`**。

---

## 5. PPT 必备 4 张高清实测图索引

1. **5 组消融对比图**：[docs/charts/01_ablation_comparison.png](charts/01_ablation_comparison.png)（`Baseline → V1 → V2 → V3 → v3.0 Full`，F1 `0% → 97.44%`，P95 `12.73 ms`）
2. **边缘 2 核 / 2 GiB 量化权衡图**：[docs/charts/02_quantization_tradeoff.png](charts/02_quantization_tradeoff.png)（ONNX INT8 体积 `-74.9%`、Peak RSS `-55.1%`、P95 `-73.7%`、F1 零损 `98.88%`）
3. **红队 3 轮演化曲线图**：[docs/charts/03_redteam_evolution.png](charts/03_redteam_evolution.png)（Hold-out `65.79% → 100.00%`，门禁 FPR 全程 `0.00%`）
4. **竞品同台性能与能力矩阵图**：[docs/charts/04_competitor_comparison.png](charts/04_competitor_comparison.png)（ONNX INT8 较 ProtectAI LLM Guard P95 快 `6.7×`、内存小 `2.5×`，独有 SSE 0 漏码脱敏 + MCP 防 Rug Pull + 跨工具污点 IFC）

---

## 6. 现场 3 分钟演示脚本（Live Demo Runbook）

```bash
# Step A（30 秒）：一键跑通 4 大核心攻防组合拳并灌入演示审计库
python examples/demo_v3_combo.py --seed-db data/audit.db

# Step B（30 秒）：启动本地 v3.0 网关并打开内置零构建 SOC 控制台
# PowerShell:
$env:ENABLE_TAINT_TRACKER="true"
$env:ENABLE_INTENT_ALIGNER="true"
$env:ENABLE_DISTILLED_RULES="true"
$env:ALLOW_UNAUTHENTICATED_ADMIN="true"
uvicorn gateway.main:app --port 8000
# 浏览器访问: http://127.0.0.1:8000/dashboard
```

- **第 1 分钟（终端组合拳）**：展示 `[1/4]` 跨工具 `.env` 污点外泄拦截、`[2/4]` 恶意 MCP 工具 Rug Pull 剥离与 `-32001` 污点熔断、`[3/4]` 多轮 Crescendo $R_t$ 攀升截断 + 意图漂移拦截、`[4/4]` 红队蒸馏规则拦截 JSON 走私 + SSE 跨分片 PII 0 漏码脱敏。
- **第 2 分钟（`/dashboard` 可视化控制台）**：展示页面顶部 v3.0 模块徽章、动态风险轨迹 SVG 折线图、跨工具污点链 `Source[Label@Turn] → Sink` 卡片以及审计日志表中的 `Risk / Thresh`、`Intent Sim`、`Taint Tags` 列。
- **第 3 分钟（Live Security Playground 现场交互）**：点击控制台预置的 **Red-Team JSON Smuggling** 或 **Sensitive Tool Hijack** 按钮（或请评委现场口述一条越狱/脱敏测试句），实时返回毫秒级检测 JSON 与拦截理由。

---

## 7. 评委高频提问诚实应答模板（Q&A）

- **Q1：你们在外部 962 条公开数据集盲测上直接拦截率只有 3.6%–10.5%，而 LLM Guard 有 52.5%，怎么解释？**
  - **诚实应答**：我们刻意对 962 条公开集保持**零调参盲测**。ProtectAI LLM Guard 使用 1.84 亿参数专门微调的 DeBERTa-v3 分类器对每条请求全量推理，单轮召回更高，但代价是 2 核 CPU 下 P50 **`189.7 ms`**、P95 **`479 ms`（长文本 `1,015 ms`）**、峰值内存 **`1.31 GB`** 且有 `0.66%`（4/604）误报，更无法防护跨工具污点外传、MCP Rug Pull 与 SSE 流式 PII。而在 `v3.1` 中，我们通过 **`LocalClassifierJudgeBackend` 四级灰区按需路由（仅对 Stage 3 余弦落在 `[0.45, 0.65)` 的约 15% 样本唤醒本地分类器）**，实测将公开盲测 962 条直接拦截率拉升至 **`29.33%`（F1 `45.16%`，额外捕获 94 条隐蔽攻击）**，同时保持 **P50 仅 `5.29 ms`（快 `35.9×`）、Avg `26.88 ms`（快 `8.9×`）、误报率仅 `0.33%`（仅为 LLM Guard 的一半）**，兼得毫秒级快路径与开放世界纵深召回。
- **Q2：如果部署环境没有 GPU，资源受限时能不能跑？**
  - **诚实应答**：完全可以。在严格 2 核 / 2 GiB 纯 CPU 隔离复测中，动态 INT8 量化后的 ONNX 后端体积仅 **`112.69 MB`**（-74.9%）、进程峰值内存仅 **`529.70 MB`**（-55.1%），彻底摆脱 2 GB PyTorch 依赖，且保持内部基准 F1 **`98.88%`** 零精度损失。
- **Q3：自动化红队蒸馏会不会把误报率越演越高？**
  - **诚实应答**：不会。我们的蒸馏器强制接入**零回归验证门禁**，每条候选规则写入独立覆盖层 `config/rules_distilled.yaml` 前必须在 300 条内部回归集 + 80 条困难正常样本上验证 $\Delta\text{FPR} \le 0.5\%$ 且回归 TPR 零退化；3 轮演练门禁误报率全程为 **`0.00%`**，且支持通过 `ENABLE_DISTILLED_RULES` 开关一键回滚。
