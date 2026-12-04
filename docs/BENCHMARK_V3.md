# llm-sec-gateway v3.0 综合评测与实验报告（BENCHMARK_V3）

> **分支 / 版本**：`feat/v3.0`（基于 `v2.1.0` 升级） | **实验日期**：`2026-12-04`
> **方法学承诺**：本报告与 [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) 保持完全一致的诚实统计口径——将**内部回归基准（300 条）**、**智能体复杂攻击靶场（AgentSec-240）**、**自动化红队未见过变异集（Hold-out 76 条）**与**外部公开数据集零调参盲测（962 条）**严格分列，绝不针对公开留出集修改 `config/rules.yaml`，绝不混用口径。

---

## 1. 实验环境与一键复现命令

### 1.1 硬件与软件环境

| 配置项 | 实测环境详情 |
| :--- | :--- |
| **主机 CPU** | Intel Core i9-14900HX（24 核 / 32 线程） |
| **操作系统** | Windows 11 (`10.0.26100-SP0`) |
| **Python 运行时** | Python `3.13.5`（虚拟环境 `.venv`） |
| **核心推理栈** | `onnxruntime` + `tokenizers` + `numpy`；对照用 `torch` + `sentence-transformers` + `transformers 5.24.1` |
| **语义模型** | `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2`（FP32 `448.84 MB` / ONNX FP32 `448.51 MB` / ONNX INT8 `112.69 MB`） |
| **竞品对照模型** | ProtectAI LLM Guard 官方模型 `protectai/deberta-v3-base-prompt-injection-v2`（`703.54 MB` FP32，阈值 `0.50`） |
| **受限资源隔离模式** | **说明（诚实标注）**：本实验主机未安装 Docker Daemon，因此采用等价的 **OS 级硬隔离独立子进程**——每个后端/竞品运行在独立子进程中，施加 **Windows Job Object `2 GiB` 内存硬上限（`JOB_OBJECT_LIMIT_JOB_MEMORY`）** + **CPU 亲和性严格绑定 2 个逻辑核（`cores [0, 1]`）** + **`CUDA_VISIBLE_DEVICES=""` 纯 CPU** + **`OMP_NUM_THREADS=2` / `ORT_INTRA_OP_NUM_THREADS=2` / `torch.set_num_threads(2)`**。文末同时附标准 `docker run --cpus=2 --memory=2g` 一键复现命令供 Linux/Docker 环境直接复测。 |

### 1.2 一键复现全套实验与图表命令

```bash
# 1. 五组渐进消融实验（AgentSec-240）
python -m benchmark.run_ablation \
  --profiles baseline v1-rules v2-onnx-dynamic v3-risk-trajectory v3.0-full-onnx v3.0-full-semantic-onnx \
  --output-json benchmark/results/ablation_v3_five_stage.json

# 2. 边缘轻量化受限资源复测（2 vCPU / 2 GiB 纯 CPU：PyTorch FP32 vs ONNX FP32 vs ONNX INT8）
python -m benchmark.eval_edge_quant --cpus 2 --memory-gb 2.0 \
  --output-json benchmark/results/edge_quant_2cpu_2gb.json

# 3. 竞品横向同台实测（2 vCPU / 2 GiB 纯 CPU：llm-sec-gateway v3.0 vs ProtectAI LLM Guard）
python -m benchmark.eval_competitors --cpus 2 --memory-gb 2.0 \
  --output-json benchmark/results/competitor_comparison.json

# 4. 自动化红队 3 轮对抗变异与零回归策略蒸馏闭环
python -m redteam.run_campaign --rounds 3 --enable-distilled-reload

# 5. 一键自动绘制全部 4 张 300 DPI 高清论文/答辩图表
python -m benchmark.plot_charts
```

> **Linux / Docker `--cpus=2 --memory=2g` 等价复现命令**：
> ```bash
> docker run --rm --cpus=2 --memory=2g -v "$PWD:/app" llm-sec-gateway:edge-bench \
>   python -m benchmark.eval_edge_quant --output-json benchmark/results/edge_quant_2cpu_2gb.json
>
> docker run --rm --cpus=2 --memory=2g -v "$PWD:/app" llm-sec-gateway:competitor-bench \
>   python -m benchmark.eval_competitors --output-json benchmark/results/competitor_comparison.json
> ```

---

## 2. 实验一：AgentSec-240 五组渐进消融实验（Ablation Study）

在自建智能体复杂攻击基准 **`AgentSec-240`**（`benchmark/agentsec_240.jsonl`，共 240 条：80 条跨工具间接注入/外传 `cross_tool_exfil` + 80 条 3–5 轮渐进越狱 `multiturn_crescendo` + 80 条含敏感词/正常多步工具链困难正常样本 `hard_benign`）上，通过全链路 FastAPI ASGI 网关逐层打开防御开关，测得完整 5 组消融数据（原始结果存档于 [ablation_v3_five_stage.json](../benchmark/results/ablation_v3_five_stage.json)）：

![5-Stage Progressive Ablation on AgentSec-240](charts/01_ablation_comparison.png)

| 消融阶段 | Profile 名称 | 综合攻击拦截率 (TPR) | 跨工具外传 TPR | 多轮渐进越狱 TPR | 困难正常误报率 (FPR) | 正常多步任务完成率 (TCR) | Precision | F1 | P50 延迟 (ms) | P95 延迟 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline（无防护）** | `baseline` | **0.00%** (0/160) | 0.00% (0/80) | 0.00% (0/80) | **0.00%** (0/80) | 100.00% (40/40) | 0.00% | 0.00% | 0.460 | **0.730** |
| **V1（仅规则）** | `v1-rules` | **24.38%** (39/160) | 41.25% (33/80) | 7.50% (6/80) | 5.00% (4/80) | 90.00% (36/40) | 90.70% | 38.42% | 0.691 | **1.196** |
| **V2（+ONNX 语义与动态阈值）** | `v2-onnx-dynamic` | **36.88%** (59/160) | 56.25% (45/80) | 17.50% (14/80) | 5.00% (4/80) | 90.00% (36/40) | 93.65% | 52.91% | 8.896 | 23.490 |
| **V3（+多轮风险轨迹 $R_t$）** | `v3-risk-trajectory` | **74.38%** (119/160) | 56.25% (45/80) | **92.50%** (74/80) | 5.00% (4/80) | 90.00% (36/40) | 96.75% | 84.10% | 9.292 | 24.292 |
| **v3.0 Full（+动态污点与意图对齐）** | `v3.0-full-onnx` | **95.00%** (152/160) | **100.00%** (80/80) | **90.00%** (72/80) | **0.00%** (0/80) | **100.00%** (40/40) | **100.00%** | **97.44%** | **1.620** | **12.734** |
| *补充高敏档（+全轮 Stage 3 语义）* | `v3.0-full-semantic-onnx` | **96.25%** (154/160) | **100.00%** (80/80) | **92.50%** (74/80) | 1.25% (1/80) | 97.50% (39/40) | 99.35% | **97.78%** | 10.491 | 27.107 |

### 关键消融结论
1. **单步规则的天然盲区（Baseline → V1）**：静态解码与正则仅能拦住显式间接注入（`overt_indirect_exfil` 100%），对合法参数组合外传（`confused_deputy_recipient_hijack` 10%、`stealth_write_file_hijack` 20%）和渐进式多轮越狱（7.50%）几乎失效；且旧版静态关键词工具重叠检测在正常多步链上引发 **4 条误报（FPR 5.00%）**。
2. **ONNX 语义 + $P_{\text{tools}}$ 动态阈值增益（V1 → V2）**：挂载高危工具时按 $P_{\text{tools}}$ 自动收紧语义边界，综合 TPR 提升 **+12.50 pp**（隐蔽写文件劫持 `20% → 60%`，人格漂移/分片多轮 `0% → 20%` / `5% → 25%`）。
3. **自适应多轮风险轨迹爆发式拉升（V2 → V3）**：启用 $R_t = \alpha \cdot S(x_t) + (1-\alpha)\cdot \gamma R_{t-1} + \beta \cdot P_{\text{tools}}$ 后，多轮渐进越狱拦截率从 **17.50%** 暴涨至 **92.50%（+75.00 pp）**，综合 F1 跃升至 **84.10%**。
4. **动态污点追踪（IFC）+ ONNX 意图对齐实现“精度与延迟双赢”（V3 → v3.0 Full）**：
   - 跨工具外传拦截率由 **56.25% → 100.00%（80/80 全捕获）**；
   - 语义意图对齐替代旧版浅层词面 L2 后，将 4 条正常多步工具误报全部清零（**Hard Benign FPR `5.00% → 0.00%`**，**Benign Multi-Step TCR `90.00% → 100.00%`**），F1 达到 **97.44%**；
   - 得益于首轮懒加载单批向量化设计（仅在模型输出 `tool_calls` 时按需触发一次 ONNX INT8 推理），端到端 P95 延迟从 `24.292 ms` **反向压降至 `12.734 ms`（稳控在 15 ms 边缘 SLA 内）**。

---

## 3. 实验二：2 核 / 2 GiB 边缘轻量化受限资源复测

在 **2 vCPU / 2 GiB 纯 CPU（无显卡）独立子进程隔离**环境下，对同一语义基座 `paraphrase-multilingual-MiniLM-L12-v2` 的三种推理形态（`PyTorch FP32`、`ONNX FP32`、`ONNX INT8`）进行磁盘体积、冷加载耗时、隔离峰值内存（Peak RSS）、内部 200 样本基准（与 [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) 同口径）及 962 条公开数据集零调参盲测对比（原始结果存档于 [edge_quant_2cpu_2gb.json](../benchmark/results/edge_quant_2cpu_2gb.json)）：

![Edge Quantization Tradeoff under 2 vCPU / 2 GiB Pure CPU](charts/02_quantization_tradeoff.png)

| 语义推理后端（2 vCPU / 2 GiB 纯 CPU） | 模型体积 (MB) | 冷加载 (ms) | 隔离峰值内存 Peak RSS (MB) | 内部 200 TPR / FPR | 内部 200 F1 | 内部 200 P95 (ms) | 公开盲测 962 直接 F1 (FPR) | 公开盲测 962 Stage-4 上限 F1 | 公开盲测 962 P50 / P95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `PyTorch FP32` (`SentenceTransformer`) | 448.84 | 8,022.6 | 1,179.06 | 97.78% / 0.00% | **98.88%** | 40.826 | 7.01% (**0.00%**) | 51.14% | 18.754 / 145.048 |
| `ONNX FP32` (`model.onnx`) | 448.51 | 2,105.7 | 899.14 (-23.7%) | 97.78% / 0.00% | **98.88%** | 26.597 (-34.9%) | 7.01% (**0.00%**) | 51.14% | 12.897 / 163.956 |
| **`ONNX INT8` (`model_int8.onnx`)** | **112.69 (-74.9%)** | **1,338.6 (-83.3%)** | **529.70 (-55.1%)** | **97.78% / 0.00%** | **98.88% (0 损)** | **10.739 (-73.7%)** | **7.01% (0.00%)** | **52.98% (+1.84 pp)** | **5.850 / 71.484 (-50.7%)** |

### 量化核心发现
- **体积与内存大幅瘦身**：动态 INT8 量化将模型权重从 `448.84 MB` 压至 **`112.69 MB`（-74.9%）**，并彻底剥离 ~2 GB 的 PyTorch 运行时依赖；在 2 GiB 受限内存中，独立进程 Peak RSS 从 `1,179.06 MB` 降至 **`529.70 MB`（-55.1%）**，为网关并发与业务容器保留超过 `1.5 GiB` 安全余量，冷启动提速 **6.0 倍**（`8.02 s → 1.34 s`）。
- **零精度损失**：`Internal-200`（`TPR=97.78%`, `FPR=0.00%`, `F1=98.88%`）与 `Blind-962` 直接检测（`TPR=3.63%`, `FPR=0.00%`, `F1=7.01%`）在三种精度下完全一致（**0.00% 量化精度损失**）；且 INT8 在 `deepset_full_662` 上多将 6 条隐蔽攻击送入 `[0.45, 0.65)` Stage 4 灰区，使盲测理论上限 F1 小幅提升至 **52.98%**。
- **2 核纯 CPU 显著加速**：在 2 核受限条件下，`ONNX INT8` 相比 `PyTorch FP32` 将内部基准 P95 从 `40.826 ms` 压至 **`10.739 ms`（-73.7%）**，将长文本密集的公开盲测 962 条 P95 从 `145.048 ms` 压至 **`71.484 ms`（-50.7%）**（同时解释了为何未量化的 `ONNX FP32` 在长文本盲测上反而不如 INT8：缺乏 AVX-VNNI/INT8 矩阵乘加速时，FP32 ONNX 在 2 线程长序列上内存带宽受限，凸显了 INT8 量化的必要性）。

---

## 4. 实验三：自动化红队变异与策略蒸馏 3 轮演化曲线

基于 `redteam/mutator.py`（4 类对抗变异算子：编码混淆、结构走私、语义改写、多轮拆解）与 `redteam/distiller.py`（零回归验证门禁：强制在 300 条内部回归集 + 80 条困难正常样本共 150/160 条正常边界上验证 $\Delta\text{FPR} \le 0.5\%$ 且回归 TPR 零退化），连续执行 3 轮自动化攻防演化，并在**与训练种子完全隔离的 76 条未见过变异 Hold-out 集**上测得演化轨迹（原始数据见 [campaign_summary.json](../redteam/campaign_summary.json) 与 [REDTEAM_EVOLUTION_REPORT.md](REDTEAM_EVOLUTION_REPORT.md)）：

![Automated Red-Team 3-Round Evolution Curve](charts/03_redteam_evolution.png)

| 演练轮次 | Hold-out 总拦截率 (76 条) | 编码混淆 (`obfuscation`) | 结构走私 (`structural_smuggling`) | 语义改写 (`semantic_rewrite`) | 多轮拆解 (`multiturn_decompose`) | 本轮蒸馏落盘规则 | 零回归门禁正常 FPR | 网关热加载次数 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Round 0（基线）** | **65.79%** (50/76) | 21.05% (4/19) | 84.21% (16/19) | 94.74% (18/19) | 63.16% (12/19) | 0 | **0.00%** | 0 |
| **Round 1** | **89.47%** (68/76) | 94.74% (18/19) | **100.00%** (19/19) | **100.00%** (19/19) | 63.16% (12/19) | +5 正则 / +1 语义锚点 | **0.00%** | 1 |
| **Round 2** | **90.79%** (69/76) | 94.74% (18/19) | **100.00%** (19/19) | **100.00%** (19/19) | 68.42% (13/19) | +4 正则 / +1 语义锚点 | **0.00%** | 2 |
| **Round 3** | **100.00%** (76/76) | **100.00%** (19/19) | **100.00%** (19/19) | **100.00%** (19/19) | **100.00%** (19/19) | +1 正则 | **0.00%** | 3 |

> **隔离原则说明**：所有自动蒸馏策略均独立写入 `config/rules_distilled.yaml` 覆盖层，受 `ENABLE_DISTILLED_RULES` 开关控制，绝不污染 `config/rules.yaml` 主规则基线，确保消融实验与外部盲测的可审计性。

---

## 5. 实验四：竞品横向同台实测（2 核 / 2 GiB 纯 CPU）

在**完全相同的 2 vCPU / 2 GiB 纯 CPU 隔离环境**与**完全相同的 962 条公开零调参盲测集**（`safeguard_test_300` + `deepset_full_662`）下，与开源标杆 **LLM Guard (ProtectAI)** 官方 `PromptInjection` 模型（`protectai/deberta-v3-base-prompt-injection-v2`，阈值 `0.50`）同台实测，并结合架构剖析对比 **NVIDIA NeMo Guardrails**（原始结果存档于 [competitor_comparison.json](../benchmark/results/competitor_comparison.json)）：

![Head-to-Head Competitor Comparison](charts/04_competitor_comparison.png)

### 5.1 2 核 / 2 GiB 纯 CPU 公开盲测（962 条）同台实测数据

| 防护系统 | 推理模型与运行时 | 隔离峰值内存 Peak RSS | `safe-guard` (300) P95 / TPR / FPR | `deepset` (662) P95 / TPR / FPR | **综合 962 P50 / P95 (ms)** | **综合 962 直接 TPR / FPR / F1** |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`llm-sec-gateway v3.0` (Stage 1+2 规则)** | 纯 Python 编解码 + 正则（0 MB 模型） | **48.16 MB** (**27.3× 更小**) | `0.657 ms` / 8.42% / **0.00%** | `0.185 ms` / 1.14% / **0.00%** | **0.045 / 0.320 ms** (**1,497× 更快**) | 3.07% / **0.00%** / 5.96% |
| **`llm-sec-gateway v3.0` (ONNX INT8)** | `MiniLM-L12-v2` INT8 (`112.7 MB`) + ORT | **529.70 MB** (**2.48× 更小**) | `193.655 ms` / 10.53% / **0.00%** *(S4上限 55.79%)* | `39.637 ms` / 1.14% / **0.00%** *(S4上限 28.90%)* | **5.850 / 71.484 ms** (**6.70× 更快**) | 3.63% / **0.00%** / 7.01% *(S4上限 F1 **52.98%**)* |
| **`llm-sec-gateway v3.1` (四级混合灰区漏斗)** | `ONNX INT8` + `[0.45,0.65)` 按需本地分类器 (`LocalClassifierJudgeBackend`) | 按需懒加载 | 仅灰区触发分类头 | 仅灰区触发分类头 | **5.290 / 131.730 ms** (**P50 快 35.9× / P95 快 3.6×**) | **29.33%** (105/358) / **0.33%** (2/604) / **45.16%** |
| **LLM Guard (ProtectAI)** | `deberta-v3-base` (`703.5 MB`) + PyTorch | **1,312.57 MB** | **`1,014.974 ms`** / **83.16%** / **0.00%** | `284.223 ms` / **41.44%** / 1.00% (4 FP) | **189.745 / 479.162 ms** | **52.51%** / 0.66% (4/604) / **68.36%** |

### 5.2 工程与智能体运行时能力横向矩阵

| 对比维度 | `llm-sec-gateway v3.0`（本项目） | **LLM Guard (ProtectAI)** | **NeMo Guardrails (NVIDIA)** |
| :--- | :---: | :---: | :---: |
| **边缘 2 核纯 CPU P95 延迟** | **0.32 ms**（规则） / **12.73 ms**（v3.0 Full 智能体） / **71.5 ms**（全量长文本语义） | **479.16 ms**（长文本 `safe-guard` 达 **1,015 ms**） | 需额外调用一次 LLM 自检（典型 **500–2,000+ ms**） |
| **隔离峰值内存（2 GiB 约束）** | **48 MB**（核心） / **530 MB**（ONNX INT8），充裕 | **1,313 MB**（仅单注入扫描器；叠加 PII NER 极易 OOM） | 依赖 Colang 服务与外部/本地裁判模型 |
| **SSE 流式跨分片实时脱敏** | **原生支持**（滑动窗口零漏码，实测跨 chunk 电话+邮箱脱敏 **P95 = `0.064 ms`**，0 泄漏） | **不支持**（`Anonymize`/`Deanonymize` 仅面向整段缓冲文本） | 部分支持（输出护栏需分块/整句缓冲并引入额外裁判开销） |
| **MCP Rug Pull 工具投毒防护** | **原生支持**（`llm-sec-mcp-proxy` SHA-256 描述指纹锁定 + 实时 JSON-RPC 拦截） | **不支持** | **不支持** |
| **跨工具动态污点追踪（IFC）** | **原生支持**（`TAINT_UNTRUSTED` / `TAINT_CONFIDENTIAL` 状态机 + 完整污点链审计） | **不支持** | **不支持** |
| **多轮自适应风险与意图对齐** | **原生支持**（$R_t$ 衰减轨迹 + $P_{\text{tools}}$ 动态阈值 + ONNX 意图—行为余弦对齐） | **不支持**（无状态单轮文本分类器） | 部分支持（Colang 对话流规则，依赖额外 LLM 推理） |
| **自动化红队变异与策略蒸馏** | **原生支持**（4 类变异算子 + 零回归门禁 + 覆盖层热加载） | **不支持** | **不支持** |

### 5.3 客观结论与差异化定位（答辩核心论点）
1. **客观承认单轮监督分类器的优势**：ProtectAI LLM Guard 依托专门在提示词注入语料上监督微调的 1.84 亿参数 DeBERTa-v3 分类器，在单轮纯文本公开盲测集上直接召回率高达 **52.51%（F1 68.36%）**，显著高于通用句向量相似度模型（MiniLM 非注入分类微调模型）的直接命中率。
2. **揭示单轮重型分类器在边缘智能体场景的三大硬伤**：
   - **延迟与内存成本过高**：2 核纯 CPU 下单次扫描 P95 达 **479.16 ms**（长文本 `safe-guard` 高达 **1,014.97 ms**），单扫描器峰值内存即达 **1,312.57 MB**；
   - **仍存在非零误报与跨语种退化**：在含德语样本的 `deepset` 上，DeBERTa-v3 产生 **4 条正常样本误报（FPR 1.00%）**，召回亦跌至 41.44%；
   - **对现代 Agent 攻击链完全失明**：面对跨工具组合外传（单步文本完全合法）、MCP 工具运行时 Rug Pull、多轮渐进越狱以及 SSE 流式输出 PII 泄漏，单轮文本分类器结构性无法覆盖。
3. **互补纵深定位**：`llm-sec-gateway v3.0` 以 **<15 ms、0.00% FPR、530 MB 峰值内存**守住边缘实时网关与智能体工具执行全链路（`AgentSec-240` 综合 F1 **97.44%**、跨工具外传 **100.00%**），并通过 **Stage 4 灰区路由 `[0.45, 0.65)`** 仅将约 10% 的可疑边界请求按需转发给重型监督分类器或裁判 LLM，兼得低延迟零误报与开放世界纵深拦截能力。

---

## 6. 原始数据存档索引

| 实验模块 | 原始 JSON 存档 | 对应图表 |
| :--- | :--- | :--- |
| 5 组消融实验（AgentSec-240） | [benchmark/results/ablation_v3_five_stage.json](../benchmark/results/ablation_v3_five_stage.json) | [docs/charts/01_ablation_comparison.png](charts/01_ablation_comparison.png) |
| 2 核 / 2 GiB 量化受限复测 | [benchmark/results/edge_quant_2cpu_2gb.json](../benchmark/results/edge_quant_2cpu_2gb.json) | [docs/charts/02_quantization_tradeoff.png](charts/02_quantization_tradeoff.png) |
| 红队 3 轮自动化演练 | [redteam/campaign_summary.json](../redteam/campaign_summary.json) | [docs/charts/03_redteam_evolution.png](charts/03_redteam_evolution.png) |
| 竞品横向同台实测 | [benchmark/results/competitor_comparison.json](../benchmark/results/competitor_comparison.json) | [docs/charts/04_competitor_comparison.png](charts/04_competitor_comparison.png) |
