# 贡献指南（Contributing Guide）

欢迎为 **LLM Security Gateway (`llm-sec-gateway`)** 贡献规则、评测样本、功能改进或缺陷修复！

## 1. 本地开发环境准备

```bash
git clone https://github.com/dis-like/llm-sec-gateway.git
cd llm-sec-gateway
python -m venv .venv

# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

pip install -e ".[dev]"
```

如需本地验证可选的 Stage 3 多语言语义模型与 Stage 4 Microsoft Presidio NER，可额外安装：

```bash
pip install -e ".[ml]"
```

## 2. 分支与提交规范

- 从最新的 `main` 切出特性或修复分支（如 `feat/<topic>`、`fix/<topic>`、`rules/<topic>`）。
- 遵循 Conventional Commits 风格提交消息（例如 `feat(detector): ...`、`fix(rules): ...`、`test(pii): ...`）。

## 3. 新增或修改安全规则要求

在编辑 `config/rules.yaml` 时请遵守以下约定：

1. **全局唯一 ID**：`rules`、`pii_rules`、`semantic_rules` 的 `id` 不得重复（如 `INJ-005`、`PII-005`、`SEM-005`）。
2. **避免误报**：新增拦截（`action: block`）规则时，建议同步在 `benchmark/datasets/attacks.jsonl` 补充对应攻击样本，并在 `benign.jsonl` 补充容易混淆的正常边界样本。
3. **运行门禁验证**：提交前务必确保以下三项全部通过：

```bash
ruff check .
pytest -v
python -m benchmark.run_eval --mode both --fail-under-tpr 0.90 --max-fpr 0.01
```

## 4. 安全与合规声明

请勿在代码、配置或测试样本中提交任何真实生产凭据、个人隐私数据或未脱敏的真实身份证号/手机号；所有测试样本必须为合成或公开标准示例数据。
