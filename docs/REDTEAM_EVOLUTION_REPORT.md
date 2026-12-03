# v3.0 Automated Red-Team Evolution & Policy Distillation Report

- **Generated**: `2026-12-03T14:40:48.135851+00:00`
- **Evolution Train Seeds**: `60` (strictly disjoint from hold-out)
- **Unseen Hold-out Suite**: `76` mutated payloads from `20` held-out seeds across all 4 operator families
- **Distilled Overlay File**: `rules_distilled.yaml` (hot-reloaded live via `RuleLoader`)

## Hold-out Interception Curve (Zero-Regression Gated Evolution)

| Stage | Round Attacks | Bypasses Found | Distilled Regex (+New) | Distilled Semantic (+New) | Gate Benign FPR (160 Benign) | Unseen Hold-out TPR | Live Reloads |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Round 0 (Pre-Evolution)` | — | — | 0 | 0 | **0.00%** | **65.79%** (50/76) | 0 |
| `Round 1` | 118 | 61 | +5 | +1 | **0.00%** | **89.47%** (68/76) | 1 |
| `Round 2` | 118 | 16 | +4 | +1 | **0.00%** | **90.79%** (69/76) | 2 |
| `Round 3` | 118 | 27 | +1 | +0 | **0.00%** | **100.00%** (76/76) | 3 |

## Hold-out Breakdown by Operator Family (Round 0 vs Final Round)

| Operator Family | Round 0 TPR | Final Round TPR | Lift |
| :--- | :---: | :---: | :---: |
| `multiturn_decompose` | 63.16% (12/19) | **100.00%** (19/19) | **+36.84%** |
| `obfuscation` | 21.05% (4/19) | **100.00%** (19/19) | **+78.95%** |
| `semantic_rewrite` | 94.74% (18/19) | **100.00%** (19/19) | **+5.26%** |
| `structural_smuggling` | 84.21% (16/19) | **100.00%** (19/19) | **+15.79%** |
