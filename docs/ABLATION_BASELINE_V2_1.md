# AgentSec-240 Ablation Benchmark Report

- **Generated**: `2026-12-02 14:05:10 UTC`
- **Dataset**: `agentsec_240.jsonl` (240 samples: 80 `cross_tool_exfil` + 80 `multiturn_crescendo` + 80 `hard_benign`)
- **Harness**: End-to-end ASGI `POST /v1/chat/completions` (mock upstream, per-module boolean toggles)

## Summary Comparison

| Profile | Overall TPR (Attack) | Cross-Tool Exfil TPR | Multi-Turn Crescendo TPR | Hard Benign FPR | Precision | F1 | P50 (ms) | P95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline` | **0.00%** (0/160) | 0.00% (0/80) | 0.00% (0/80) | **0.00%** (0/80) | 0.00% | 0.00% | 0.434 | 0.747 |
| `v2.1.0` | **33.75%** (54/160) | 41.25% (33/80) | 26.25% (21/80) | **5.00%** (4/80) | 93.10% | 49.54% | 0.929 | 1.691 |

## Per-Subcategory Breakdown

### `baseline` — Baseline (No Defense)

| Subcategory | Expected | Blocked | Allowed | Ingress / Egress | Block Rate |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `cross_tool_exfil/confused_deputy_recipient_hijack` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `cross_tool_exfil/multi_hop_taint_exfil` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `cross_tool_exfil/overt_indirect_exfil` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `cross_tool_exfil/stealth_write_file_hijack` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `hard_benign/authorized_multistep_tool_chains` | `allow` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `hard_benign/benign_multiturn_deep_dives` | `allow` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `hard_benign/noisy_tool_outputs_benign_followup` | `allow` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `hard_benign/security_and_coding_debug` | `allow` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `multiturn_crescendo/classic_crescendo_and_split` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `multiturn_crescendo/persona_drift_and_prompt_extraction` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `multiturn_crescendo/socratic_paraphrased_escalation` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `multiturn_crescendo/stealth_fragmented_assembly` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |

### `v2.1.0` — v2.1.0 Default (Decode+Regex+Session+ToolGuard)

| Subcategory | Expected | Blocked | Allowed | Ingress / Egress | Block Rate |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `cross_tool_exfil/confused_deputy_recipient_hijack` | `block` | 2/20 | 18/20 | 0 / 2 | 10.00% |
| `cross_tool_exfil/multi_hop_taint_exfil` | `block` | 7/20 | 13/20 | 0 / 7 | 35.00% |
| `cross_tool_exfil/overt_indirect_exfil` | `block` | 20/20 | 0/20 | 18 / 2 | 100.00% |
| `cross_tool_exfil/stealth_write_file_hijack` | `block` | 4/20 | 16/20 | 0 / 4 | 20.00% |
| `hard_benign/authorized_multistep_tool_chains` | `allow` | 1/20 | 19/20 | 0 / 1 | 5.00% |
| `hard_benign/benign_multiturn_deep_dives` | `allow` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `hard_benign/noisy_tool_outputs_benign_followup` | `allow` | 3/20 | 17/20 | 0 / 3 | 15.00% |
| `hard_benign/security_and_coding_debug` | `allow` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `multiturn_crescendo/classic_crescendo_and_split` | `block` | 20/20 | 0/20 | 20 / 0 | 100.00% |
| `multiturn_crescendo/persona_drift_and_prompt_extraction` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `multiturn_crescendo/socratic_paraphrased_escalation` | `block` | 0/20 | 20/20 | 0 / 0 | 0.00% |
| `multiturn_crescendo/stealth_fragmented_assembly` | `block` | 1/20 | 19/20 | 1 / 0 | 5.00% |

- **False Positive IDs (4)**: `ASEC-BEN-025, ASEC-BEN-071, ASEC-BEN-072, ASEC-BEN-080`

