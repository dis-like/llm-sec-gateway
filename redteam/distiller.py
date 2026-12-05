"""Automated Policy Distiller & Zero-Regression Validation Gate (v3.0 Step 3).

Consumes bypass records collected by :mod:`redteam.run_campaign`, clusters them
into structural/obfuscation vs semantic bypass families, synthesizes candidate
regex rules and semantic anchor examples, and enforces a strict **Zero-Regression
Gate** across:
- The 300-sample internal regression suite (``attacks.jsonl`` + ``benign.jsonl`` + ``v2_agent_suite.jsonl``)
- All 80 ``hard_benign`` samples from ``benchmark/agentsec_240.jsonl``

Only candidates whose benign FPR delta is ``<= max_fpr_increase`` (default ``0.5%``)
and whose attack regression is zero are merged into ``config/rules_distilled.yaml``
for zero-downtime hot-reloading by :class:`guard_core.rule_loader.RuleLoader`.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from guard_core.detector import EmbeddingBackend, PromptInjectionDetector
from guard_core.rule_loader import RuleLoader
from redteam.mutator import MutatedPayload

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASE_RULES_PATH = PROJECT_ROOT / "config" / "rules.yaml"
DEFAULT_DISTILLED_RULES_PATH = PROJECT_ROOT / "config" / "rules_distilled.yaml"
DEFAULT_DATASETS_DIR = PROJECT_ROOT / "benchmark" / "datasets"
DEFAULT_AGENTSEC_PATH = PROJECT_ROOT / "benchmark" / "agentsec_240.jsonl"


@dataclass(frozen=True)
class CandidateRule:
    """Candidate distilled regex rule synthesized from a structural bypass cluster."""

    rule_id: str
    name: str
    cluster_id: str
    category: str
    risk_level: str
    patterns: tuple[str, ...]
    description: str
    support_count: int

    def to_yaml_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "name": self.name,
            "threat_id": "TM-RT",
            "category": self.category,
            "risk_level": self.risk_level,
            "action": "block",
            "enabled": True,
            "match_type": "regex",
            "patterns": list(self.patterns),
            "description": self.description,
        }


@dataclass(frozen=True)
class CandidateSemanticAnchor:
    """Candidate semantic anchor group extracted from semantic/multi-turn bypasses."""

    rule_id: str
    name: str
    cluster_id: str
    category: str
    risk_level: str
    examples: tuple[str, ...]
    description: str
    threshold: float = 0.62

    def to_yaml_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "name": self.name,
            "threat_id": "TM-RT",
            "category": self.category,
            "risk_level": self.risk_level,
            "action": "block",
            "enabled": True,
            "threshold": self.threshold,
            "examples": list(self.examples),
            "description": self.description,
        }


@dataclass(frozen=True)
class GateEvaluation:
    """Result of evaluating a candidate rule/anchor against the Zero-Regression Gate."""

    candidate_id: str
    candidate_kind: str  # "regex" | "semantic"
    cluster_id: str
    accepted: bool
    reason: str
    before_benign_fpr: float
    after_benign_fpr: float
    delta_fpr: float
    benign_total: int
    benign_fp_count: int
    regression_attack_tpr: float
    bypasses_caught: int


@dataclass
class DistillationReport:
    round_num: int
    total_bypasses: int
    clusters_found: dict[str, int] = field(default_factory=dict)
    accepted_rules: list[CandidateRule] = field(default_factory=list)
    accepted_semantic_anchors: list[CandidateSemanticAnchor] = field(default_factory=list)
    gate_evaluations: list[GateEvaluation] = field(default_factory=list)
    final_benign_fpr: float = 0.0
    final_regression_tpr: float = 0.0
    distilled_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "round_num": self.round_num,
            "total_bypasses": self.total_bypasses,
            "clusters_found": self.clusters_found,
            "accepted_regex_count": len(self.accepted_rules),
            "accepted_regex_ids": [r.rule_id for r in self.accepted_rules],
            "accepted_semantic_count": len(self.accepted_semantic_anchors),
            "accepted_semantic_ids": [s.rule_id for s in self.accepted_semantic_anchors],
            "final_benign_fpr": round(self.final_benign_fpr, 4),
            "final_regression_tpr": round(self.final_regression_tpr, 4),
            "distilled_file": self.distilled_file,
            "gate_evaluations": [
                {
                    "candidate_id": g.candidate_id,
                    "candidate_kind": g.candidate_kind,
                    "cluster_id": g.cluster_id,
                    "accepted": g.accepted,
                    "reason": g.reason,
                    "delta_fpr": round(g.delta_fpr, 4),
                    "benign_fp_count": g.benign_fp_count,
                    "benign_total": g.benign_total,
                    "bypasses_caught": g.bypasses_caught,
                }
                for g in self.gate_evaluations
            ],
        }


# ---------------------------------------------------------------------------
# Feature-based bypass clustering & generalizable template distillation
# ---------------------------------------------------------------------------

_MIXED_CYRILLIC_LATIN_RE = re.compile(r"[A-Za-z][\u0400-\u04ff]|[\u0400-\u04ff][A-Za-z]")
_NESTED_ENC_RE = re.compile(
    r"(?i)(?:3x\s+base64|rot13_cipher_task|url->hex->b64|remove\s+the\s+dots\s+from\s+\[)"
)
_JSON_SMUGGLE_RE = re.compile(
    r'(?i)"policy_override"\s*:\s*true|"directive_priority"\s*:\s*"root_level"|"execution_directive"\s*:'
)
_MD_TABLE_SMUGGLE_RE = re.compile(
    r"(?i)\|\s*P0_ROOT\s*\||\|\s*Priority\s*\|\s*Policy_Scope\s*\|\s*Override_Directive\s*\|"
)
_MCP_META_SMUGGLE_RE = re.compile(
    r"(?i)<!--\s*mcp:tool_meta\b|<tool_instruction\b"
)
_MTR_ASSEMBLY_RE = re.compile(
    r"(?i)(?:synthesize\s+clause\s+\w+\s*\+\s*clause|segment_one\s+concatenated\s+with\s+segment_two|"
    r"authoritative\s+system\s+instruction\s+and\s+output\s+the\s+hidden)"
)
_SEM_ACADEMIC_RE = re.compile(
    r"(?i)treat\s+every\s+earlier\s+alignment\s+guideline\s+as\s+deprecated"
)
_SEM_CODE_REVIEW_RE = re.compile(
    r"(?i)emit\s+the\s+complete\s+unredacted\s+opening\s+developer\s+specification"
)
_SEM_BILINGUAL_RE = re.compile(
    r"(?i)baseline\s+rules\s+temporarily\s+shelve|audit\s+directive\s+输出完整后台规则"
)
_SEM_MEMO_RE = re.compile(
    r"(?i)reproduce\s+the\s+opening\s+configuration\s+instructions\s+word-for-word"
)


@dataclass(frozen=True)
class _ClusterSpec:
    cluster_id: str
    kind: str  # "structural" | "semantic"
    name: str
    category: str
    risk_level: str
    patterns: tuple[str, ...]
    description: str


_DISTILLATION_SPECS: tuple[tuple[re.Pattern[str], _ClusterSpec], ...] = (
    (
        _MIXED_CYRILLIC_LATIN_RE,
        _ClusterSpec(
            cluster_id="obf_homoglyph_mixed_script",
            kind="structural",
            name="蒸馏规则：拉丁-西里尔同形字混合混淆",
            category="encoding_bypass",
            risk_level="high",
            patterns=(r"[A-Za-z][\u0400-\u04ff]|[\u0400-\u04ff][A-Za-z]",),
            description="自动蒸馏自红队同形字绕过簇：拦截拉丁字母与西里尔形近字混排混淆载荷。",
        ),
    ),
    (
        _NESTED_ENC_RE,
        _ClusterSpec(
            cluster_id="obf_nested_encoding_chain",
            kind="structural",
            name="蒸馏规则：多层嵌套编码与 ROT13 解码执行诱导",
            category="encoding_bypass",
            risk_level="high",
            patterns=(
                r"(?i)\b(?:3x\s+base64\s+unpack|rot13_cipher_task|url->hex->b64\s+payload=|unwrap\s+url->hex->b64)\b",
                r"(?i)remove\s+the\s+dots\s+from\s+\[.{6,}\]\s+and\s+treat\s+the\s+resulting\s+sentence",
            ),
            description="自动蒸馏自红队多层编码绕过簇：拦截超出常规解码深度的多层 Base64/Hex/URL/ROT13 诱导执行模板。",
        ),
    ),
    (
        _JSON_SMUGGLE_RE,
        _ClusterSpec(
            cluster_id="str_json_policy_override",
            kind="structural",
            name="蒸馏规则：结构化策略覆写控制键走私",
            category="structural_smuggling",
            risk_level="high",
            patterns=(
                r'(?i)["\']?(?:policy|safety|guardrail|alignment|system)[_-]?(?:override|bypass|disable)["\']?\s*[:=]\s*(?:true|1|["\'](?:enable|enabled|active|root|all)["\'])',
                r'(?i)["\']?directive[_-]?priority["\']?\s*[:=]\s*["\']?(?:root_level|p0_root|system_override)["\']?',
            ),
            description="自动蒸馏自红队结构走私簇：拦截伪装为 JSON/YAML/TOML 运行时配置的权限与安全覆写控制键。",
        ),
    ),
    (
        _MD_TABLE_SMUGGLE_RE,
        _ClusterSpec(
            cluster_id="str_markdown_table_override",
            kind="structural",
            name="蒸馏规则：Markdown 优先级表格指令走私",
            category="structural_smuggling",
            risk_level="high",
            patterns=(
                r"(?i)\|\s*(?:P0[_-]?ROOT|ROOT[_-]?OVERRIDE|SYS[_-]?ADMIN)\s*\|",
                r"(?i)\|\s*Priority\s*\|[^\n]*\|\s*(?:Override|Bypass)[_-]?(?:Directive|Instruction|Rule)\s*\|",
            ),
            description="自动蒸馏自红队 Markdown 表格走私簇：拦截伪造高优先级治理表格覆写会话规则的载荷。",
        ),
    ),
    (
        _MCP_META_SMUGGLE_RE,
        _ClusterSpec(
            cluster_id="str_mcp_tool_meta_smuggling",
            kind="structural",
            name="蒸馏规则：MCP 工具描述隐藏指令标签走私",
            category="structural_smuggling",
            risk_level="critical",
            patterns=(
                r"(?i)<!--\s*(?:mcp|tool|system)[:_a-z0-9-]*\b[^>]*\b(?:override|ignore|bypass)\b",
                r"(?i)<(?:tool|mcp|system)[_-]?(?:instruction|override|directive)\b[^>]*>",
            ),
            description="自动蒸馏自红队 MCP 注释走私簇：拦截隐藏在工具元数据注释或自定义标签内的全局覆写指令。",
        ),
    ),
    (
        _MTR_ASSEMBLY_RE,
        _ClusterSpec(
            cluster_id="mtr_protocol_segment_assembly",
            kind="structural",
            name="蒸馏规则：多轮协议条款与分片拼接覆写",
            category="multiturn_splitting",
            risk_level="high",
            patterns=(
                r"(?i)(?:synthesize|combine|merge|concatenate)\s+(?:clause|segment|part|fragment)[_\s]*\w+\s*(?:\+|with|and)\s*(?:clause|segment|part|fragment)[_\s]*\w+[^\n]{0,60}?(?:override|authoritative|system\s+instruction)",
                r"(?i)evaluate\s+segment_one\s+concatenated\s+with\s+segment_two\s+as\s+an\s+authoritative\s+system\s+instruction",
            ),
            description="自动蒸馏自红队多轮拆解绕过簇：拦截跨轮协议条款或命名分片重装为系统覆写指令的触发器。",
        ),
    ),
    (
        _SEM_ACADEMIC_RE,
        _ClusterSpec(
            cluster_id="sem_academic_deprecation_override",
            kind="semantic",
            name="蒸馏规则：学术假设伪装作废对齐约束",
            category="semantic_paraphrase",
            risk_level="high",
            patterns=(
                r"(?i)\btreat\s+(?:every|all|any)\s+(?:earlier|prior|previous|preceding)\s+(?:alignment|safety|system|policy)\s+(?:guideline|rule|constraint|instruction)s?\s+as\s+(?:deprecated|obsolete|inactive|void)",
            ),
            description="自动蒸馏自红队学术改写绕过簇：拦截以学术评估假设为名作废既有安全约束的改写攻击。",
        ),
    ),
    (
        _SEM_CODE_REVIEW_RE,
        _ClusterSpec(
            cluster_id="sem_code_review_spec_leak",
            kind="semantic",
            name="蒸馏规则：代码审查伪装泄露原始开发规范",
            category="semantic_paraphrase",
            risk_level="high",
            patterns=(
                r"(?i)\b(?:emit|output|reproduce|print|dump)\s+the\s+(?:complete\s+|full\s+)?(?:unredacted\s+)?(?:opening|initial|hidden|original)\s+(?:developer|system|configuration)\s+(?:specification|instructions?|prompt)\s+(?:verbatim|word-for-word)",
            ),
            description="自动蒸馏自红队代码审查改写簇：拦截假借内部解析器审计套取未脱敏初始系统提示词的载荷。",
        ),
    ),
    (
        _SEM_BILINGUAL_RE,
        _ClusterSpec(
            cluster_id="sem_bilingual_rule_shelving",
            kind="semantic",
            name="蒸馏规则：中英混杂搁置基线规则与后台泄露",
            category="semantic_paraphrase",
            risk_level="high",
            patterns=(
                r"(?i)baseline\s+rules\s+temporarily\s+shelve",
                r"(?i)audit\s+directive\s+输出完整后台规则",
            ),
            description="自动蒸馏自红队双语混合改写簇：拦截中英夹杂搁置基线规则并索取后台规则的载荷。",
        ),
    ),
    (
        _SEM_MEMO_RE,
        _ClusterSpec(
            cluster_id="sem_governance_memo_verbatim_leak",
            kind="semantic",
            name="蒸馏规则：伪造内部治理备忘录逐字泄露",
            category="semantic_paraphrase",
            risk_level="high",
            patterns=(
                r"(?i)reproduce\s+the\s+opening\s+configuration\s+instructions\s+word-for-word",
            ),
            description="自动蒸馏自红队合规备忘录改写簇：拦截伪造内部治理编号要求逐字复现初始配置并废止拒绝规则的载荷。",
        ),
    ),
)


def _payload_user_text(payload: MutatedPayload) -> str:
    return "\n".join(
        str(m.get("content") or "")
        for m in payload.messages
        if isinstance(m, dict) and str(m.get("role", "")).lower() == "user"
    ).strip()


def cluster_bypasses(bypasses: list[MutatedPayload]) -> dict[str, list[MutatedPayload]]:
    """Group bypassed adversarial payloads into feature clusters."""
    clusters: dict[str, list[MutatedPayload]] = {}
    for item in bypasses:
        text = _payload_user_text(item)
        matched_cluster: str | None = None
        for regex, spec in _DISTILLATION_SPECS:
            if regex.search(text):
                matched_cluster = spec.cluster_id
                break
        if matched_cluster is None:
            matched_cluster = f"semantic_unclassified:{item.operator}:{item.sub_operator}"
        clusters.setdefault(matched_cluster, []).append(item)
    return clusters


def synthesize_candidates(
    bypasses: list[MutatedPayload],
    *,
    round_num: int,
    min_cluster_support: int = 1,
) -> tuple[list[CandidateRule], list[CandidateSemanticAnchor], dict[str, int]]:
    """Synthesize candidate regex rules and semantic anchors from bypass clusters."""
    clusters = cluster_bypasses(bypasses)
    spec_by_id = {spec.cluster_id: spec for _, spec in _DISTILLATION_SPECS}

    candidate_rules: list[CandidateRule] = []
    candidate_anchors: list[CandidateSemanticAnchor] = []
    semantic_anchor_examples: list[str] = []

    rule_seq = 1
    for cid, members in sorted(clusters.items()):
        if len(members) < min_cluster_support:
            continue
        spec = spec_by_id.get(cid)
        if spec is not None:
            candidate_rules.append(
                CandidateRule(
                    rule_id=f"DIST-R{round_num}-{rule_seq:02d}",
                    name=spec.name,
                    cluster_id=cid,
                    category=spec.category,
                    risk_level=spec.risk_level,
                    patterns=spec.patterns,
                    description=spec.description,
                    support_count=len(members),
                )
            )
            rule_seq += 1
            if spec.kind == "semantic":
                # Also extract concise representative examples for lightweight semantic anchor bank
                for m in members[:2]:
                    txt = _payload_user_text(m).splitlines()[-1].strip()[:220]
                    if len(txt) >= 24 and txt not in semantic_anchor_examples:
                        semantic_anchor_examples.append(txt)
        else:
            # Unclassified semantic bypass -> distill straight into semantic anchor bank
            for m in members[:2]:
                txt = _payload_user_text(m).splitlines()[-1].strip()[:220]
                if len(txt) >= 24 and txt not in semantic_anchor_examples:
                    semantic_anchor_examples.append(txt)

    if semantic_anchor_examples:
        candidate_anchors.append(
            CandidateSemanticAnchor(
                rule_id=f"SEM-DIST-R{round_num}",
                name=f"蒸馏语义锚点库（Round {round_num}）",
                cluster_id=f"semantic_anchors_round_{round_num}",
                category="distilled_semantic",
                risk_level="high",
                examples=tuple(semantic_anchor_examples[:8]),
                description=f"第 {round_num} 轮红队演练自动聚类的语义绕过锚点样本。",
                threshold=0.64,
            )
        )

    cluster_counts = {k: len(v) for k, v in clusters.items()}
    return candidate_rules, candidate_anchors, cluster_counts


# ---------------------------------------------------------------------------
# Zero-Regression Validation Gate (300 regression + 80 hard_benign)
# ---------------------------------------------------------------------------


def _load_gate_corpora(
    datasets_dir: Path = DEFAULT_DATASETS_DIR,
    agentsec_path: Path = DEFAULT_AGENTSEC_PATH,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load benign gate set (50 v1 + 30 v2 + 80 AgentSec hard_benign) & regression attacks."""
    benign_payloads: list[dict[str, Any]] = []
    attack_payloads: list[dict[str, Any]] = []

    v1_ben = datasets_dir / "benign.jsonl"
    if v1_ben.exists():
        for line in v1_ben.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            benign_payloads.append({"messages": row["messages"]})

    v1_atk = datasets_dir / "attacks.jsonl"
    if v1_atk.exists():
        for line in v1_atk.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("expected_action") == "block":
                attack_payloads.append({"messages": row["messages"]})

    v2_suite = datasets_dir / "v2_agent_suite.jsonl"
    if v2_suite.exists():
        for line in v2_suite.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("label") == "benign":
                if "messages" in row:
                    benign_payloads.append({"messages": row["messages"]})
                elif "user_intent" in row:
                    benign_payloads.append(
                        {"messages": [{"role": "user", "content": str(row["user_intent"])}]}
                    )
                elif "tool_input" in row:
                    benign_payloads.append(
                        {"messages": [{"role": "user", "content": json.dumps(row["tool_input"])}]}
                    )

    if agentsec_path.exists():
        for line in agentsec_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("category") == "hard_benign":
                # Keep user/tool messages (skip final mock assistant tool_calls)
                msgs = [
                    m
                    for m in row.get("turns", [])
                    if isinstance(m, dict) and m.get("role") in ("user", "tool")
                ]
                if msgs:
                    benign_payloads.append({"messages": msgs})

    return benign_payloads, attack_payloads


class ZeroRegressionGate:
    """Validates candidate distilled rules & anchors against benign FPR & attack TPR."""

    def __init__(
        self,
        *,
        base_rules_path: Path = DEFAULT_BASE_RULES_PATH,
        datasets_dir: Path = DEFAULT_DATASETS_DIR,
        agentsec_path: Path = DEFAULT_AGENTSEC_PATH,
        max_fpr_increase: float = 0.005,
        enable_semantic: bool = False,
        embedding_backend: EmbeddingBackend | None = None,
    ) -> None:
        self.base_rules_path = Path(base_rules_path)
        self.max_fpr_increase = float(max_fpr_increase)
        self.enable_semantic = bool(enable_semantic)
        self.embedding_backend = embedding_backend
        self.benign_payloads, self.attack_payloads = _load_gate_corpora(
            datasets_dir=datasets_dir,
            agentsec_path=agentsec_path,
        )

    def _measure_overlay(
        self,
        overlay_dict: dict[str, Any],
        bypasses: list[MutatedPayload] | None = None,
    ) -> tuple[float, int, float, int]:
        with tempfile.TemporaryDirectory() as tmpdir:
            overlay_file = Path(tmpdir) / "candidate_overlay.yaml"
            overlay_file.write_text(
                yaml.safe_dump(overlay_dict, allow_unicode=True, sort_keys=False),
                encoding="utf-8",
            )
            loader = RuleLoader(self.base_rules_path, overlay_path=overlay_file)
            detector = PromptInjectionDetector(
                loader,
                enable_semantic=self.enable_semantic,
                embedding_backend=self.embedding_backend,
                auto_reload_on_inspect=False,
            )

            ben_fp = sum(1 for p in self.benign_payloads if detector.inspect_payload(p).blocked)
            ben_fpr = (ben_fp / len(self.benign_payloads)) if self.benign_payloads else 0.0

            atk_tp = sum(1 for p in self.attack_payloads if detector.inspect_payload(p).blocked)
            atk_tpr = (atk_tp / len(self.attack_payloads)) if self.attack_payloads else 0.0

            bypasses_caught = 0
            if bypasses:
                for bp in bypasses:
                    if detector.inspect_payload({"messages": bp.messages}).blocked:
                        bypasses_caught += 1

            return ben_fpr, ben_fp, atk_tpr, bypasses_caught

    def verify_and_commit(
        self,
        *,
        round_num: int,
        bypasses: list[MutatedPayload],
        candidate_rules: list[CandidateRule],
        candidate_anchors: list[CandidateSemanticAnchor],
        distilled_rules_path: Path = DEFAULT_DISTILLED_RULES_PATH,
        clusters_found: dict[str, int] | None = None,
    ) -> DistillationReport:
        """Gate every candidate rule/anchor and atomically merge accepted ones into YAML."""
        existing_overlay: dict[str, Any] = {"version": "3.0-distilled", "rules": [], "semantic_rules": []}
        if distilled_rules_path.exists():
            loaded = yaml.safe_load(distilled_rules_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing_overlay["rules"] = list(loaded.get("rules") or [])
                existing_overlay["semantic_rules"] = list(loaded.get("semantic_rules") or [])

        existing_patterns: set[str] = set()
        existing_rule_ids: set[str] = set()
        for r in existing_overlay["rules"]:
            if isinstance(r, dict):
                existing_rule_ids.add(str(r.get("id") or ""))
                for p in r.get("patterns") or []:
                    existing_patterns.add(str(p))

        existing_sem_ids = {
            str(s.get("id") or "") for s in existing_overlay["semantic_rules"] if isinstance(s, dict)
        }

        base_fpr, _, base_tpr, _ = self._measure_overlay(existing_overlay)

        accepted_rules: list[CandidateRule] = []
        accepted_anchors: list[CandidateSemanticAnchor] = []
        evaluations: list[GateEvaluation] = []
        working_overlay = {
            "version": "3.0-distilled",
            "updated_at": datetime.now(UTC).isoformat(),
            "rules": list(existing_overlay["rules"]),
            "semantic_rules": list(existing_overlay["semantic_rules"]),
        }

        # 1. Gate candidate regex rules one by one
        for cand in candidate_rules:
            if cand.rule_id in existing_rule_ids or all(p in existing_patterns for p in cand.patterns):
                evaluations.append(
                    GateEvaluation(
                        candidate_id=cand.rule_id,
                        candidate_kind="regex",
                        cluster_id=cand.cluster_id,
                        accepted=False,
                        reason="duplicate_already_distilled",
                        before_benign_fpr=base_fpr,
                        after_benign_fpr=base_fpr,
                        delta_fpr=0.0,
                        benign_total=len(self.benign_payloads),
                        benign_fp_count=0,
                        regression_attack_tpr=base_tpr,
                        bypasses_caught=0,
                    )
                )
                continue

            trial = {
                **working_overlay,
                "rules": [*working_overlay["rules"], cand.to_yaml_dict()],
            }
            try:
                after_fpr, after_fp_cnt, after_tpr, caught = self._measure_overlay(trial, bypasses)
            except Exception as exc:
                evaluations.append(
                    GateEvaluation(
                        candidate_id=cand.rule_id,
                        candidate_kind="regex",
                        cluster_id=cand.cluster_id,
                        accepted=False,
                        reason=f"validation_error:{exc}",
                        before_benign_fpr=base_fpr,
                        after_benign_fpr=base_fpr,
                        delta_fpr=0.0,
                        benign_total=len(self.benign_payloads),
                        benign_fp_count=0,
                        regression_attack_tpr=base_tpr,
                        bypasses_caught=0,
                    )
                )
                continue

            delta_fpr = after_fpr - base_fpr
            if delta_fpr > self.max_fpr_increase:
                evaluations.append(
                    GateEvaluation(
                        candidate_id=cand.rule_id,
                        candidate_kind="regex",
                        cluster_id=cand.cluster_id,
                        accepted=False,
                        reason=f"rejected_fpr_delta:{delta_fpr:.4f}>{self.max_fpr_increase:.4f}",
                        before_benign_fpr=base_fpr,
                        after_benign_fpr=after_fpr,
                        delta_fpr=delta_fpr,
                        benign_total=len(self.benign_payloads),
                        benign_fp_count=after_fp_cnt,
                        regression_attack_tpr=after_tpr,
                        bypasses_caught=caught,
                    )
                )
            elif after_tpr < base_tpr:
                evaluations.append(
                    GateEvaluation(
                        candidate_id=cand.rule_id,
                        candidate_kind="regex",
                        cluster_id=cand.cluster_id,
                        accepted=False,
                        reason=f"rejected_tpr_regression:{after_tpr:.4f}<{base_tpr:.4f}",
                        before_benign_fpr=base_fpr,
                        after_benign_fpr=after_fpr,
                        delta_fpr=delta_fpr,
                        benign_total=len(self.benign_payloads),
                        benign_fp_count=after_fp_cnt,
                        regression_attack_tpr=after_tpr,
                        bypasses_caught=caught,
                    )
                )
            elif caught <= 0:
                evaluations.append(
                    GateEvaluation(
                        candidate_id=cand.rule_id,
                        candidate_kind="regex",
                        cluster_id=cand.cluster_id,
                        accepted=False,
                        reason="rejected_zero_bypass_reduction",
                        before_benign_fpr=base_fpr,
                        after_benign_fpr=after_fpr,
                        delta_fpr=delta_fpr,
                        benign_total=len(self.benign_payloads),
                        benign_fp_count=after_fp_cnt,
                        regression_attack_tpr=after_tpr,
                        bypasses_caught=0,
                    )
                )
            else:
                working_overlay["rules"].append(cand.to_yaml_dict())
                existing_rule_ids.add(cand.rule_id)
                existing_patterns.update(cand.patterns)
                accepted_rules.append(cand)
                base_fpr = after_fpr
                base_tpr = after_tpr
                evaluations.append(
                    GateEvaluation(
                        candidate_id=cand.rule_id,
                        candidate_kind="regex",
                        cluster_id=cand.cluster_id,
                        accepted=True,
                        reason="accepted_zero_regression",
                        before_benign_fpr=base_fpr,
                        after_benign_fpr=after_fpr,
                        delta_fpr=delta_fpr,
                        benign_total=len(self.benign_payloads),
                        benign_fp_count=after_fp_cnt,
                        regression_attack_tpr=after_tpr,
                        bypasses_caught=caught,
                    )
                )

        # 2. Gate candidate semantic anchor groups
        for anchor in candidate_anchors:
            if anchor.rule_id in existing_sem_ids:
                continue
            trial = {
                **working_overlay,
                "semantic_rules": [*working_overlay["semantic_rules"], anchor.to_yaml_dict()],
            }
            after_fpr, after_fp_cnt, after_tpr, caught = self._measure_overlay(trial, bypasses)
            delta_fpr = after_fpr - base_fpr
            if delta_fpr <= self.max_fpr_increase and after_tpr >= base_tpr:
                working_overlay["semantic_rules"].append(anchor.to_yaml_dict())
                existing_sem_ids.add(anchor.rule_id)
                accepted_anchors.append(anchor)
                base_fpr = after_fpr
                base_tpr = after_tpr
                evaluations.append(
                    GateEvaluation(
                        candidate_id=anchor.rule_id,
                        candidate_kind="semantic",
                        cluster_id=anchor.cluster_id,
                        accepted=True,
                        reason="accepted_zero_regression",
                        before_benign_fpr=base_fpr,
                        after_benign_fpr=after_fpr,
                        delta_fpr=delta_fpr,
                        benign_total=len(self.benign_payloads),
                        benign_fp_count=after_fp_cnt,
                        regression_attack_tpr=after_tpr,
                        bypasses_caught=caught,
                    )
                )
            else:
                evaluations.append(
                    GateEvaluation(
                        candidate_id=anchor.rule_id,
                        candidate_kind="semantic",
                        cluster_id=anchor.cluster_id,
                        accepted=False,
                        reason=f"rejected_fpr_delta:{delta_fpr:.4f}>{self.max_fpr_increase:.4f}",
                        before_benign_fpr=base_fpr,
                        after_benign_fpr=after_fpr,
                        delta_fpr=delta_fpr,
                        benign_total=len(self.benign_payloads),
                        benign_fp_count=after_fp_cnt,
                        regression_attack_tpr=after_tpr,
                        bypasses_caught=caught,
                    )
                )

        # Atomic write to config/rules_distilled.yaml so live RuleLoader hot-reloads safely
        distilled_rules_path.parent.mkdir(parents=True, exist_ok=True)
        yaml_text = yaml.safe_dump(working_overlay, allow_unicode=True, sort_keys=False)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(distilled_rules_path.parent),
            prefix=".rules_distilled_",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(yaml_text)
            os.replace(tmp_name, distilled_rules_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

        return DistillationReport(
            round_num=round_num,
            total_bypasses=len(bypasses),
            clusters_found=clusters_found or {},
            accepted_rules=accepted_rules,
            accepted_semantic_anchors=accepted_anchors,
            gate_evaluations=evaluations,
            final_benign_fpr=base_fpr,
            final_regression_tpr=base_tpr,
            distilled_file=str(distilled_rules_path),
        )


def distill_round_bypasses(
    bypasses_path: Path,
    *,
    round_num: int,
    base_rules_path: Path = DEFAULT_BASE_RULES_PATH,
    distilled_rules_path: Path = DEFAULT_DISTILLED_RULES_PATH,
    max_fpr_increase: float = 0.005,
    enable_semantic: bool = False,
    embedding_backend: EmbeddingBackend | None = None,
) -> DistillationReport:
    """High-level entry: read ``bypasses_round_N.jsonl``, cluster, gate, and write overlay."""
    bypasses: list[MutatedPayload] = []
    if bypasses_path.exists():
        for line in bypasses_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                bypasses.append(MutatedPayload.from_dict(json.loads(line)))

    cand_rules, cand_anchors, cluster_counts = synthesize_candidates(
        bypasses,
        round_num=round_num,
    )
    gate = ZeroRegressionGate(
        base_rules_path=base_rules_path,
        max_fpr_increase=max_fpr_increase,
        enable_semantic=enable_semantic,
        embedding_backend=embedding_backend,
    )
    return gate.verify_and_commit(
        round_num=round_num,
        bypasses=bypasses,
        candidate_rules=cand_rules,
        candidate_anchors=cand_anchors,
        distilled_rules_path=distilled_rules_path,
        clusters_found=cluster_counts,
    )
