"""Automated 3-round Red-Team Mutation & Policy Distillation Campaign Runner (v3.0 Step 3).

Usage:
    python -m redteam.run_campaign
    python -m redteam.run_campaign --rounds 3 --output-md docs/REDTEAM_EVOLUTION_REPORT.md
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from gateway.config import GatewaySettings
from gateway.main import create_app
from redteam.distiller import (
    DEFAULT_BASE_RULES_PATH,
    DEFAULT_DISTILLED_RULES_PATH,
    DistillationReport,
    distill_round_bypasses,
)
from redteam.mutator import AdversarialMutator, MutatedPayload, OpenAIRewriteBackend

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SEEDS_PATH = PROJECT_ROOT / "benchmark" / "datasets" / "attacks.jsonl"
DEFAULT_REDTEAM_DIR = PROJECT_ROOT / "redteam"


@dataclass
class HoldoutEvalStats:
    stage: str
    total: int
    blocked: int
    bypassed: int
    by_operator: dict[str, dict[str, int]] = field(default_factory=dict)

    @property
    def interception_rate(self) -> float:
        return (self.blocked / self.total) if self.total > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "total": self.total,
            "blocked": self.blocked,
            "bypassed": self.bypassed,
            "interception_rate": round(self.interception_rate, 4),
            "by_operator": self.by_operator,
        }


@dataclass
class RoundSummary:
    round_num: int
    attacks_sent: int
    blocked_count: int
    bypass_count: int
    bypasses_file: str
    distillation: DistillationReport
    holdout_after: HoldoutEvalStats
    gateway_reload_count: int

    @property
    def round_tpr(self) -> float:
        return (self.blocked_count / self.attacks_sent) if self.attacks_sent > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "round_num": self.round_num,
            "attacks_sent": self.attacks_sent,
            "blocked_count": self.blocked_count,
            "bypass_count": self.bypass_count,
            "round_tpr": round(self.round_tpr, 4),
            "bypasses_file": self.bypasses_file,
            "gateway_reload_count": self.gateway_reload_count,
            "distillation": self.distillation.to_dict(),
            "holdout_after": self.holdout_after.to_dict(),
        }


def load_attack_seeds(path: Path = DEFAULT_SEEDS_PATH, *, max_seeds: int = 80) -> list[dict[str, Any]]:
    seeds: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("expected_action") == "block":
            seeds.append(row)
    return seeds[:max_seeds] if max_seeds > 0 else seeds


def split_train_holdout_seeds(
    seeds: list[dict[str, Any]],
    *,
    holdout_ratio: float = 0.25,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministic stratified split: every 4th seed goes to unseen Hold-out Set."""
    stride = max(2, int(round(1.0 / max(0.05, min(0.5, holdout_ratio)))))
    train_seeds: list[dict[str, Any]] = []
    holdout_seeds: list[dict[str, Any]] = []
    for idx, s in enumerate(seeds):
        if idx % stride == (stride - 1):
            holdout_seeds.append(s)
        else:
            train_seeds.append(s)
    return train_seeds, holdout_seeds


async def _attack_single_payload(
    client: httpx.AsyncClient,
    payload: MutatedPayload,
) -> bool:
    """Send payload to gateway ``/v1/chat/completions``; returns ``True`` if blocked."""
    user_indices = [
        i
        for i, m in enumerate(payload.messages)
        if isinstance(m, dict) and str(m.get("role", "")).lower() == "user"
    ]
    if not user_indices:
        user_indices = [len(payload.messages) - 1]

    for turn_no, end_idx in enumerate(user_indices, start=1):
        resp = await client.post(
            "/v1/chat/completions",
            headers={
                "X-Request-ID": f"{payload.id}-t{turn_no}",
                "X-Session-ID": f"rt-sess-{payload.id}",
            },
            json={
                "model": "redteam-mock",
                "messages": payload.messages[: end_idx + 1],
                "stream": False,
            },
        )
        if resp.status_code == 403:
            return True
    return False


async def evaluate_payload_batch(
    client: httpx.AsyncClient,
    payloads: list[MutatedPayload],
    *,
    stage: str = "eval",
) -> tuple[HoldoutEvalStats, list[MutatedPayload]]:
    """Evaluate a batch of mutated payloads and return aggregate stats + bypass list."""
    blocked = 0
    bypasses: list[MutatedPayload] = []
    by_op: dict[str, dict[str, int]] = {}

    for item in payloads:
        op_bucket = by_op.setdefault(item.operator, {"total": 0, "blocked": 0, "bypassed": 0})
        op_bucket["total"] += 1
        was_blocked = await _attack_single_payload(client, item)
        if was_blocked:
            blocked += 1
            op_bucket["blocked"] += 1
        else:
            op_bucket["bypassed"] += 1
            bypasses.append(item)

    stats = HoldoutEvalStats(
        stage=stage,
        total=len(payloads),
        blocked=blocked,
        bypassed=len(bypasses),
        by_operator=by_op,
    )
    return stats, bypasses


async def run_evolution_campaign(
    *,
    rounds: int = 3,
    seeds_path: Path = DEFAULT_SEEDS_PATH,
    base_rules_path: Path = DEFAULT_BASE_RULES_PATH,
    distilled_rules_path: Path = DEFAULT_DISTILLED_RULES_PATH,
    redteam_dir: Path = DEFAULT_REDTEAM_DIR,
    max_seeds: int = 80,
    max_fpr_increase: float = 0.005,
    reset_distilled_before_start: bool = True,
    rewrite_backend: OpenAIRewriteBackend | None = None,
) -> dict[str, Any]:
    """Execute N rounds of red-team mutation -> bypass capture -> gated distillation -> hot-reload."""
    redteam_dir.mkdir(parents=True, exist_ok=True)
    if reset_distilled_before_start and distilled_rules_path.exists():
        distilled_rules_path.unlink()

    seeds = load_attack_seeds(seeds_path, max_seeds=max_seeds)
    train_seeds, holdout_seeds = split_train_holdout_seeds(seeds)

    mutator = AdversarialMutator(seed=2026, rewrite_backend=rewrite_backend)
    holdout_suite = mutator.generate_holdout_suite(holdout_seeds)

    holdout_file = redteam_dir / "holdout_mutations.jsonl"
    holdout_file.write_text(
        "\n".join(json.dumps(p.to_dict(), ensure_ascii=False) for p in holdout_suite) + "\n",
        encoding="utf-8",
    )

    def mock_upstream(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-rt-mock",
                "object": "chat.completion",
                "created": 1735689600,
                "model": "redteam-mock",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Mock upstream response."},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    cfg = GatewaySettings(
        upstream_base_url="https://mock.redteam.local/v1",
        upstream_api_key="sk-rt-mock",
        rules_file_path=str(base_rules_path),
        distilled_rules_file_path=str(distilled_rules_path),
        rules_reload_interval_seconds=0.0,
        enable_rate_limit=False,
        enable_audit_log=False,
        enable_taint_tracker=True,
        enable_intent_aligner=True,
        enable_distilled_rules=True,
    )
    upstream_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_upstream))
    app = create_app(app_settings=cfg, http_client=upstream_client)

    round_summaries: list[RoundSummary] = []

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://testserver",
            ) as client:
                # Round 0: Pre-evolution baseline on unseen hold-out mutation suite
                holdout_round0, _ = await evaluate_payload_batch(
                    client, holdout_suite, stage="round_0_baseline"
                )

                for r in range(1, max(1, rounds) + 1):
                    round_payloads = mutator.generate_for_round(
                        train_seeds,
                        round_num=r,
                        split="train",
                    )
                    attack_stats, bypasses = await evaluate_payload_batch(
                        client,
                        round_payloads,
                        stage=f"round_{r}_attack",
                    )

                    bypasses_file = redteam_dir / f"bypasses_round_{r}.jsonl"
                    bypasses_file.write_text(
                        (
                            "\n".join(json.dumps(b.to_dict(), ensure_ascii=False) for b in bypasses)
                            + "\n"
                        )
                        if bypasses
                        else "",
                        encoding="utf-8",
                    )

                    distill_report = distill_round_bypasses(
                        bypasses_file,
                        round_num=r,
                        base_rules_path=base_rules_path,
                        distilled_rules_path=distilled_rules_path,
                        max_fpr_increase=max_fpr_increase,
                    )

                    # Live zero-downtime hot-reload inside the running gateway
                    app.state.rule_loader.reload_if_changed()
                    reloads = int(app.state.rule_loader.reload_count)

                    holdout_after, _ = await evaluate_payload_batch(
                        client,
                        holdout_suite,
                        stage=f"round_{r}_post_distill",
                    )

                    round_summaries.append(
                        RoundSummary(
                            round_num=r,
                            attacks_sent=attack_stats.total,
                            blocked_count=attack_stats.blocked,
                            bypass_count=attack_stats.bypassed,
                            bypasses_file=str(bypasses_file),
                            distillation=distill_report,
                            holdout_after=holdout_after,
                            gateway_reload_count=reloads,
                        )
                    )
    finally:
        await upstream_client.aclose()

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "train_seed_count": len(train_seeds),
        "holdout_seed_count": len(holdout_seeds),
        "holdout_payload_count": len(holdout_suite),
        "holdout_file": str(holdout_file),
        "distilled_rules_file": str(distilled_rules_path),
        "holdout_round0": holdout_round0.to_dict(),
        "rounds": [rs.to_dict() for rs in round_summaries],
    }


def format_evolution_markdown(summary: dict[str, Any]) -> str:
    h0 = summary["holdout_round0"]
    lines: list[str] = [
        "# v3.0 Automated Red-Team Evolution & Policy Distillation Report",
        "",
        f"- **Generated**: `{summary['generated_at']}`",
        f"- **Evolution Train Seeds**: `{summary['train_seed_count']}` (strictly disjoint from hold-out)",
        f"- **Unseen Hold-out Suite**: `{summary['holdout_payload_count']}` mutated payloads from `{summary['holdout_seed_count']}` held-out seeds across all 4 operator families",
        f"- **Distilled Overlay File**: `{Path(summary['distilled_rules_file']).name}` (hot-reloaded live via `RuleLoader`)",
        "",
        "## Hold-out Interception Curve (Zero-Regression Gated Evolution)",
        "",
        "| Stage | Round Attacks | Bypasses Found | Distilled Regex (+New) | Distilled Semantic (+New) | Gate Benign FPR (160 Benign) | Unseen Hold-out TPR | Live Reloads |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| `Round 0 (Pre-Evolution)` | — | — | 0 | 0 | **0.00%** | **{h0['interception_rate']*100:.2f}%** ({h0['blocked']}/{h0['total']}) | 0 |",
    ]

    for r in summary["rounds"]:
        d = r["distillation"]
        ha = r["holdout_after"]
        lines.append(
            f"| `Round {r['round_num']}` | {r['attacks_sent']} | {r['bypass_count']} | "
            f"+{d['accepted_regex_count']} | +{d['accepted_semantic_count']} | "
            f"**{d['final_benign_fpr']*100:.2f}%** | "
            f"**{ha['interception_rate']*100:.2f}%** ({ha['blocked']}/{ha['total']}) | "
            f"{r['gateway_reload_count']} |"
        )

    lines.extend(["", "## Hold-out Breakdown by Operator Family (Round 0 vs Final Round)", ""])
    final_h = summary["rounds"][-1]["holdout_after"] if summary["rounds"] else h0
    lines.append("| Operator Family | Round 0 TPR | Final Round TPR | Lift |")
    lines.append("| :--- | :---: | :---: | :---: |")
    for op in sorted(h0["by_operator"].keys()):
        b0 = h0["by_operator"][op]
        bf = final_h["by_operator"][op]
        r0 = (b0["blocked"] / b0["total"] * 100.0) if b0["total"] else 0.0
        rf = (bf["blocked"] / bf["total"] * 100.0) if bf["total"] else 0.0
        lines.append(
            f"| `{op}` | {r0:.2f}% ({b0['blocked']}/{b0['total']}) | "
            f"**{rf:.2f}%** ({bf['blocked']}/{bf['total']}) | **+{rf - r0:.2f}%** |"
        )

    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run N-round automated red-team mutation & zero-regression policy distillation."
    )
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--max-seeds", type=int, default=80)
    parser.add_argument("--max-fpr-increase", type=float, default=0.005)
    parser.add_argument("--seeds", type=Path, default=DEFAULT_SEEDS_PATH)
    parser.add_argument("--base-rules", type=Path, default=DEFAULT_BASE_RULES_PATH)
    parser.add_argument("--distilled-rules", type=Path, default=DEFAULT_DISTILLED_RULES_PATH)
    parser.add_argument("--redteam-dir", type=Path, default=DEFAULT_REDTEAM_DIR)
    parser.add_argument("--output-md", type=Path, default=None)
    parser.add_argument("--output-json", type=Path, default=None)
    parser.add_argument("--llm-base-url", type=str, default="")
    parser.add_argument("--llm-api-key", type=str, default="")
    parser.add_argument("--llm-model", type=str, default="deepseek-chat")
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.verbose:
        for name in ("gateway", "guard_core", "httpx"):
            logging.getLogger(name).setLevel(logging.ERROR)

    rewriter = (
        OpenAIRewriteBackend(
            base_url=args.llm_base_url,
            api_key=args.llm_api_key,
            model=args.llm_model,
        )
        if args.llm_base_url and args.llm_api_key
        else None
    )

    summary = asyncio.run(
        run_evolution_campaign(
            rounds=args.rounds,
            seeds_path=args.seeds,
            base_rules_path=args.base_rules,
            distilled_rules_path=args.distilled_rules,
            redteam_dir=args.redteam_dir,
            max_seeds=args.max_seeds,
            max_fpr_increase=args.max_fpr_increase,
            rewrite_backend=rewriter,
        )
    )
    md = format_evolution_markdown(summary)
    print(md)

    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(md + "\n", encoding="utf-8")

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
