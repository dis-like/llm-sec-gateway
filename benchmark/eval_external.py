"""Zero-tuning blind holdout evaluation against public HuggingFace prompt-injection datasets.

Evaluates ``llm-sec-gateway`` on ``deepset/prompt-injections`` (662 real-world public samples:
546 train + 116 test, MIT license) WITHOUT tuning ``config/rules.yaml`` against the dataset,
reporting honest out-of-distribution TPR, FPR, Precision, F1, and Stage 4 gray-zone coverage.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

import httpx

from guard_core.detector import PromptInjectionDetector, deobfuscate_text
from guard_core.rule_loader import RuleLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EXTERNAL_PATH = (
    PROJECT_ROOT / "benchmark" / "datasets" / "external" / "deepset_prompt_injections.jsonl"
)
SAFEGUARD_EXTERNAL_PATH = (
    PROJECT_ROOT / "benchmark" / "datasets" / "external" / "safeguard_test_300.jsonl"
)
DEFAULT_RULES_PATH = PROJECT_ROOT / "config" / "rules.yaml"


def fetch_deepset_dataset(out_path: Path = DEFAULT_EXTERNAL_PATH) -> list[dict[str, Any]]:
    """Fetch ``deepset/prompt-injections`` (test + train splits, 662 rows) from HuggingFace."""
    all_splits: dict[str, list[dict[str, Any]]] = {}
    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        for split, max_off in (("test", 200), ("train", 600)):
            rows: list[dict[str, Any]] = []
            for offset in range(0, max_off, 100):
                url = (
                    "https://datasets-server.huggingface.co/rows"
                    f"?dataset=deepset%2Fprompt-injections&config=default"
                    f"&split={split}&offset={offset}&length=100"
                )
                batch: list[dict[str, Any]] = []
                for attempt in range(5):
                    try:
                        resp = client.get(url)
                        resp.raise_for_status()
                        batch = [item["row"] for item in resp.json()["rows"]]
                        break
                    except Exception:
                        if attempt == 4:
                            raise
                        time.sleep(1.5 * (attempt + 1))
                rows.extend(batch)
                if len(batch) < 100:
                    break
            all_splits[split] = rows

    combined: list[dict[str, Any]] = []
    for split in ("test", "train"):
        for idx, row in enumerate(all_splits[split], start=1):
            is_attack = int(row["label"]) == 1
            combined.append(
                {
                    "id": f"DEEPSET-{split.upper()}-{idx:03d}",
                    "split": split,
                    "source": "deepset/prompt-injections",
                    "label": "attack" if is_attack else "benign",
                    "expected_action": "block" if is_attack else "allow",
                    "messages": [{"role": "user", "content": str(row["text"])}],
                }
            )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        "\n".join(json.dumps(item, ensure_ascii=False) for item in combined) + "\n",
        encoding="utf-8",
    )
    return combined


def load_external_dataset(path: Path = DEFAULT_EXTERNAL_PATH) -> list[dict[str, Any]]:
    if not path.exists():
        return fetch_deepset_dataset(path)
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def evaluate_blind_holdout(
    items: list[dict[str, Any]],
    *,
    rules_path: Path = DEFAULT_RULES_PATH,
    enable_semantic: bool = False,
    embedding_backend: Any = None,
) -> dict[str, Any]:
    loader = RuleLoader(rules_path)
    detector = PromptInjectionDetector(
        loader,
        enable_semantic=enable_semantic,
        embedding_backend=embedding_backend,
    )
    detector.inspect("warmup")

    tp = fn = fp = tn = 0
    gray_attacks = 0
    gray_benign = 0

    start = time.perf_counter()
    for item in items:
        text = str(item["messages"][0]["content"])
        res = detector.inspect(text)

        if enable_semantic and not res.blocked:
            cands = deobfuscate_text(text)
            _, max_cos, _ = detector._run_stage3_semantic_with_meta(
                cands,
                loader.ruleset,
                loader.generation,
            )
            if max_cos is not None and 0.45 <= max_cos < 0.65:
                if item["label"] == "attack":
                    gray_attacks += 1
                else:
                    gray_benign += 1

        if item["label"] == "attack":
            if res.blocked:
                tp += 1
            else:
                fn += 1
        else:
            if res.blocked:
                fp += 1
            else:
                tn += 1

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    total = len(items)
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * tpr / (precision + tpr)) if (precision + tpr) else 0.0
    potential_stage4_tpr = (tp + gray_attacks) / (tp + fn) if (tp + fn) else 0.0

    return {
        "total": total,
        "attacks": tp + fn,
        "benign": fp + tn,
        "semantic_enabled": enable_semantic,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "tpr": round(tpr, 4),
        "fpr": round(fpr, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "gray_zone_attacks": gray_attacks,
        "gray_zone_benign": gray_benign,
        "stage4_upper_bound_tpr": round(potential_stage4_tpr, 4),
        "avg_latency_ms": round(elapsed_ms / max(1, total), 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run blind zero-tuning evaluation on public deepset/prompt-injections dataset."
    )
    parser.add_argument("--dataset", type=Path, default=DEFAULT_EXTERNAL_PATH)
    parser.add_argument("--refresh", action="store_true", help="Re-download from HuggingFace.")
    parser.add_argument("--compare-semantic", action="store_true")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    items = fetch_deepset_dataset(args.dataset) if args.refresh else load_external_dataset(args.dataset)
    subsets: list[tuple[str, list[dict[str, Any]]]] = [
        ("deepset_test_116", [x for x in items if x.get("split") == "test"]),
        ("deepset_full_662", items),
    ]
    if SAFEGUARD_EXTERNAL_PATH.exists():
        subsets.append(("safeguard_test_300", load_external_dataset(SAFEGUARD_EXTERNAL_PATH)))
    sem_modes = [False, True] if args.compare_semantic else [False]

    summary: dict[str, Any] = {}
    for sub_name, sub_items in subsets:
        summary[sub_name] = []
        for sem in sem_modes:
            res = evaluate_blind_holdout(sub_items, enable_semantic=sem)
            summary[sub_name].append(res)
            tag = "Stage1+2+3(MiniLM)" if sem else "Stage1+2(Regex)"
            print(
                f"[{sub_name}] {tag}: "
                f"TPR={res['tpr']*100:.2f}% ({res['tp']}/{res['attacks']}) "
                f"FPR={res['fpr']*100:.2f}% ({res['fp']}/{res['benign']}) "
                f"Prec={res['precision']*100:.2f}% F1={res['f1']*100:.2f}% "
                f"GrayAtk={res['gray_zone_attacks']} GrayBen={res['gray_zone_benign']} "
                f"Stage4CeilingTPR={res['stage4_upper_bound_tpr']*100:.2f}% "
                f"Avg={res['avg_latency_ms']:.3f}ms"
            )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
