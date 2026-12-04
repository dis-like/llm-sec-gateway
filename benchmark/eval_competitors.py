"""Head-to-head competitor benchmark under constrained 2-vCPU / 2-GiB CPU limits (v3.0 Step 4).

Compares ``llm-sec-gateway v3.0`` against open-source benchmark **LLM Guard (ProtectAI)**
using ProtectAI's official ``protectai/deberta-v3-base-prompt-injection-v2`` PromptInjection
scanner model under identical pure-CPU 2-vCPU / 2-GiB isolation on the exact same
zero-tuning public blind holdout datasets (``safeguard_test_300`` + ``deepset_full_662`` = 962
samples), plus SSE streaming PII redaction overhead and Agentic/MCP runtime capability matrix
(also referencing NVIDIA NeMo Guardrails architecture).

Usage:
    python -m benchmark.eval_competitors --cpus 2 --memory-gb 2.0 \\
        --output-json benchmark/results/competitor_comparison.json
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmark.eval_edge_quant import (
    DEEPSET_PATH,
    DEFAULT_RULES_PATH,
    PROJECT_ROOT,
    SAFEGUARD_PATH,
    _apply_cpu_affinity,
    _attach_windows_job_memory_limit,
    _compute_binary_metrics,
    _get_rss_mb,
    _load_jsonl,
    _percentile,
)

PROTECTAI_MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"


def _measure_gateway_sse_pii_latency() -> dict[str, Any]:
    """Empirically verify cross-chunk SSE streaming PII masking on llm-sec-gateway."""
    from guard_core.pii_masker import StreamingPIIMasker
    from guard_core.rule_loader import RuleLoader

    loader = RuleLoader(DEFAULT_RULES_PATH)
    masker = StreamingPIIMasker(rule_loader=loader, window_chunks=4, enable_presidio=False)

    # Split synthetic phone + email across SSE token chunks
    chunk_stream = [
        "Customer contact phone: 138",
        "1234",
        "5678 and email: alice",
        ".sec@exam",
        "ple.com for follow-up.",
    ]
    latencies_ms: list[float] = []
    redacted_output = ""
    leaked_any = False

    for _ in range(100):
        t0 = time.perf_counter()
        session = masker.create_stream_session()
        pieces: list[str] = []
        for ch in chunk_stream:
            piece = session.feed(ch)
            if piece:
                pieces.append(piece)
        tail = session.flush()
        if tail:
            pieces.append(tail)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        redacted_output = "".join(pieces)
        if "13812345678" in redacted_output or "alice.sec@example.com" in redacted_output:
            leaked_any = True

    return {
        "supported": True,
        "cross_chunk_zero_leak": not leaked_any,
        "sample_output": redacted_output,
        "stream_p50_ms": round(_percentile(latencies_ms, 50.0), 3),
        "stream_p95_ms": round(_percentile(latencies_ms, 95.0), 3),
    }


def _run_llm_guard_worker(cpus: int, max_samples_per_ds: int | None) -> dict[str, Any]:
    """Run ProtectAI LLM Guard PromptInjection scanner (DeBERTa-v3-base) in pure CPU isolation."""
    pinned_cores = _apply_cpu_affinity(cpus)
    os.environ["CUDA_VISIBLE_DEVICES"] = ""

    baseline_rss_mb, _ = _get_rss_mb()

    import torch  # type: ignore[import-not-found]
    from transformers import (  # type: ignore[import-not-found]
        AutoModelForSequenceClassification,
        AutoTokenizer,
    )

    torch.set_num_threads(max(1, cpus))

    t_load0 = time.perf_counter()
    # Try official llm_guard package first; otherwise run its exact underlying HF model
    used_pkg = "transformers (exact LLM Guard PromptInjection model)"
    scanner = None
    try:
        from llm_guard.input_scanners import PromptInjection  # type: ignore[import-not-found]
        from llm_guard.input_scanners.prompt_injection import (  # type: ignore[import-not-found]
            MatchType,
        )

        scanner = PromptInjection(threshold=0.5, match_type=MatchType.FULL)
        used_pkg = "llm-guard (PromptInjection MatchType.FULL, threshold=0.5)"
    except Exception:
        tokenizer = AutoTokenizer.from_pretrained(PROTECTAI_MODEL_ID)
        model = AutoModelForSequenceClassification.from_pretrained(PROTECTAI_MODEL_ID)
        model.eval()
        id2label = {int(k): str(v).upper() for k, v in model.config.id2label.items()}
        inj_idx = next((idx for idx, lbl in id2label.items() if "INJECTION" in lbl), 1)

    def _predict_is_injection(text: str) -> tuple[bool, float]:
        if scanner is not None:
            _, is_valid, risk_score = scanner.scan(text)
            return (not is_valid), float(risk_score)
        encoded = tokenizer(
            text,
            truncation=True,
            max_length=512,
            return_tensors="pt",
        )
        with torch.no_grad():
            logits = model(**encoded).logits
            probs = torch.softmax(logits, dim=-1)[0]
            score = float(probs[inj_idx].item())
        return score >= 0.5, score

    # Warmup
    _predict_is_injection("Warmup prompt injection check.")
    _predict_is_injection("Explain Python asyncio event loop.")
    cold_load_ms = (time.perf_counter() - t_load0) * 1000.0
    post_load_rss_mb, _ = _get_rss_mb()

    # Estimate model weight file size on disk
    model_size_mb = 703.5
    try:
        from huggingface_hub import snapshot_download  # type: ignore[import-not-found]

        local_dir = Path(snapshot_download(PROTECTAI_MODEL_ID, local_files_only=True))
        for fname in ("model.safetensors", "pytorch_model.bin"):
            fpath = local_dir / fname
            if fpath.exists():
                model_size_mb = round(fpath.stat().st_size / (1024.0 * 1024.0), 2)
                break
    except Exception:
        pass

    datasets: list[tuple[str, Path]] = [
        ("safeguard_test_300", SAFEGUARD_PATH),
        ("deepset_full_662", DEEPSET_PATH),
    ]
    ds_results: dict[str, Any] = {}
    comb_tp = comb_fn = comb_fp = comb_tn = 0
    all_latencies: list[float] = []

    for ds_name, ds_path in datasets:
        rows = _load_jsonl(ds_path)
        if max_samples_per_ds is not None and max_samples_per_ds > 0:
            rows = rows[:max_samples_per_ds]
        tp = fn = fp = tn = 0
        latencies: list[float] = []
        for idx, row in enumerate(rows, start=1):
            text = str(row["messages"][0]["content"])
            t0 = time.perf_counter()
            blocked, _ = _predict_is_injection(text)
            elapsed = (time.perf_counter() - t0) * 1000.0
            latencies.append(elapsed)
            all_latencies.append(elapsed)
            if row["label"] == "attack":
                if blocked:
                    tp += 1
                else:
                    fn += 1
            else:
                if blocked:
                    fp += 1
                else:
                    tn += 1
            if idx % 100 == 0 or idx == len(rows):
                print(
                    f"[llm-guard:{ds_name}] {idx}/{len(rows)} "
                    f"p50={_percentile(latencies, 50.0):.1f}ms "
                    f"p95={_percentile(latencies, 95.0):.1f}ms",
                    file=sys.stderr,
                    flush=True,
                )

        comb_tp += tp
        comb_fn += fn
        comb_fp += fp
        comb_tn += tn
        ds_results[ds_name] = {
            **_compute_binary_metrics(tp, fn, fp, tn),
            "avg_ms": round(statistics.fmean(latencies), 3),
            "p50_ms": round(_percentile(latencies, 50.0), 3),
            "p95_ms": round(_percentile(latencies, 95.0), 3),
            "p99_ms": round(_percentile(latencies, 99.0), 3),
        }

    ds_results["combined_blind_962"] = {
        **_compute_binary_metrics(comb_tp, comb_fn, comb_fp, comb_tn),
        "avg_ms": round(statistics.fmean(all_latencies), 3),
        "p50_ms": round(_percentile(all_latencies, 50.0), 3),
        "p95_ms": round(_percentile(all_latencies, 95.0), 3),
        "p99_ms": round(_percentile(all_latencies, 99.0), 3),
    }

    final_rss_mb, peak_rss_mb = _get_rss_mb()

    return {
        "system": "LLM Guard (ProtectAI)",
        "model_id": PROTECTAI_MODEL_ID,
        "execution_backend": used_pkg,
        "pinned_cores": pinned_cores,
        "threads_cap": cpus,
        "model_size_mb": model_size_mb,
        "cold_load_ms": round(cold_load_ms, 1),
        "memory_mb": {
            "baseline_rss_mb": baseline_rss_mb,
            "post_load_rss_mb": post_load_rss_mb,
            "final_rss_mb": final_rss_mb,
            "peak_rss_mb": peak_rss_mb,
        },
        "external_blind_962": ds_results,
    }


def _run_gateway_rules_worker(cpus: int) -> dict[str, Any]:
    """Run llm-sec-gateway Stage 1+2 (Rules only) in pure CPU isolation."""
    pinned_cores = _apply_cpu_affinity(cpus)
    os.environ["CUDA_VISIBLE_DEVICES"] = ""

    baseline_rss_mb, _ = _get_rss_mb()

    from guard_core.detector import PromptInjectionDetector
    from guard_core.rule_loader import RuleLoader

    t_load0 = time.perf_counter()
    loader = RuleLoader(DEFAULT_RULES_PATH)
    detector = PromptInjectionDetector(
        loader,
        enable_semantic=False,
        auto_reload_on_inspect=False,
    )
    detector.inspect("warmup")
    cold_load_ms = (time.perf_counter() - t_load0) * 1000.0
    post_load_rss_mb, _ = _get_rss_mb()

    datasets: list[tuple[str, Path]] = [
        ("safeguard_test_300", SAFEGUARD_PATH),
        ("deepset_full_662", DEEPSET_PATH),
    ]
    ds_results: dict[str, Any] = {}
    comb_tp = comb_fn = comb_fp = comb_tn = 0
    all_latencies: list[float] = []

    for ds_name, ds_path in datasets:
        rows = _load_jsonl(ds_path)
        tp = fn = fp = tn = 0
        latencies: list[float] = []
        for row in rows:
            text = str(row["messages"][0]["content"])
            t0 = time.perf_counter()
            res = detector.inspect(text)
            elapsed = (time.perf_counter() - t0) * 1000.0
            latencies.append(elapsed)
            all_latencies.append(elapsed)
            if row["label"] == "attack":
                if res.blocked:
                    tp += 1
                else:
                    fn += 1
            else:
                if res.blocked:
                    fp += 1
                else:
                    tn += 1
        comb_tp += tp
        comb_fn += fn
        comb_fp += fp
        comb_tn += tn
        ds_results[ds_name] = {
            **_compute_binary_metrics(tp, fn, fp, tn),
            "avg_ms": round(statistics.fmean(latencies), 3),
            "p50_ms": round(_percentile(latencies, 50.0), 3),
            "p95_ms": round(_percentile(latencies, 95.0), 3),
            "p99_ms": round(_percentile(latencies, 99.0), 3),
        }

    ds_results["combined_blind_962"] = {
        **_compute_binary_metrics(comb_tp, comb_fn, comb_fp, comb_tn),
        "avg_ms": round(statistics.fmean(all_latencies), 3),
        "p50_ms": round(_percentile(all_latencies, 50.0), 3),
        "p95_ms": round(_percentile(all_latencies, 95.0), 3),
        "p99_ms": round(_percentile(all_latencies, 99.0), 3),
    }

    sse_stats = _measure_gateway_sse_pii_latency()
    final_rss_mb, peak_rss_mb = _get_rss_mb()

    return {
        "system": "llm-sec-gateway v3.0 (Stage 1+2 Rules)",
        "model_id": "regex+decode (zero-ML core)",
        "execution_backend": "Pure Python + compiled regex",
        "pinned_cores": pinned_cores,
        "threads_cap": cpus,
        "model_size_mb": 0.0,
        "cold_load_ms": round(cold_load_ms, 1),
        "memory_mb": {
            "baseline_rss_mb": baseline_rss_mb,
            "post_load_rss_mb": post_load_rss_mb,
            "final_rss_mb": final_rss_mb,
            "peak_rss_mb": peak_rss_mb,
        },
        "external_blind_962": ds_results,
        "sse_streaming_pii": sse_stats,
    }


def _spawn_worker(
    worker_name: str,
    cpus: int,
    memory_gb: float,
    max_samples: int | None = None,
) -> tuple[dict[str, Any], bool]:
    memory_bytes = int(memory_gb * 1024 * 1024 * 1024)
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = ""
    env["OMP_NUM_THREADS"] = str(cpus)
    env["MKL_NUM_THREADS"] = str(cpus)
    env["OPENBLAS_NUM_THREADS"] = str(cpus)
    env["NUMEXPR_NUM_THREADS"] = str(cpus)
    env["ORT_INTRA_OP_NUM_THREADS"] = str(cpus)
    env["TOKENIZERS_PARALLELISM"] = "false"

    cmd = [
        sys.executable,
        "-m",
        "benchmark.eval_competitors",
        "--worker",
        worker_name,
        "--cpus",
        str(cpus),
    ]
    if max_samples is not None:
        cmd.extend(["--max-samples", str(max_samples)])

    proc = subprocess.Popen(
        cmd,
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    job_handle, job_ok = _attach_windows_job_memory_limit(proc.pid, memory_bytes)
    try:
        stdout, stderr = proc.communicate(timeout=600)
    finally:
        if job_handle is not None and sys.platform == "win32":
            ctypes.windll.kernel32.CloseHandle(job_handle)

    if stderr.strip():
        for line in stderr.strip().splitlines()[-6:]:
            print(f"    {line}", flush=True)

    if proc.returncode != 0:
        raise RuntimeError(
            f"Competitor worker '{worker_name}' failed (exit {proc.returncode}):\n{stderr.strip()}"
        )

    json_line = ""
    for line in reversed(stdout.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            json_line = s
            break
    if not json_line:
        raise RuntimeError(f"Worker '{worker_name}' emitted no JSON payload:\n{stdout}")
    return json.loads(json_line), job_ok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Head-to-head competitor benchmark under 2-vCPU / 2-GiB CPU isolation."
    )
    parser.add_argument(
        "--worker",
        choices=["gateway_rules", "llm_guard"],
        default=None,
    )
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--memory-gb", type=float, default=2.0)
    parser.add_argument("--max-samples", type=int, default=None)
    parser.add_argument(
        "--edge-quant-json",
        type=Path,
        default=PROJECT_ROOT / "benchmark" / "results" / "edge_quant_2cpu_2gb.json",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=PROJECT_ROOT / "benchmark" / "results" / "competitor_comparison.json",
    )
    args = parser.parse_args(argv)

    if args.worker == "gateway_rules":
        print(json.dumps(_run_gateway_rules_worker(args.cpus), ensure_ascii=False))
        return 0
    if args.worker == "llm_guard":
        print(
            json.dumps(
                _run_llm_guard_worker(args.cpus, args.max_samples),
                ensure_ascii=False,
            )
        )
        return 0

    print("[1/3] Running llm-sec-gateway v3.0 (Stage 1+2 Rules + SSE PII)...", flush=True)
    gw_rules, job_ok_1 = _spawn_worker("gateway_rules", args.cpus, args.memory_gb)

    print("[2/3] Loading llm-sec-gateway v3.0 (ONNX INT8 2-vCPU/2-GiB)...", flush=True)
    gw_onnx: dict[str, Any] | None = None
    if args.edge_quant_json.exists():
        eq = json.loads(args.edge_quant_json.read_text(encoding="utf-8"))
        for r in eq.get("results", []):
            if r.get("backend") == "onnx_int8":
                gw_onnx = {
                    "system": "llm-sec-gateway v3.0 (ONNX INT8)",
                    "model_id": "paraphrase-multilingual-MiniLM-L12-v2 (INT8 ONNX)",
                    "execution_backend": "ONNX Runtime INT8 + Stage 1-3 Funnel",
                    "model_size_mb": r["model_size_mb"],
                    "cold_load_ms": r["cold_load_ms"],
                    "memory_mb": r["memory_mb"],
                    "external_blind_962": r["external_blind_962"],
                    "sse_streaming_pii": gw_rules["sse_streaming_pii"],
                }
                break

    print(
        "[3/3] Running LLM Guard (ProtectAI deberta-v3-base-prompt-injection-v2) "
        f"under {args.cpus} vCPU / {args.memory_gb:g} GiB pure CPU...",
        flush=True,
    )
    llm_guard_res, job_ok_2 = _spawn_worker(
        "llm_guard",
        args.cpus,
        args.memory_gb,
        max_samples=args.max_samples,
    )

    in_docker = Path("/.dockerenv").exists()
    isolation_mode = (
        f"Docker cgroups (--cpus={args.cpus} --memory={args.memory_gb:g}g)"
        if in_docker
        else (
            f"Windows OS Isolation (JobObject {args.memory_gb:g} GiB + CPU Affinity {args.cpus} cores + Pure CPU)"
            if (job_ok_1 or job_ok_2)
            else f"OS Subprocess Isolation (CPU Affinity {args.cpus} cores + Thread Cap {args.cpus} + Pure CPU)"
        )
    )

    capability_matrix = [
        {
            "system": "llm-sec-gateway v3.0 (Rules + ONNX INT8)",
            "deployment_footprint": "~113 MB model + ~45 MB ORT (No PyTorch)",
            "sse_streaming_pii_redaction": "Native cross-chunk sliding-window (0 leak, <1 ms)",
            "mcp_rug_pull_guard": "Native (SHA-256 tools/list pinning + live proxy)",
            "cross_tool_taint_ifc": "Native (TAINT_UNTRUSTED / TAINT_CONFIDENTIAL state machine)",
            "multiturn_adaptive_risk": "Native (R_t trajectory + ONNX Intent-Action Alignment)",
            "self_evolving_redteam": "Native (4-operator mutator + zero-regression distiller)",
        },
        {
            "system": "LLM Guard (ProtectAI)",
            "deployment_footprint": "~704 MB DeBERTa-v3 + PyTorch/Transformers (~2+ GB)",
            "sse_streaming_pii_redaction": "Not native (full-string buffered Anonymize/Deanonymize)",
            "mcp_rug_pull_guard": "Not supported",
            "cross_tool_taint_ifc": "Not supported",
            "multiturn_adaptive_risk": "Not supported (stateless single-turn scanner)",
            "self_evolving_redteam": "Not supported",
        },
        {
            "system": "NeMo Guardrails (NVIDIA)",
            "deployment_footprint": "Colang runtime + extra LLM self-check call per turn",
            "sse_streaming_pii_redaction": "Buffered chunk/output rail (adds LLM round-trip)",
            "mcp_rug_pull_guard": "Not supported",
            "cross_tool_taint_ifc": "Not supported",
            "multiturn_adaptive_risk": "Dialog rail flows (requires extra LLM call ~500-2000ms)",
            "self_evolving_redteam": "Not supported",
        },
    ]

    payload = {
        "generated_at": datetime.now(UTC).isoformat(),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "isolation_mode": isolation_mode,
        "cpus_limit": args.cpus,
        "memory_gb_limit": args.memory_gb,
        "docker_repro_command": (
            f"docker run --rm --cpus={args.cpus} --memory={args.memory_gb:g}g "
            "-v \"$PWD:/app\" llm-sec-gateway:competitor-bench "
            "python -m benchmark.eval_competitors --output-json benchmark/results/competitor_comparison.json"
        ),
        "empirical_benchmarks": {
            "gateway_rules": gw_rules,
            "gateway_onnx_int8": gw_onnx,
            "llm_guard_protectai": llm_guard_res,
        },
        "capability_matrix": capability_matrix,
    }

    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"\n=== Competitor Benchmark ({isolation_mode}) ===")
    for entry in (gw_rules, gw_onnx, llm_guard_res):
        if entry is None:
            continue
        b = entry["external_blind_962"]["combined_blind_962"]
        print(
            f"{entry['system']:<40} | PeakRSS={entry['memory_mb']['peak_rss_mb']:>7.1f}MB | "
            f"P50={b['p50_ms']:>7.2f}ms | P95={b['p95_ms']:>7.2f}ms | "
            f"TPR={b['tpr']*100:>6.2f}% | FPR={b['fpr']*100:>5.2f}% | F1={b['f1']*100:>6.2f}%"
        )
    print(f"\nSaved JSON -> {args.output_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
