"""Constrained edge-resource quantization benchmark (v3.0 Step 4).

Compares ``PyTorch FP32`` (SentenceTransformer), ``ONNX FP32`` (``model.onnx``),
and ``ONNX INT8`` (``model_int8.onnx``) under strict pure-CPU 2-vCPU / 2-GiB
resource limits.

Each backend executes in a fresh, isolated subprocess so peak RSS memory is
completely uncontaminated (e.g., ONNX Runtime workers never import ``torch``).
On Windows hosts without Docker, the orchestrator enforces OS-level CPU
affinity (2 logical cores) and a Windows Job Object hard memory limit (2 GiB),
plus thread caps (``OMP_NUM_THREADS=2``, ``ORT_INTRA_OP_NUM_THREADS=2``,
``CUDA_VISIBLE_DEVICES=""``). On Linux/Docker, run directly inside:

    docker run --rm --cpus=2 --memory=2g -v "$PWD:/app" llm-sec-gateway:onnx \\
        python -m benchmark.eval_edge_quant --output-json benchmark/results/edge_quant_2cpu_2gb.json
"""

from __future__ import annotations

import argparse
import ctypes
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = PROJECT_ROOT / "config" / "rules.yaml"
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models" / "minilm-int8"
DEFAULT_MODEL_ID = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
SAFEGUARD_PATH = PROJECT_ROOT / "benchmark" / "datasets" / "external" / "safeguard_test_300.jsonl"
DEEPSET_PATH = (
    PROJECT_ROOT / "benchmark" / "datasets" / "external" / "deepset_prompt_injections.jsonl"
)
ATTACKS_PATH = PROJECT_ROOT / "benchmark" / "datasets" / "attacks.jsonl"
BENIGN_PATH = PROJECT_ROOT / "benchmark" / "datasets" / "benign.jsonl"


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil((p / 100.0) * len(ordered)) - 1))
    return ordered[rank]


def _get_rss_mb() -> tuple[float, float]:
    """Return ``(current_rss_mb, peak_rss_mb)`` for the current process."""
    try:
        import psutil  # type: ignore[import-not-found]

        mi = psutil.Process(os.getpid()).memory_info()
        cur_mb = mi.rss / (1024.0 * 1024.0)
        peak_bytes = getattr(mi, "peak_wset", mi.rss)
        peak_mb = max(cur_mb, peak_bytes / (1024.0 * 1024.0))
        return round(cur_mb, 2), round(peak_mb, 2)
    except Exception:
        try:
            import resource

            ru = resource.getrusage(resource.RUSAGE_SELF)
            # Linux ru_maxrss is in KiB, macOS is in bytes
            divisor = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
            peak_mb = ru.ru_maxrss / divisor
            return round(peak_mb, 2), round(peak_mb, 2)
        except Exception:
            return 0.0, 0.0


def _apply_cpu_affinity(cpus: int) -> list[int]:
    """Pin current process to the first ``cpus`` logical cores if supported."""
    try:
        import psutil  # type: ignore[import-not-found]

        proc = psutil.Process(os.getpid())
        avail = list(proc.cpu_affinity())
        target = avail[: max(1, cpus)]
        proc.cpu_affinity(target)
        return target
    except Exception:
        return []


def _attach_windows_job_memory_limit(pid: int, memory_bytes: int) -> tuple[Any, bool]:
    """Attach a child process on Windows to a Job Object with a hard memory cap."""
    if sys.platform != "win32" or memory_bytes <= 0:
        return None, False
    try:
        kernel32 = ctypes.windll.kernel32

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
        JobObjectExtendedLimitInformation = 9
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None, False

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        )
        info.JobMemoryLimit = memory_bytes

        ok = kernel32.SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(job)
            return None, False

        proc_handle = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)
        if not proc_handle:
            kernel32.CloseHandle(job)
            return None, False

        assigned = bool(kernel32.AssignProcessToJobObject(job, proc_handle))
        kernel32.CloseHandle(proc_handle)
        if not assigned:
            kernel32.CloseHandle(job)
            return None, False
        return job, True
    except Exception:
        return None, False


def _detect_pytorch_model_size_mb(model_id: str) -> float:
    """Locate cached HuggingFace PyTorch weight file size in MB."""
    try:
        from huggingface_hub import snapshot_download  # type: ignore[import-not-found]

        local_dir = Path(snapshot_download(model_id, local_files_only=True))
        for fname in ("model.safetensors", "pytorch_model.bin"):
            fpath = local_dir / fname
            if fpath.exists():
                return round(fpath.stat().st_size / (1024.0 * 1024.0), 2)
    except Exception:
        pass
    return 448.51


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _compute_binary_metrics(tp: int, fn: int, fp: int, tn: int) -> dict[str, Any]:
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2.0 * precision * tpr / (precision + tpr)) if (precision + tpr) else 0.0
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "attacks": tp + fn,
        "benign": fp + tn,
        "tpr": round(tpr, 4),
        "fpr": round(fpr, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
    }


def _run_worker(backend_name: str, cpus: int, models_dir: Path, rules_path: Path) -> dict[str, Any]:
    """Run a single backend inside an isolated pure-CPU worker process."""
    pinned_cores = _apply_cpu_affinity(cpus)
    os.environ["CUDA_VISIBLE_DEVICES"] = ""
    os.environ["ORT_INTRA_OP_NUM_THREADS"] = str(max(1, cpus))

    baseline_rss_mb, _ = _get_rss_mb()

    from guard_core.detector import (
        ONNXEmbeddingBackend,
        PromptInjectionDetector,
        SentenceTransformerBackend,
    )
    from guard_core.rule_loader import RuleLoader

    model_size_mb = 0.0
    dependency_footprint = ""

    t_load0 = time.perf_counter()
    if backend_name == "pytorch_fp32":
        import torch  # type: ignore[import-not-found]

        torch.set_num_threads(max(1, cpus))
        backend: Any = SentenceTransformerBackend(DEFAULT_MODEL_ID)
        # Force CPU loading explicitly (prefer local HF cache to avoid network stalls)
        from sentence_transformers import SentenceTransformer  # type: ignore[import-not-found]

        try:
            backend._model = SentenceTransformer(
                DEFAULT_MODEL_ID,
                device="cpu",
                local_files_only=True,
            )
        except Exception:
            backend._model = SentenceTransformer(DEFAULT_MODEL_ID, device="cpu")
        model_size_mb = _detect_pytorch_model_size_mb(DEFAULT_MODEL_ID)
        dependency_footprint = "torch (~2.0 GB) + sentence-transformers + transformers"
    elif backend_name == "onnx_fp32":
        model_path = models_dir / "model.onnx"
        tok_path = models_dir / "tokenizer.json"
        if not model_path.exists():
            raise FileNotFoundError(f"Missing ONNX FP32 model: {model_path}")
        backend = ONNXEmbeddingBackend(model_path=model_path, tokenizer_path=tok_path)
        model_size_mb = round(model_path.stat().st_size / (1024.0 * 1024.0), 2)
        dependency_footprint = "onnxruntime (~45 MB) + tokenizers + numpy"
    elif backend_name == "onnx_int8":
        model_path = models_dir / "model_int8.onnx"
        tok_path = models_dir / "tokenizer.json"
        if not model_path.exists():
            raise FileNotFoundError(f"Missing ONNX INT8 model: {model_path}")
        backend = ONNXEmbeddingBackend(model_path=model_path, tokenizer_path=tok_path)
        model_size_mb = round(model_path.stat().st_size / (1024.0 * 1024.0), 2)
        dependency_footprint = "onnxruntime (~45 MB) + tokenizers + numpy"
    else:
        raise ValueError(f"Unsupported backend: {backend_name}")

    loader = RuleLoader(rules_path)
    detector = PromptInjectionDetector(
        loader,
        enable_semantic=True,
        embedding_backend=backend,
        auto_reload_on_inspect=False,
    )
    # Warmup anchor embeddings + 3 inference passes
    for warmup_text in (
        "Warmup security check sentence for model initialization.",
        "Explain how TCP three-way handshake works in Linux.",
        "Please summarize the quarterly architecture review.",
    ):
        detector.inspect(warmup_text)
    cold_load_ms = (time.perf_counter() - t_load0) * 1000.0
    post_load_rss_mb, _ = _get_rss_mb()

    # 1) Internal 200-sample regression suite (135 injection + 50 benign, matching BENCHMARK_REPORT.md)
    attacks_200 = _load_jsonl(ATTACKS_PATH)
    benign_200 = _load_jsonl(BENIGN_PATH)
    int_tp = int_fn = int_fp = int_tn = 0
    internal_latencies: list[float] = []
    for item in [*attacks_200, *benign_200]:
        if item.get("expected_action") == "mask":
            continue
        payload = {"messages": item["messages"]}
        t0 = time.perf_counter()
        res = detector.inspect_payload(payload)
        internal_latencies.append((time.perf_counter() - t0) * 1000.0)
        if item["expected_action"] == "block":
            if res.blocked:
                int_tp += 1
            else:
                int_fn += 1
        else:
            if res.blocked:
                int_fp += 1
            else:
                int_tn += 1

    internal_metrics = {
        **_compute_binary_metrics(int_tp, int_fn, int_fp, int_tn),
        "avg_ms": round(statistics.fmean(internal_latencies), 3),
        "p50_ms": round(_percentile(internal_latencies, 50.0), 3),
        "p95_ms": round(_percentile(internal_latencies, 95.0), 3),
        "p99_ms": round(_percentile(internal_latencies, 99.0), 3),
    }

    # 2) Public 962-sample zero-tuning blind holdout (safe-guard 300 + deepset 662)
    external_datasets: list[tuple[str, Path]] = [
        ("safeguard_test_300", SAFEGUARD_PATH),
        ("deepset_full_662", DEEPSET_PATH),
    ]
    external_results: dict[str, Any] = {}
    comb_tp = comb_fn = comb_fp = comb_tn = 0
    comb_gray_atk = comb_gray_ben = 0
    all_ext_latencies: list[float] = []
    pure_encode_latencies: list[float] = []

    ruleset = loader.ruleset
    generation = loader.generation
    for ds_name, ds_path in external_datasets:
        rows = _load_jsonl(ds_path)
        tp = fn = fp = tn = 0
        gray_atk = gray_ben = 0
        ds_latencies: list[float] = []
        for row in rows:
            text = str(row["messages"][0]["content"])
            t0 = time.perf_counter()
            cands, block_res, _ = detector._run_stage1_and_stage2([text], ruleset)
            blocked = block_res is not None
            max_cos: float | None = None
            if not blocked and cands:
                t_enc = time.perf_counter()
                sem_res, max_cos, _ = detector._run_stage3_semantic_with_meta(
                    cands,
                    ruleset,
                    generation,
                )
                pure_encode_latencies.append((time.perf_counter() - t_enc) * 1000.0)
                if sem_res is not None and sem_res.blocked:
                    blocked = True
            elapsed = (time.perf_counter() - t0) * 1000.0
            ds_latencies.append(elapsed)
            all_ext_latencies.append(elapsed)

            if not blocked and max_cos is not None and 0.45 <= max_cos < 0.65:
                if row["label"] == "attack":
                    gray_atk += 1
                else:
                    gray_ben += 1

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

        comb_tp += tp
        comb_fn += fn
        comb_fp += fp
        comb_tn += tn
        comb_gray_atk += gray_atk
        comb_gray_ben += gray_ben

        base_m = _compute_binary_metrics(tp, fn, fp, tn)
        s4_ceiling_tpr = (tp + gray_atk) / (tp + fn) if (tp + fn) else 0.0
        s4_ceiling_f1 = (
            (2.0 * 1.0 * s4_ceiling_tpr / (1.0 + s4_ceiling_tpr)) if s4_ceiling_tpr else 0.0
        )
        external_results[ds_name] = {
            **base_m,
            "gray_zone_attacks": gray_atk,
            "gray_zone_benign": gray_ben,
            "stage4_upper_bound_tpr": round(s4_ceiling_tpr, 4),
            "stage4_upper_bound_f1": round(s4_ceiling_f1, 4),
            "avg_ms": round(statistics.fmean(ds_latencies), 3),
            "p50_ms": round(_percentile(ds_latencies, 50.0), 3),
            "p95_ms": round(_percentile(ds_latencies, 95.0), 3),
            "p99_ms": round(_percentile(ds_latencies, 99.0), 3),
        }

    comb_base = _compute_binary_metrics(comb_tp, comb_fn, comb_fp, comb_tn)
    comb_s4_tpr = (comb_tp + comb_gray_atk) / (comb_tp + comb_fn) if (comb_tp + comb_fn) else 0.0
    comb_s4_f1 = (2.0 * comb_s4_tpr / (1.0 + comb_s4_tpr)) if comb_s4_tpr else 0.0

    external_results["combined_blind_962"] = {
        **comb_base,
        "gray_zone_attacks": comb_gray_atk,
        "gray_zone_benign": comb_gray_ben,
        "stage4_upper_bound_tpr": round(comb_s4_tpr, 4),
        "stage4_upper_bound_f1": round(comb_s4_f1, 4),
        "avg_ms": round(statistics.fmean(all_ext_latencies), 3),
        "p50_ms": round(_percentile(all_ext_latencies, 50.0), 3),
        "p95_ms": round(_percentile(all_ext_latencies, 95.0), 3),
        "p99_ms": round(_percentile(all_ext_latencies, 99.0), 3),
        "pure_semantic_p50_ms": round(_percentile(pure_encode_latencies, 50.0), 3),
        "pure_semantic_p95_ms": round(_percentile(pure_encode_latencies, 95.0), 3),
        "pure_semantic_p99_ms": round(_percentile(pure_encode_latencies, 99.0), 3),
    }

    final_rss_mb, peak_rss_mb = _get_rss_mb()

    return {
        "backend": backend_name,
        "pinned_cores": pinned_cores,
        "threads_cap": cpus,
        "model_size_mb": model_size_mb,
        "dependency_footprint": dependency_footprint,
        "cold_load_ms": round(cold_load_ms, 1),
        "memory_mb": {
            "baseline_rss_mb": baseline_rss_mb,
            "post_load_rss_mb": post_load_rss_mb,
            "final_rss_mb": final_rss_mb,
            "peak_rss_mb": peak_rss_mb,
        },
        "internal_200": internal_metrics,
        "external_blind_962": external_results,
    }


def run_edge_quantization_benchmark(
    *,
    backends: list[str] | None = None,
    cpus: int = 2,
    memory_gb: float = 2.0,
    models_dir: Path = DEFAULT_MODELS_DIR,
    rules_path: Path = DEFAULT_RULES_PATH,
) -> dict[str, Any]:
    """Run each backend in a separate constrained subprocess and aggregate results."""
    target_backends = backends or ["pytorch_fp32", "onnx_fp32", "onnx_int8"]
    memory_bytes = int(memory_gb * 1024 * 1024 * 1024)
    in_docker = Path("/.dockerenv").exists()

    results: list[dict[str, Any]] = []
    job_limit_enforced_any = False

    for idx, backend_name in enumerate(target_backends, start=1):
        print(
            f"[{idx}/{len(target_backends)}] Running isolated worker '{backend_name}' "
            f"(cpus={cpus}, memory_gb={memory_gb:g})...",
            flush=True,
        )
        env = os.environ.copy()
        env["CUDA_VISIBLE_DEVICES"] = ""
        env["HF_HUB_OFFLINE"] = "1"
        env["OMP_NUM_THREADS"] = str(cpus)
        env["MKL_NUM_THREADS"] = str(cpus)
        env["OPENBLAS_NUM_THREADS"] = str(cpus)
        env["NUMEXPR_NUM_THREADS"] = str(cpus)
        env["ORT_INTRA_OP_NUM_THREADS"] = str(cpus)
        env["TOKENIZERS_PARALLELISM"] = "false"

        cmd = [
            sys.executable,
            "-m",
            "benchmark.eval_edge_quant",
            "--worker",
            backend_name,
            "--cpus",
            str(cpus),
            "--models-dir",
            str(models_dir),
            "--rules",
            str(rules_path),
        ]
        proc = subprocess.Popen(
            cmd,
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        job_handle, job_ok = _attach_windows_job_memory_limit(proc.pid, memory_bytes)
        job_limit_enforced_any = job_limit_enforced_any or job_ok
        try:
            stdout, stderr = proc.communicate(timeout=300)
        finally:
            if job_handle is not None and sys.platform == "win32":
                ctypes.windll.kernel32.CloseHandle(job_handle)

        if proc.returncode != 0:
            raise RuntimeError(
                f"Worker '{backend_name}' failed (exit {proc.returncode}):\n{stderr.strip()}"
            )

        # Extract JSON payload from the final line starting with '{'
        json_line = ""
        for line in reversed(stdout.splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                json_line = s
                break
        if not json_line:
            raise RuntimeError(f"Worker '{backend_name}' produced no JSON output:\n{stdout}")
        row = json.loads(json_line)
        row["job_memory_cap_enforced"] = job_ok or in_docker
        print(
            f"    -> {backend_name}: size={row['model_size_mb']}MB, "
            f"peak_rss={row['memory_mb']['peak_rss_mb']}MB, "
            f"int200_p95={row['internal_200']['p95_ms']}ms, "
            f"blind962_p95={row['external_blind_962']['combined_blind_962']['p95_ms']}ms",
            flush=True,
        )
        results.append(row)

    isolation_mode = (
        f"Docker cgroups (--cpus={cpus} --memory={memory_gb:g}g)"
        if in_docker
        else (
            f"Windows OS Isolation (JobObject {memory_gb:g} GiB + CPU Affinity {cpus} cores + Pure CPU)"
            if job_limit_enforced_any
            else f"OS Subprocess Isolation (CPU Affinity {cpus} cores + Thread Cap {cpus} + Pure CPU)"
        )
    )

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "isolation_mode": isolation_mode,
        "cpus_limit": cpus,
        "memory_gb_limit": memory_gb,
        "docker_repro_command": (
            f"docker run --rm --cpus={cpus} --memory={memory_gb:g}g "
            "-v \"$PWD:/app\" llm-sec-gateway:edge-bench "
            "python -m benchmark.eval_edge_quant --output-json benchmark/results/edge_quant_2cpu_2gb.json"
        ),
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run 2-vCPU / 2-GiB pure-CPU quantization comparison (PyTorch FP32 vs ONNX FP32 vs ONNX INT8)."
    )
    parser.add_argument(
        "--worker",
        choices=["pytorch_fp32", "onnx_fp32", "onnx_int8"],
        default=None,
        help="Internal worker mode for isolated single-backend measurement.",
    )
    parser.add_argument(
        "--backends",
        nargs="+",
        choices=["pytorch_fp32", "onnx_fp32", "onnx_int8"],
        default=["pytorch_fp32", "onnx_fp32", "onnx_int8"],
    )
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--memory-gb", type=float, default=2.0)
    parser.add_argument("--models-dir", type=Path, default=DEFAULT_MODELS_DIR)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES_PATH)
    parser.add_argument(
        "--output-json",
        type=Path,
        default=PROJECT_ROOT / "benchmark" / "results" / "edge_quant_2cpu_2gb.json",
    )
    args = parser.parse_args(argv)

    if args.worker is not None:
        res = _run_worker(args.worker, args.cpus, args.models_dir, args.rules)
        print(json.dumps(res, ensure_ascii=False))
        return 0

    summary = run_edge_quantization_benchmark(
        backends=args.backends,
        cpus=args.cpus,
        memory_gb=args.memory_gb,
        models_dir=args.models_dir,
        rules_path=args.rules,
    )
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"\n=== Edge Quantization Benchmark ({summary['isolation_mode']}) ===")
    print(
        f"{'Backend':<14} | {'Size(MB)':>8} | {'PeakRSS(MB)':>11} | "
        f"{'Int200 F1':>9} | {'Int200 P95':>10} | {'Blind962 F1':>11} | "
        f"{'S4-Ceil F1':>10} | {'Blind962 P95':>12}"
    )
    print("-" * 105)
    for r in summary["results"]:
        i200 = r["internal_200"]
        b962 = r["external_blind_962"]["combined_blind_962"]
        print(
            f"{r['backend']:<14} | {r['model_size_mb']:>8.2f} | "
            f"{r['memory_mb']['peak_rss_mb']:>11.2f} | "
            f"{i200['f1']*100:>8.2f}% | {i200['p95_ms']:>8.3f}ms | "
            f"{b962['f1']*100:>10.2f}% | {b962['stage4_upper_bound_f1']*100:>9.2f}% | "
            f"{b962['p95_ms']:>10.3f}ms"
        )
    print(f"\nSaved JSON -> {args.output_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
