"""Optional helper script to export & dynamically INT8-quantize MiniLM to ONNX Runtime (Phase 12).

Usage (requires ``pip install -e '.[ml,onnx]'``):
    python -m benchmark.export_onnx --output-dir models/minilm-int8
"""

from __future__ import annotations

import argparse
from pathlib import Path

DEFAULT_MODEL_ID = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"


def export_minilm_onnx(
    *,
    model_id: str = DEFAULT_MODEL_ID,
    output_dir: str | Path = "models/minilm-int8",
    quantize_int8: bool = True,
) -> tuple[Path, Path]:
    """Export a HuggingFace/SentenceTransformer encoder to ONNX (optionally INT8 quantized)."""
    try:
        import torch  # type: ignore[import-not-found]
        from transformers import AutoModel, AutoTokenizer  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "Exporting ONNX requires PyTorch & transformers (pip install -e '.[ml,onnx]')."
        ) from exc

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    tokenizer = AutoTokenizer.from_pretrained(model_id)
    model = AutoModel.from_pretrained(model_id)
    model.eval()

    class _EncoderWrapper(torch.nn.Module):
        def __init__(self, encoder: torch.nn.Module) -> None:
            super().__init__()
            self.encoder = encoder

        def forward(
            self,
            input_ids: torch.Tensor,
            attention_mask: torch.Tensor,
        ) -> torch.Tensor:
            out = self.encoder(
                input_ids=input_ids,
                attention_mask=attention_mask,
                return_dict=True,
            )
            return out.last_hidden_state

    wrapped = _EncoderWrapper(model)
    wrapped.eval()

    tokenizer.save_pretrained(str(out))
    tokenizer_json = out / "tokenizer.json"

    dummy = tokenizer("Security gateway ONNX export warmup.", return_tensors="pt")
    fp32_path = out / "model.onnx"

    export_kwargs = {
        "input_names": ["input_ids", "attention_mask"],
        "output_names": ["last_hidden_state"],
        "dynamic_axes": {
            "input_ids": {0: "batch_size", 1: "seq_len"},
            "attention_mask": {0: "batch_size", 1: "seq_len"},
            "last_hidden_state": {0: "batch_size", 1: "seq_len"},
        },
        "opset_version": 17,
    }
    try:
        torch.onnx.export(
            wrapped,
            (dummy["input_ids"], dummy["attention_mask"]),
            str(fp32_path),
            dynamo=False,
            **export_kwargs,
        )
    except TypeError:
        torch.onnx.export(
            wrapped,
            (dummy["input_ids"], dummy["attention_mask"]),
            str(fp32_path),
            **export_kwargs,
        )

    if quantize_int8:
        from onnxruntime.quantization import (  # type: ignore[import-not-found]
            QuantType,
            quantize_dynamic,
        )

        int8_path = out / "model_int8.onnx"
        quantize_dynamic(
            model_input=str(fp32_path),
            model_output=str(int8_path),
            weight_type=QuantType.QInt8,
        )
        return int8_path, tokenizer_json

    return fp32_path, tokenizer_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export MiniLM semantic model to ONNX INT8.")
    parser.add_argument("--model-id", default=DEFAULT_MODEL_ID)
    parser.add_argument("--output-dir", default="models/minilm-int8")
    parser.add_argument("--no-int8", action="store_true", help="Skip dynamic INT8 quantization.")
    args = parser.parse_args(argv)

    model_path, tok_path = export_minilm_onnx(
        model_id=args.model_id,
        output_dir=args.output_dir,
        quantize_int8=not args.no_int8,
    )
    print(f"Exported ONNX model: {model_path}")
    print(f"Tokenizer file:      {tok_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
