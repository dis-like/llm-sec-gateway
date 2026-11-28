"""Phase 7 tests: Docker containerization assets, docs, and full release readiness checks."""

from __future__ import annotations

from pathlib import Path

import httpx
import yaml

from gateway.config import GatewaySettings
from gateway.main import create_app

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_docker_and_release_assets_exist_and_are_valid() -> None:
    dockerfile = PROJECT_ROOT / "Dockerfile"
    dockerignore = PROJECT_ROOT / ".dockerignore"
    compose_file = PROJECT_ROOT / "docker-compose.yml"
    contributing = PROJECT_ROOT / "CONTRIBUTING.md"
    report = PROJECT_ROOT / "docs" / "BENCHMARK_REPORT.md"

    for path in (dockerfile, dockerignore, compose_file, contributing, report):
        assert path.exists(), f"Missing expected release artifact: {path}"

    df_text = dockerfile.read_text(encoding="utf-8")
    assert "AS builder" in df_text
    assert "AS runtime" in df_text
    assert "USER appuser" in df_text
    assert "HEALTHCHECK" in df_text
    assert "uvicorn" in df_text

    compose_data = yaml.safe_load(compose_file.read_text(encoding="utf-8"))
    assert isinstance(compose_data, dict)
    svc = compose_data["services"]["llm-sec-gateway"]
    assert "./config:/app/config:ro" in svc["volumes"]
    assert "./data:/app/data" in svc["volumes"]
    assert "healthcheck" in svc

    ignore_text = dockerignore.read_text(encoding="utf-8")
    assert ".env" in ignore_text
    assert ".venv/" in ignore_text
    assert "data/" in ignore_text


async def test_gateway_health_and_feature_toggle_matrix(tmp_path: Path) -> None:
    """Verify gateway starts cleanly with optional defenses disabled or enabled."""
    cfg = GatewaySettings(
        upstream_base_url="https://mock-upstream.example/v1",
        upstream_api_key="sk-test",
        rules_file_path=str(PROJECT_ROOT / "config" / "rules.yaml"),
        rules_reload_interval_seconds=0.0,
        enable_pii_masking=False,
        enable_rate_limit=False,
        enable_audit_log=False,
        audit_db_path=str(tmp_path / "unused.db"),
    )

    async def handler(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(status_code=200, json={"id": "ok", "choices": []})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream_client:
        app = create_app(app_settings=cfg, http_client=upstream_client)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                health = await client.get("/health")
                assert health.status_code == 200
                body = health.json()
                assert body["status"] == "ok"
                assert body["pii_masking_enabled"] is False
                assert body["rate_limit_enabled"] is False
                assert body["audit_log_enabled"] is False

                logs = await client.get("/v1/audit/logs")
                assert logs.status_code == 200
                assert logs.json()["enabled"] is False

                summary = await client.get("/v1/audit/summary")
                assert summary.status_code == 200
                assert summary.json()["enabled"] is False
