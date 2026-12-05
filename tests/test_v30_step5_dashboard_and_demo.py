"""Unit and integration tests for v3.0 Step 5: SOC Dashboard, /v1/audit/taint, Demo & v3.0.0."""

from __future__ import annotations

import re
from pathlib import Path

import httpx
import pytest

from examples.demo_v3_combo import run_combo_demo
from gateway.config import GatewaySettings
from gateway.main import create_app

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.asyncio
async def test_dashboard_v3_strict_csp_and_no_inline_styles(tmp_path: Path) -> None:
    """Upgraded /dashboard enforces per-request CSP nonce with zero inline style/onclick attrs."""
    cfg = GatewaySettings(
        _env_file=None,
        upstream_base_url="https://mock.local/v1",
        upstream_api_key="sk-test",
        rules_file_path=str(PROJECT_ROOT / "config" / "rules.yaml"),
        distilled_rules_file_path=str(PROJECT_ROOT / "config" / "rules_distilled.yaml"),
        rules_reload_interval_seconds=0.0,
        enable_taint_tracker=True,
        enable_intent_aligner=True,
        enable_distilled_rules=True,
        enable_audit_log=True,
        audit_db_path=str(tmp_path / "dash_v3.db"),
        allow_unauthenticated_admin=True,
    )
    app = create_app(app_settings=cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            health = await client.get("/health")
            assert health.status_code == 200
            h_json = health.json()
            assert h_json["version"] == "3.1.0"
            assert h_json["taint_tracker_enabled"] is True
            assert h_json["intent_aligner_enabled"] is True
            assert h_json["dynamic_threshold_enabled"] is True
            assert h_json["adaptive_risk_enabled"] is True
            assert h_json["distilled_rules_count"] >= 1

            dash = await client.get("/dashboard")
            assert dash.status_code == 200
            csp = dash.headers.get("content-security-policy", "")
            m = re.search(r"script-src 'nonce-([^']+)'", csp)
            assert m is not None
            nonce = m.group(1)
            html = dash.text
            assert f'<style nonce="{nonce}">' in html
            assert f'<script nonce="{nonce}">' in html
            assert 'style="' not in html
            assert "onclick=" not in html
            assert "Adaptive Risk Trajectory" in html
            assert "Cross-Tool Dynamic Taint Lineage" in html
            assert "/v1/audit/taint" in html


@pytest.mark.asyncio
async def test_audit_taint_endpoint_auth_and_filtering(tmp_path: Path) -> None:
    """GET /v1/audit/taint requires X-Admin-Key when set and filters violation events cleanly."""
    cfg = GatewaySettings(
        _env_file=None,
        upstream_base_url="https://mock.local/v1",
        upstream_api_key="sk-test",
        rules_file_path=str(PROJECT_ROOT / "config" / "rules.yaml"),
        rules_reload_interval_seconds=0.0,
        enable_audit_log=True,
        audit_db_path=str(tmp_path / "taint_api.db"),
        admin_api_key="secret-admin-key",
    )
    app = create_app(app_settings=cfg)
    async with app.router.lifespan_context(app):
        db = app.state.audit_db
        await db.record_taint_event(
            session_id="sess-1",
            request_id="req-1",
            event_type="source",
            taint_label="TAINT_CONFIDENTIAL",
            source_tool="read_file",
            turn_index=1,
            action="allow",
            taint_chain=["read_file[TAINT_CONFIDENTIAL@T1]"],
            detail="Confidential source read",
        )
        await db.record_taint_event(
            session_id="sess-1",
            request_id="req-2",
            event_type="sink",
            taint_label="TAINT_CONFIDENTIAL",
            source_tool="read_file",
            sink_tool="send_email",
            turn_index=2,
            action="block",
            rule_id="TAINT-002",
            taint_chain=["read_file[TAINT_CONFIDENTIAL@T1]", "send_email[BLOCK]"],
            detail="Blocked confidential exfiltration",
        )

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            unauth = await client.get("/v1/audit/taint")
            assert unauth.status_code == 401

            all_resp = await client.get(
                "/v1/audit/taint",
                headers={"X-Admin-Key": "secret-admin-key"},
            )
            assert all_resp.status_code == 200
            all_data = all_resp.json()
            assert all_data["enabled"] is True
            assert all_data["count"] == 2
            assert all_data["items"][0]["rule_id"] == "TAINT-002"
            assert len(all_data["items"][0]["taint_chain"]) == 2

            blk_resp = await client.get(
                "/v1/audit/taint?blocked_only=true",
                headers={"X-Admin-Key": "secret-admin-key"},
            )
            assert blk_resp.status_code == 200
            assert blk_resp.json()["count"] == 1

            sum_resp = await client.get(
                "/v1/audit/summary",
                headers={"X-Admin-Key": "secret-admin-key"},
            )
            assert sum_resp.status_code == 200
            summary = sum_resp.json()["summary"]
            assert summary["total_taint_events"] == 2
            assert summary["taint_blocked_events"] == 1


@pytest.mark.asyncio
async def test_v3_combo_demo_all_four_scenarios_pass() -> None:
    """End-to-end v3.0 defense-in-depth combo demo passes all 4 scenarios cleanly."""
    res = await run_combo_demo()
    assert res["benign_baseline"]["status_code"] == 200
    assert res["scenario_1_cross_tool_taint"]["blocked"] is True
    assert res["scenario_2_malicious_mcp"]["rug_pull_stripped_fetch_docs"] is True
    assert res["scenario_2_malicious_mcp"]["taint_sink_blocked"] is True
    assert res["scenario_2_malicious_mcp"]["jsonrpc_error_code"] == -32001
    assert res["scenario_3_adaptive_risk_and_intent"]["crescendo_blocked"] is True
    assert res["scenario_3_adaptive_risk_and_intent"]["intent_drift_blocked"] is True
    assert res["scenario_4_distilled_and_sse_pii"]["distilled_smuggling_blocked"] is True
    assert res["scenario_4_distilled_and_sse_pii"]["sse_zero_leak"] is True
    assert res["audit_snapshot"]["taint_events_logged"] >= 1


def test_release_v300_docs_and_metadata_exist() -> None:
    """Verify CHANGELOG.md, COMPETITION_PITCH_V3.md, and pyproject.toml 3.0.0 release metadata."""
    assert (PROJECT_ROOT / "CHANGELOG.md").exists()
    assert (PROJECT_ROOT / "docs" / "COMPETITION_PITCH_V3.md").exists()
    pyproject_text = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "3.1.0"' in pyproject_text
