"""Phase 1 foundation tests: rules config, loader validation, and FastAPI skeleton."""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest

from gateway.config import GatewaySettings
from gateway.main import create_app
from guard_core.rule_loader import RuleLoader, RuleSet

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = PROJECT_ROOT / "config" / "rules.yaml"


def test_rules_yaml_loads_and_compiles() -> None:
    loader = RuleLoader(RULES_FILE)
    ruleset = loader.ruleset

    assert len(ruleset.rules) >= 6
    assert len(ruleset.pii_rules) >= 4

    actions = {rule.action for rule in [*ruleset.rules, *ruleset.pii_rules]}
    assert {"block", "mask", "log"}.issubset(actions)

    for rule in [*ruleset.rules, *ruleset.pii_rules]:
        if rule.match_type == "regex":
            assert len(rule.compiled_regexes) == len(rule.patterns)


def test_duplicate_rule_ids_rejected() -> None:
    sample = {
        "version": "1.0",
        "rules": [
            {
                "id": "DUP-001",
                "name": "Rule A",
                "category": "test",
                "risk_level": "high",
                "action": "block",
                "match_type": "regex",
                "patterns": ["foo"],
            },
            {
                "id": "DUP-001",
                "name": "Rule B",
                "category": "test",
                "risk_level": "high",
                "action": "block",
                "match_type": "regex",
                "patterns": ["bar"],
            },
        ],
    }
    with pytest.raises(ValueError, match="Duplicate rule IDs"):
        RuleSet.model_validate(sample)


def test_rule_loader_detects_mtime_change(tmp_path: Path) -> None:
    rules_copy = tmp_path / "rules.yaml"
    rules_copy.write_text(RULES_FILE.read_text(encoding="utf-8"), encoding="utf-8")

    loader = RuleLoader(rules_copy)
    assert loader.reload_if_changed() is False

    updated_content = rules_copy.read_text(encoding="utf-8").replace('version: "1.0"', 'version: "1.1"')
    rules_copy.write_text(updated_content, encoding="utf-8")
    new_mtime = os.path.getmtime(rules_copy) + 2.0
    os.utime(rules_copy, (new_mtime, new_mtime))

    assert loader.reload_if_changed() is True
    assert loader.ruleset.version == "1.1"


async def test_health_endpoint(tmp_path: Path) -> None:
    cfg = GatewaySettings(
        rules_file_path=str(RULES_FILE),
        rules_reload_interval_seconds=0.0,
        audit_db_path=str(tmp_path / "health_test.db"),
    )
    app = create_app(app_settings=cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get("/health")
            assert resp.status_code == 200
            body = resp.json()
            assert body["status"] == "ok"
            assert body["version"] == "2.0.0"
            assert body["rules_loaded"] >= 6
            assert body["pii_rules_loaded"] >= 4
