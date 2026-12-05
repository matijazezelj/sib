"""Failed analyses aren't cached, LLM errors are logged, AIB lookups are shared (#58)."""

import importlib
import logging
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analyzer  # noqa: E402

TOKEN = "t"


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("ANALYSIS_API_TOKEN", TOKEN)
    monkeypatch.setenv("ANALYSIS_CACHE_DIR", str(tmp_path))
    sys.modules.pop("api", None)
    return importlib.import_module("api")


class FailingProvider:
    def analyze(self, system_prompt, user_prompt):
        raise RuntimeError("429 Too Many Requests")


class GoodProvider:
    def analyze(self, system_prompt, user_prompt):
        return {"summary": "ok", "risk": {"severity": "low"}}


def _fake_analyzer(api, monkeypatch, provider):
    def make(config):
        a = analyzer.AlertAnalyzer.__new__(analyzer.AlertAnalyzer)
        a.config, a.obfuscation_level, a.provider = config, "standard", provider
        a.aib_client = object()  # a new one per construction, as for real
        a.backend, a.log_client = "loki", None
        return a
    monkeypatch.setattr(api, "AlertAnalyzer", make)


def _get(api, output):
    client = api.app.test_client()
    return client.get(f"/analyze?output={output}&rule=r&store=false&token={TOKEN}")


def test_failed_analysis_not_cached(api, monkeypatch, tmp_path):
    _fake_analyzer(api, monkeypatch, FailingProvider())
    assert _get(api, "alert-one").status_code == 200
    assert list(tmp_path.glob("*.json")) == []


def test_good_analysis_cached(api, monkeypatch, tmp_path):
    _fake_analyzer(api, monkeypatch, GoodProvider())
    assert _get(api, "alert-two").status_code == 200
    assert len(list(tmp_path.glob("*.json"))) == 1


def test_llm_error_logged(monkeypatch, caplog):
    a = analyzer.AlertAnalyzer.__new__(analyzer.AlertAnalyzer)
    a.obfuscation_level, a.provider, a.aib_client = "standard", FailingProvider(), None
    with caplog.at_level(logging.WARNING, logger="analyzer"):
        result = a.analyze_alert({"output": "x", "_labels": {"rule": "Some Rule"}})
    assert "error" in result["analysis"]
    assert any("429 Too Many Requests" in r.getMessage() and "Some Rule" in r.getMessage()
               for r in caplog.records)


def test_aib_client_shared_across_requests(api, monkeypatch):
    _fake_analyzer(api, monkeypatch, GoodProvider())
    first, second = api.new_analyzer(), api.new_analyzer()
    assert first is not second
    assert first.aib_client is second.aib_client
