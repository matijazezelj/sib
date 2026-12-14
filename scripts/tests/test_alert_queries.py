"""Offline regression tests for the VictoriaLogs check."""

import http.client
import importlib.util
import io
import sys
import urllib.error
import urllib.parse
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

SCRIPTS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("checker", SCRIPTS / "check_alert_queries.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
TEMPLATES = checker.DEFAULT_RULES.parent / "templates"
QUIET = b'{"status":"success","data":{"resultType":"vector","result":[]}}'


def test_real_template_and_custom_uid():
    text = (TEMPLATES / "alert-rules-vm.yml").read_text().replace("victorialogs", "custom")
    queries = dict(checker.expressions(yaml.safe_load(text)))
    assert len(queries) == 14
    assert "sib-critical-event/A" not in queries  # paused
    assert queries["sib-host-spike/A"].startswith("_time:600s ")
    assert queries["sib-host-spike/B"].startswith("_time:86400s ")
    assert "last_stop" in queries["sib-hib-not-running/A"]


def test_quiet_is_success():
    with patch("urllib.request.urlopen", return_value=io.BytesIO(QUIET)) as request:
        assert checker.check("http://logs/", [("example/A", "_time:60s * | stats count()")]) == 0
    url, body = request.call_args.args
    assert url == "http://logs/select/logsql/stats_query"
    assert urllib.parse.parse_qs(body) == {b"query": [b"_time:60s * | stats count()"]}


@pytest.mark.parametrize("error", [TimeoutError(), http.client.IncompleteRead(b""),
                                   b'{"status":"error"}', b'{"status":"success"}', b""])
def test_error_names_rule_and_keeps_checking(error, capsys):
    first = io.BytesIO(error) if isinstance(error, bytes) else error
    with patch("urllib.request.urlopen", side_effect=[first, io.BytesIO(QUIET)]) as request:
        assert checker.check("http://logs", [("broken/B", "bad"), ("ok/A", "good")]) == 1
        assert request.call_count == 2
    assert "FAIL broken/B" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["alert-rules-grafana.yml", "missing.yml"])
def test_no_vm_queries_fails(name, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["checker", "--rules", str(TEMPLATES / name)])
    with pytest.raises(SystemExit) as exc:
        checker.main()
    assert exc.value.code == 2


def test_untyped_datasource_is_not_silently_skipped():
    doc = yaml.safe_load((TEMPLATES / "alert-rules-vm.yml").read_text())
    del doc["groups"][0]["rules"][0]["data"][0]["model"]["datasource"]
    with pytest.raises(ValueError, match="sib-falco-drops/A has no datasource type"):
        list(checker.expressions(doc))


def test_http_rejection_includes_bounded_diagnostic(capsys):
    error = urllib.error.HTTPError("http://logs", 422, "invalid", {}, io.BytesIO(b"parse error" + b"x" * 500))
    with patch("urllib.request.urlopen", side_effect=error):
        assert checker.check("http://logs", [("broken/B", "bad")]) == 1
    message = capsys.readouterr().err
    assert "broken/B" in message and "parse error" in message and len(message) < 400
