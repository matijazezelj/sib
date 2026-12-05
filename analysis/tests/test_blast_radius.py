"""The AIB blast radius on the analysis page and in the prompt (#57).

AIB returns blast_radius.affected_nodes as an int count (plus a nodes list in
newer versions); the page used |length on it and failed to render.
"""

import importlib
import os
import sys

import pytest
from flask import render_template_string

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aib_bridge import format_aib_context  # noqa: E402


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("ANALYSIS_API_TOKEN", "t")
    monkeypatch.setenv("ANALYSIS_CACHE_DIR", str(tmp_path))
    sys.modules.pop("api", None)
    return importlib.import_module("api")


def _render(api, blast_radius):
    ctx = {"node": {"metadata": {}}, "node_id": "vm:host:db1", "blast_radius": blast_radius}
    with api.app.test_request_context("/analyze"):
        return render_template_string(
            api.ANALYSIS_TEMPLATE, error=None, analysis={}, original_output="x",
            obfuscated_output="x", severity_class="medium", obfuscation_mapping={},
            aib_context=ctx, show_mapping=False, timestamp="now", cached=False)


@pytest.mark.parametrize("br, shown", [
    ({"affected_nodes": 7}, "7 downstream assets"),
    ({"affected_nodes": 2, "nodes": [{"id": "a"}, {"id": "b"}]}, "2 downstream assets"),
    ({"nodes": [{"id": "a"}, {"id": "b"}, {"id": "c"}]}, "3 downstream assets"),
    ({"affected_nodes": [{"id": "a"}]}, "1 downstream assets"),
])
def test_page_shows_count(api, br, shown):
    assert shown in _render(api, br)


def test_page_hides_zero(api):
    assert "Blast Radius" not in _render(api, {"affected_nodes": 0})


@pytest.mark.parametrize("br, shown", [
    ({"affected_nodes": 7}, "Blast radius: 7 downstream"),
    ({"nodes": [{"id": "a"}, {"id": "b"}]}, "Blast radius: 2 downstream"),
    ({"affected_nodes": [{"id": "a"}]}, "Blast radius: 1 downstream"),
])
def test_prompt_shows_count(br, shown):
    assert shown in format_aib_context({"node": {"id": "vm:host:db1"}, "node_id": "vm:host:db1", "blast_radius": br})
