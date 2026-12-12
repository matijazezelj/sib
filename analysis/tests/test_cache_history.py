"""Analysis cache: history views and cache keys (#94, #95).

History list and detail agree on what is live (TTL), never write, and the
list filters before it limits. Cache keys keep apart alerts whose cached
page would show another alert's host, priority or obfuscation mapping, while
alerts that differ only in timestamps or PIDs still share one entry.
"""

import importlib
import json
import os
import sys
from datetime import datetime, timedelta

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analyzer

TOKEN = "t"

BASE = ("Sensitive file opened (user=alice user_uid=1000 pid=4242 "
        "container_id=0123456789ab connection=10.0.0.5:4444 "
        "evt=2026-01-09T12:34:56.789Z)")


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("ANALYSIS_API_TOKEN", TOKEN)
    monkeypatch.setenv("ANALYSIS_CACHE_DIR", str(tmp_path))
    sys.modules.pop("api", None)
    mod = importlib.import_module("api")
    monkeypatch.setattr(mod, "CACHE_DIR", tmp_path)
    return mod


class CountingProvider:
    def __init__(self):
        self.calls = 0

    def analyze(self, system_prompt, user_prompt):
        self.calls += 1
        return {"summary": f"call {self.calls}", "risk": {"severity": "low"}}


def _stub_analyzer(api, monkeypatch):
    provider = CountingProvider()

    def make(config):
        a = analyzer.AlertAnalyzer.__new__(analyzer.AlertAnalyzer)
        a.config, a.obfuscation_level, a.provider = config, "standard", provider
        a.aib_client = None
        a.backend, a.log_client = "loki", None
        return a

    monkeypatch.setattr(api, "AlertAnalyzer", make)
    monkeypatch.setattr(api, "_shared_aib_ready", False)
    return provider


def _entry(api, tmp_path, key, age_s=0, mtime=None, **extra):
    data = {
        "cache_key": key,
        "timestamp": (datetime.now() - timedelta(seconds=age_s)).isoformat(),
        "original_output": "out",
        "rule": "r", "priority": "Critical", "hostname": "h",
        "analysis": {"summary": "s", "risk": {"severity": "high"}},
        "obfuscated_output": "", "obfuscation_mapping": {}, "aib_context": {},
        "dedup_count": 1, "last_seen": datetime.now().isoformat(),
    }
    data.update(extra)
    path = tmp_path / f"{key}.json"
    path.write_text(json.dumps(data))
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def _client(api):
    return api.app.test_client()


# ---------- history: TTL, read-only, filter before limit (#94) ----------

def test_expired_entry_absent_from_list_and_detail(api, tmp_path):
    _entry(api, tmp_path, "a" * 16, age_s=api.CACHE_TTL + 60)
    c = _client(api)
    assert c.get(f"/api/history?token={TOKEN}").get_json() == []
    assert c.get(f"/history/{'a' * 16}?token={TOKEN}").status_code == 404
    assert "0 cached analyses" in c.get(f"/history?token={TOKEN}").get_data(as_text=True)


def test_list_and_detail_agree(api, tmp_path):
    _entry(api, tmp_path, "b" * 16)
    _entry(api, tmp_path, "c" * 16, timestamp="not a date")
    _entry(api, tmp_path, "d" * 16, timestamp=None)
    (tmp_path / ("e" * 16 + ".json")).write_text("[1, 2]")
    (tmp_path / ("f" * 16 + ".json")).write_text("{broken")
    c = _client(api)
    listed = {a["cache_key"] for a in c.get(f"/api/history?token={TOKEN}").get_json()}
    assert listed == {"b" * 16}
    for key in ("b", "c", "d", "e", "f"):
        status = c.get(f"/history/{key * 16}?token={TOKEN}").status_code
        assert (status == 200) == (key * 16 in listed), key


def test_limit_applies_after_filtering(api, tmp_path):
    now = datetime.now().timestamp()
    _entry(api, tmp_path, "0" * 16, mtime=now - 1000)  # the only live one, oldest file
    for i in range(1, 6):
        _entry(api, tmp_path, str(i) * 16, age_s=api.CACHE_TTL + 60, mtime=now - i)
    got = _client(api).get(f"/api/history?limit=1&token={TOKEN}").get_json()
    assert [a["cache_key"] for a in got] == ["0" * 16]


@pytest.mark.parametrize("limit", ["0", "-5", "abc"])
def test_bad_limit_is_clamped(api, tmp_path, limit):
    _entry(api, tmp_path, "a" * 16)
    got = _client(api).get(f"/api/history?limit={limit}&token={TOKEN}").get_json()
    assert len(got) == 1


def test_history_views_do_not_write(api, tmp_path):
    path = _entry(api, tmp_path, "a" * 16, mtime=1_700_000_000)
    before = (path.read_bytes(), path.stat().st_mtime)
    c = _client(api)
    c.get(f"/history?token={TOKEN}")
    c.get(f"/api/history?token={TOKEN}")
    c.get(f"/history/{'a' * 16}?token={TOKEN}")
    c.get(f"/?token={TOKEN}")
    assert (path.read_bytes(), path.stat().st_mtime) == before


def test_detail_rejects_odd_keys(api, tmp_path):
    (tmp_path / "x.json").write_text(json.dumps({"timestamp": datetime.now().isoformat()}))
    assert _client(api).get(f"/history/x?token={TOKEN}").status_code == 404
    assert api.read_cached_analysis("../x") is None


def test_index_count_matches_history(api, tmp_path):
    _entry(api, tmp_path, "a" * 16)
    _entry(api, tmp_path, "b" * 16, age_s=api.CACHE_TTL + 60)
    body = _client(api).get(f"/?token={TOKEN}").get_data(as_text=True)
    assert '<div class="stat-value">1</div>' in body


# ---------- /analyze: dedup preserved, collisions prevented (#95) ----------

def _analyze(api, output, rule="r", priority="Critical", hostname="h"):
    from urllib.parse import urlencode
    qs = urlencode({"output": output, "rule": rule, "priority": priority,
                    "hostname": hostname, "store": "false",
                    "show_mapping": "true", "token": TOKEN})
    return _client(api).get(f"/analyze?{qs}")


def test_analyze_hit_still_counts_dedup(api, monkeypatch, tmp_path):
    provider = _stub_analyzer(api, monkeypatch)
    _analyze(api, BASE)
    later = BASE.replace("pid=4242", "pid=99").replace("12:34:56.789Z", "13:00:00.000Z")
    resp = _analyze(api, later)
    assert provider.calls == 1
    assert "Cached" in resp.get_data(as_text=True)
    [entry] = [json.loads(p.read_text()) for p in tmp_path.glob("*.json")]
    assert entry["dedup_count"] == 2


@pytest.mark.parametrize("change", [
    {"hostname": "other-host"},
    {"priority": "Notice"},
    {"rule": "r2"},
    {"output": BASE.replace("10.0.0.5", "10.0.0.6")},
    {"output": BASE.replace("10.0.0.5:4444", "10.0.0.5:5555")},
    {"output": BASE.replace("user_uid=1000", "user_uid=1001")},
    {"output": BASE.replace("0123456789ab", "ba9876543210")},
    {"output": BASE.replace("user=alice", "user=bob")},
])
def test_different_alert_is_not_served_from_cache(api, monkeypatch, tmp_path, change):
    provider = _stub_analyzer(api, monkeypatch)
    _analyze(api, BASE)
    args = {"output": BASE, "rule": "r", "priority": "Critical", "hostname": "h", **change}
    body = _analyze(api, **args).get_data(as_text=True)
    assert provider.calls == 2
    assert "Cached" not in body.split("</h1>")[0]
    assert len(list(tmp_path.glob("*.json"))) == 2


def test_keys_share_only_on_unmapped_differences(api):
    k = api.get_cache_key
    assert k(BASE, "r", "Critical", "h") == k(
        BASE.replace("pid=4242", "pid=1").replace("2026-01-09T12", "2026-02-01T08"),
        "r", "Critical", "h")
    assert k(BASE, "r", "Critical", "h") != k(BASE, "r", "Critical", "h2")
    assert k(BASE, "r", "Critical", "h") != k(BASE, "r", "Warning", "h")


def test_key_fields_are_unambiguous(api):
    assert api.get_cache_key("a:b", "c") != api.get_cache_key("a", "b:c")


def test_key_is_versioned(api):
    key = api.get_cache_key(BASE, "r")
    assert key.startswith(f"v{api.CACHE_KEY_VERSION}-")
    assert api._CACHE_KEY_RE.match(key)


def test_old_format_entry_not_served_for_other_host(api, monkeypatch, tmp_path):
    """Even a key match is a miss if the stored entry names another host."""
    provider = _stub_analyzer(api, monkeypatch)
    key = api.get_cache_key(BASE, "r", "Critical", "h")
    _entry(api, tmp_path, key, hostname="someone-else")
    _analyze(api, BASE)
    assert provider.calls == 1


@pytest.mark.parametrize("level", ["standard", "paranoid"])
@pytest.mark.parametrize("variant", [
    BASE.replace("pid=4242", "pid=7"),
    BASE.replace("2026-01-09T12:34:56.789Z", "2026-03-03T03:03:03Z"),
    BASE.replace("10.0.0.5", "192.168.1.9"),
    BASE.replace("user_uid=1000", "user_uid=0"),
    BASE.replace("0123456789ab", "fedcba987654"),
    BASE + " ts=1736424896123",
    BASE + " ts=1736424896",
    BASE.replace("user=alice", "user=carol"),
    BASE + " host=db1.example.com",
])
def test_same_key_implies_same_mapping(api, monkeypatch, level, variant):
    """Whatever a variant changes, a shared key never shows a foreign mapping."""
    from obfuscator import obfuscate_alert
    monkeypatch.setitem(api.config.setdefault("analysis", {}), "obfuscation_level", level)

    def mapping(out):
        return obfuscate_alert({"output": out, "_labels": {"hostname": "h"}}, level)[1]

    if api.get_cache_key(BASE, "r", "Critical", "h") == api.get_cache_key(variant, "r", "Critical", "h"):
        assert mapping(BASE) == mapping(variant)


@pytest.mark.parametrize("level", ["minimal", "standard", "paranoid"])
@pytest.mark.parametrize("other", [
    BASE.replace("10.0.0.5", "10.0.0.6"),
    BASE.replace("10.0.0.5:4444", "10.0.0.5:4445"),
    BASE.replace("user_uid=1000", "user_uid=1001"),
    BASE.replace("0123456789ab", "0123456789ac"),
])
def test_identity_changes_change_key_at_every_level(api, monkeypatch, level, other):
    """Even with obfuscation at minimal (empty mapping), IPs, ports, uids and
    container IDs keep alerts apart."""
    monkeypatch.setitem(api.config.setdefault("analysis", {}), "obfuscation_level", level)
    assert api.get_cache_key(BASE, "r", "Critical", "h") != api.get_cache_key(other, "r", "Critical", "h")


def test_concurrent_writes_use_distinct_temp_files(api, tmp_path):
    import threading
    path = tmp_path / ("a" * 16 + ".json")
    errors = []

    def write(i):
        try:
            for _ in range(20):
                api._write_cache_file(path, {"i": i, "timestamp": datetime.now().isoformat()})
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=write, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert json.loads(path.read_text())["i"] in range(8)
    assert [p.name for p in tmp_path.iterdir()] == [path.name]
