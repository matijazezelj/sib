"""Opt-in check that the Loki dashboards show the right numbers.

SIB_TEST_COUNTS=1 pytest -s scripts/tests/test_dashboard_counts_docker.py

Puts exactly 1,000 made-up events with known hosts, priorities and ages into a
throwaway Loki, runs the provisioned panels' own queries through a throwaway
Grafana, and applies each panel's own reducer. The expected numbers come from
the list of events, never from a query. Loopback ports, own network, no host
config. SIB_DASHBOARDS=<dir> tests another copy of the dashboards.
"""

import collections
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
DASH = Path(os.getenv("SIB_DASHBOARDS", REPO / "grafana/provisioning/dashboards/loki"))
pytestmark = pytest.mark.skipif(os.getenv("SIB_TEST_COUNTS") != "1",
                                reason="set SIB_TEST_COUNTS=1 to check dashboard numbers in local Docker")

WEIGHTS = {"Critical": 25, "Error": 10, "Warning": 3, "Notice": 1}
WINDOWS = {"5m": 300, "30m": 1800, "1h": 3600, "24h": 86400}
Event = collections.namedtuple("Event", "age host priority rule")


def events():
    """1,000 events: 100 in the last 5 minutes, 300 in 30, 600 in an hour, all in 24 hours.
    `quiet` only ever has Notice events."""
    out = []
    for i in range(1000):
        lo, hi = (0, 300) if i < 100 else (300, 1800) if i < 300 else (1800, 3600) if i < 600 else (3600, 86400)
        first = 0 if i < 100 else 100 if i < 300 else 300 if i < 600 else 600
        size = {0: 100, 100: 200, 300: 300, 600: 400}[first]
        age = lo + 5 + (hi - lo - 10) * (i - first) / size      # never on a window's edge
        host = ("web", "db", "quiet")[i % 3]
        priority = "Notice" if host == "quiet" else ("Critical", "Error", "Warning", "Notice", "Notice")[i % 5]
        out.append(Event(age, host, priority, f"Rule {i % 11}"))
    return out


EVENTS = events()


def expected(window, host=None, priority=None):
    return [e for e in EVENTS if e.age < WINDOWS[window] and host in (None, e.host)
            and (priority is None or e.priority in priority)]


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout.strip()


def http(url, body=None):
    req = urllib.request.Request(url, json.dumps(body).encode() if body is not None else None,
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
    return json.loads(data) if data.startswith((b"{", b"[")) else data


def wait(what, check, seconds=90):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if check():
                return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(1)
    pytest.fail(f"{what} was not ready after {seconds} s")


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    run = "sib-counts-" + uuid.uuid4().hex[:8]
    images = {name: yaml.safe_load((REPO / path).read_text())["services"][name]["image"] for name, path in
              (("loki", "storage/compose-grafana.yaml"), ("grafana", "grafana/compose.yaml"))}
    versions = dict(line.split("=", 1) for line in (REPO / ".env.example").read_text().splitlines()
                    if "=" in line and not line.startswith("#"))

    def image(name):
        ref = images[name]
        if "${" in ref:
            repo, var = ref.split("${", 1)
            var, _, default = var.rstrip("}").partition(":-")
            ref = repo + (versions.get(var) or default)
        return ref

    prov = tmp_path_factory.mktemp("prov")
    prov.chmod(0o755)
    (prov / "loki.yml").write_text(yaml.safe_dump({"apiVersion": 1, "datasources": [
        {"name": "Loki", "uid": "loki", "type": "loki", "access": "proxy", "url": "http://loki:3100"}]}))
    (prov / "loki.yml").chmod(0o644)
    docker("network", "create", run)
    try:
        docker("run", "-d", "--name", run + "-loki", "--network", run, "--network-alias", "loki",
               "-p", "127.0.0.1::3100", image("loki"), "-config.file=/etc/loki/local-config.yaml")
        docker("run", "-d", "--name", run + "-grafana", "--network", run, "-p", "127.0.0.1::3000",
               "-e", "GF_AUTH_ANONYMOUS_ENABLED=true", "-e", "GF_ANALYTICS_REPORTING_ENABLED=false",
               "-e", "GF_ANALYTICS_CHECK_FOR_UPDATES=false",
               "-v", f"{prov}:/etc/grafana/provisioning/datasources:ro", image("grafana"))
        loki = "http://" + docker("port", run + "-loki", "3100").splitlines()[0]
        grafana = "http://" + docker("port", run + "-grafana", "3000").splitlines()[0]
        wait("Loki", lambda: b"ready" in http(loki + "/ready"))
        now = int(time.time()) - 5
        streams = collections.defaultdict(list)
        for i, e in enumerate(EVENTS):
            streams[(e.host, e.priority, e.rule)].append([str(int((now - e.age) * 1e9) + i), f"synthetic event {i}"])
        http(loki + "/loki/api/v1/push", {"streams": [
            {"stream": {"source": "syscall", "hostname": h, "priority": p, "rule": r}, "values": sorted(v)}
            for (h, p, r), v in streams.items()]})
        # Grafana can serve requests a moment before its Loki plugin answers.
        probe = {"refId": "A", "expr": 'sum(count_over_time({source="syscall"}[24h]))', "queryType": "instant"}
        wait("1,000 events through Grafana", lambda: values(query(grafana, now, "24h", [probe])["A"]) == [1000])
        yield grafana, now
    finally:
        for name in ("-grafana", "-loki"):
            subprocess.run(["docker", "rm", "-f", "-v", run + name], capture_output=True)
        subprocess.run(["docker", "network", "rm", run], capture_output=True)


def query(grafana, now, window, targets, points=500, host=".*"):
    """Send a panel's targets the way Grafana's browser code does."""
    queries = []
    for t in targets:
        kind = t.get("queryType") or ("instant" if t.get("instant") else "range")
        queries.append({"refId": t["refId"], "datasource": {"type": "loki", "uid": "loki"}, "queryType": kind,
                        "expr": t["expr"].replace("$hostname", host).replace("$__range", f"{WINDOWS[window]}s"),
                        "maxDataPoints": points, "intervalMs": max(1000, WINDOWS[window] * 1000 // points)})
    body = {"queries": queries, "from": str((now - WINDOWS[window]) * 1000), "to": str(now * 1000)}
    results = http(grafana + "/api/ds/query", body)["results"]
    for ref, r in results.items():
        assert not r.get("error"), f"{ref}: {r['error']}"
    return {ref: r.get("frames") or [] for ref, r in results.items()}


def values(frames):
    out = []
    for f in frames:
        for field, column in zip(f["schema"]["fields"], f["data"]["values"]):
            if field["type"] == "number":
                out += column
    return out


def series(frames, label):
    """label value -> its numbers, for one frame per series and for one table."""
    out = collections.defaultdict(list)
    for f in frames:
        names = [x["name"] for x in f["schema"]["fields"]]
        for field, column in zip(f["schema"]["fields"], f["data"]["values"]):
            if field["type"] != "number":
                continue
            if label in names:
                for key, v in zip(f["data"]["values"][names.index(label)], column):
                    out[key].append(v)
            else:
                out[(field.get("labels") or {}).get(label)] += column
    return dict(out)


REDUCE = {"sum": sum, "lastNotNull": lambda v: v[-1]}


def reducer(panel):
    calc, = panel["options"]["reduceOptions"]["calcs"]
    return REDUCE[calc]


def panel(name, title=None, id=None):
    p, = [p for p in json.loads((DASH / name).read_text())["panels"]
          if (p.get("title") == title if title else p["id"] == id)]
    return p


TILES = [("security-overview.json", {"title": "Total Events"}, None),
         ("security-overview.json", {"title": "Critical/Error Events"}, ("Critical", "Error")),
         ("security-overview.json", {"title": "Warning Events"}, ("Warning",)),
         ("security-overview.json", {"title": "Notice Events"}, ("Notice",)),
         ("fleet-overview.json", {"title": "Security Events"}, None),
         ("risk-scores.json", {"id": 2}, ("Critical",)),
         ("risk-scores.json", {"id": 3}, ("Error",)),
         ("risk-scores.json", {"id": 4}, ("Warning",)),
         ("risk-scores.json", {"id": 5}, ("Notice",))]


@pytest.mark.parametrize("points", [100, 1500], ids=["narrow", "wide"])
@pytest.mark.parametrize("window", WINDOWS)
def test_totals(stack, window, points):
    wrong = []
    for name, which, priority in TILES:
        p = panel(name, **which)
        frames = query(*stack, window, p["targets"], points)
        got, want = reducer(p)(values(frames["A"]) or [0]), len(expected(window, priority=priority))
        if got != want:
            wrong.append(f"{name} {which}: shows {got}, there are {want}")
    assert not wrong, "\n".join(wrong)


@pytest.mark.parametrize("host", ["web", "db", "quiet", "nobody"])
def test_totals_follow_the_host_filter(stack, host):
    p = panel("security-overview.json", "Total Events")
    frames = query(*stack, "1h", p["targets"], host=host)
    assert reducer(p)(values(frames["A"]) or [0]) == len(expected("1h", host=host))


@pytest.mark.parametrize("window", WINDOWS)
@pytest.mark.parametrize(("name", "title", "label"), [
    ("security-overview.json", "Events by Priority", "priority"),
    ("security-overview.json", "Events by Rule", "rule"),
    ("risk-scores.json", "Top Detection Rules", "rule")])
def test_pies(stack, window, name, title, label):
    p = panel(name, title)
    got = {k: reducer(p)(v) for k, v in series(query(*stack, window, p["targets"])["A"], label).items()}
    want = collections.Counter(getattr(e, label) for e in expected(window))
    if title.startswith("Top"):     # eight largest; ties may go either way
        assert sorted(got.values()) == sorted(want.values())[-8:]
        assert all(want[k] == v for k, v in got.items())
    else:
        assert got == want


@pytest.mark.parametrize("window", WINDOWS)
def test_risk_score(stack, window):
    p = panel("risk-scores.json", "Security Posture")
    got = reducer(p)(values(query(*stack, window, p["targets"])["A"]))
    assert got == sum(WEIGHTS[e.priority] for e in expected(window))


@pytest.mark.parametrize("window", WINDOWS)
def test_every_host_has_a_risk(stack, window):
    """Each severity needs a number for each host. A missing one makes the risk NaN."""
    p = panel("risk-scores.json", "Host Risk Assessment")
    frames = query(*stack, window, p["targets"])
    for priority in WEIGHTS:
        got = {k: v[-1] for k, v in series(frames[priority], "hostname").items()}
        assert got == {h: len(expected(window, h, (priority,))) for h in ("web", "db", "quiet")}, priority
