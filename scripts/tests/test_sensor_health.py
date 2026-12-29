"""Sensor Health: the dashboard's state query and the event loss alert.

The query itself runs in promtool over made-up time series:
SIB_TEST_PROMTOOL=1 pytest scripts/tests/test_sensor_health.py (needs Docker)
"""

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
DASH = REPO / "grafana/provisioning/dashboards"
RULES = REPO / "grafana/provisioning/alerting/templates"
BEHIND = "sib-falco-falling-behind"
UNAVAILABLE, DEGRADED, HEALTHY, UNKNOWN = range(4)


def dashboard(folder):
    path, = (DASH / folder).glob("sensor-health*.json")
    return json.loads(path.read_text())


def rule(stack, uid="sib-falco-event-loss"):
    groups = yaml.safe_load((RULES / f"alert-rules-{stack}.yml").read_text())["groups"]
    found, = [r for g in groups for r in g["rules"] if r["uid"] == uid]
    return found


def column(title):
    table, = [p for p in dashboard("loki")["panels"] if p["title"] == "Sensors"]
    names = table["transformations"][1]["options"]["renameByName"]
    target, = [t for t in table["targets"] if names[f"Value #{t['refId']}"] == title]
    return target["expr"].replace("$host", ".*")


def state_query():
    return column("State")


def test_same_on_both_stacks():
    assert dashboard("loki")["panels"] == dashboard("victorialogs")["panels"]
    for uid in ("sib-falco-event-loss", BEHIND):
        assert rule("grafana", uid) == rule("vm", uid)


def test_alert_and_dashboard_share_the_limit():
    limits = {str(rule("vm", uid)["data"][1]["model"]["conditions"][0]["evaluator"]["params"][0]) for uid in ("sib-falco-event-loss", BEHIND)}
    assert set(re.findall(r"(?:>|<=) (0\.\d+)", state_query())) == limits


# One sample a minute. "_" is a missing sample.
SERIES = {
    "healthy": ("1+0x60", "0+60000x60", "0+0x60"),
    "small-loss": ("1+0x60", "0+60000x60", "0+300x60"),                       # 0.5%
    "losing": ("1+0x60", "0+60000x60", "0+3000x60"),                          # 5%
    "recovers": ("1+0x60", "0+60000x60", "0+3000x20 60000+0x39"),
    "down": ("1+0x20 0+0x39", "0+60000x20 _x39", "0+0x20 _x39"),
    "collector-gone": ("1+0x20 _x39", "0+60000x20 _x39", "0+0x20 _x39"),
    "losing-then-down": ("1+0x20 0+0x39", "0+60000x20 _x39", "0+3000x20 _x39"),
    "no-counters": ("1+0x60", None, None),
    "restarts": ("1+0x60", "0+60000x25 0+60000x34", "0+0x60"),
    # A real case: Falco's own clock reads fill the total, so 4,000 lost events a second are only 0.9%.
    "flooded": ("1+0x60", "0+21600000x60", "0+194400x60", "0.98+0x60"),
    "busy": ("1+0x60", "0+21600000x60", "0+0x60", "0.98+0x60"),               # a full core, nothing lost
    "calm-loss": ("1+0x60", "0+60000x60", "0+300x60", "0.2+0x60"),
}


@pytest.mark.skipif(os.getenv("SIB_TEST_PROMTOOL") != "1", reason="needs Docker and SIB_TEST_PROMTOOL=1")
def test_states(tmp_path):
    series = []
    for host, columns in SERIES.items():
        for name, vals in zip(("up", "falcosecurity_scap_n_evts_total", "falcosecurity_scap_n_drops_total",
                               "falcosecurity_falco_cpu_usage_ratio"), columns):
            if vals:
                series.append({"series": f'{name}{{job="falco", host="{host}"}}', "values": vals})

    def expect(minute, **states):
        return {"eval_time": f"{minute}m", "expr": state_query(),
                "exp_samples": [{"labels": f'{{host="{h}"}}', "value": v} for h, v in states.items()]}

    before = {"healthy": HEALTHY, "small-loss": HEALTHY, "losing": DEGRADED, "recovers": DEGRADED, "down": HEALTHY,
              "collector-gone": HEALTHY, "losing-then-down": DEGRADED, "no-counters": UNKNOWN, "restarts": HEALTHY,
              "flooded": DEGRADED, "busy": HEALTHY, "calm-loss": HEALTHY}
    after = before | {"recovers": HEALTHY, "down": UNAVAILABLE, "collector-gone": UNAVAILABLE,
                      "losing-then-down": UNAVAILABLE}
    stopped = ("down", "collector-gone", "losing-then-down")
    first = {h: UNKNOWN for h in SERIES}        # a single sample says nothing about loss yet
    alert, behind = rule("vm"), rule("vm", BEHIND)
    (tmp_path / "rules.yml").write_text(yaml.safe_dump({"groups": [{"name": "g", "rules": [
        {"alert": "loss", "for": alert["for"], "expr": f"({alert['data'][0]['model']['expr']}) > 0.01"},
        {"alert": "behind", "for": behind["for"], "expr": f"({behind['data'][0]['model']['expr']}) > 0.9"}]}]}))
    fired = [{"exp_labels": {"alertname": "loss", "host": "losing"}}]
    (tmp_path / "test.yml").write_text(yaml.safe_dump({"rule_files": ["rules.yml"], "evaluation_interval": "1m", "tests": [
        {"interval": "1m", "input_series": series,
         "promql_expr_test": [expect(0, **first), expect(15, **before), expect(30, **before | {
             "recovers": HEALTHY, "down": UNAVAILABLE, "collector-gone": UNAVAILABLE,
             "losing-then-down": UNAVAILABLE}), expect(55, **after),
             # the collector stopped at minute 20: old samples must not look current
             {"eval_time": "23m", "expr": f'({state_query()}) == 0', "exp_samples": [
                 {"labels": f'{{host="{h}"}}', "value": 0} for h in ("collector-gone", "down", "losing-then-down")]},
             {"eval_time": "35m", "expr": column("Last answer"), "exp_samples": [
                 {"labels": f'{{host="{h}"}}', "value": 900 if h in stopped else 0} for h in SERIES]},
             {"eval_time": "35m", "expr": f'count({column("Loss")})', "exp_samples": [{"labels": "{}", "value": 8}]}],
         "alert_rule_test": [{"eval_time": "5m", "alertname": "loss", "exp_alerts": []},
                             {"eval_time": "55m", "alertname": "loss", "exp_alerts": fired},
                             {"eval_time": "5m", "alertname": "behind", "exp_alerts": []},
                             {"eval_time": "55m", "alertname": "behind", "exp_alerts": [{"exp_labels": {"alertname": "behind", "host": "flooded"}}]}]},
        {"interval": "1m", "input_series": [],
         "promql_expr_test": [{"eval_time": "10m", "expr": state_query(), "exp_samples": []}]}]}))
    tmp_path.chmod(0o755)
    image = yaml.safe_load((REPO / "storage/compose-grafana.yaml").read_text())["services"]["prometheus"]["image"]
    if "${" in image:
        env = dict(x.split("=", 1) for x in (REPO / ".env.example").read_text().splitlines() if "=" in x and x[0] != "#")
        image = re.sub(r"\$\{(\w+)(?::-([^}]*))?\}", lambda m: env.get(m[1]) or m[2], image)
    run = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path}:/t:ro", "--entrypoint",
                          "promtool", image, "test", "rules", "/t/test.yml"], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
