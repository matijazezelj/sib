"""Opt-in local Falcosidekick -> storage -> Grafana notification round trip.

SIB_TEST_DELIVERY=1 pytest -s scripts/tests/test_delivery_docker.py
No published ports, host config, Docker socket mounts or external recipients.
"""

import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(os.getenv("SIB_TEST_DELIVERY") != "1",
                                reason="set SIB_TEST_DELIVERY=1 to test local Docker webhooks")

# Store only the matching event and alert transitions. POST from the test
# container after the local receiver, storage and Grafana are all ready.
PROBE = r'''
import datetime
import http.server
import json
import threading
import time
import urllib.request

rule = "Falco internal: syscall event drop"
host = "sib-delivery-test"
received = []


class Receiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/sidekick" and data.get("rule") == rule and data.get("hostname") == host:
            received.append("sidekick")
        if self.path == "/grafana":
            for alert in data["alerts"]:
                labels = alert["labels"]
                if labels.get("alertname") == "Falco dropping syscall events" and labels.get("hostname") == host:
                    received.append(alert["status"])
        self.send_response(200)
        self.end_headers()


server = http.server.HTTPServer(("0.0.0.0", 8080), Receiver)
threading.Thread(target=server.serve_forever, daemon=True).start()
for url in (STORAGE, "http://grafana:3000/api/health", "http://sidekick:2801/healthz"):
    for attempt in range(90):
        try:
            with urllib.request.urlopen(url, timeout=3):
                break
        except OSError:
            if attempt == 89:
                raise
            time.sleep(1)

body = {"output": "SIB delivery test", "priority": "Warning", "rule": rule, "hostname": host,
        "time": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": "syscall", "tags": ["test"], "output_fields": {"evt.time": time.time_ns()}}
request = urllib.request.Request("http://sidekick:2801/", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "Accept": "application/json"})
try:
    with urllib.request.urlopen(request, timeout=10) as response:
        print("Sidekick accepted event", response.status)
except urllib.error.HTTPError as error:
    raise SystemExit(f"Sidekick rejected event: {error.read()!r}")
for attempt in range(170):
    if "sidekick" in received and "firing" in received and "resolved" in received[received.index("firing")+1:]:
        print("Local delivery verified", received)
        break
    time.sleep(1)
else:
    raise SystemExit(f"Missing delivery or recovery, got {received}")
'''


def service(path, name):
    return yaml.safe_load((REPO / path).read_text())["services"][name]


@pytest.mark.parametrize("stack", ["vm", "grafana"])
def test_delivery(tmp_path, stack):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    alerting = tmp_path / "grafana/provisioning/alerting"
    shutil.copytree(REPO / "grafana/provisioning/alerting/templates", alerting / "templates")
    (tmp_path / "alerting/config").mkdir(parents=True)
    env = {"STACK": stack, "PATH": os.environ["PATH"], "WEBHOOK_ADDRESS": "http://probe:8080/sidekick",
           "GRAFANA_ALERT_WEBHOOK_URL": "http://probe:8080/grafana", "GRAFANA_ALERT_WEBHOOK_TYPE": "webhook"}
    for script in ("generate-sidekick-config.sh", "generate-grafana-alerting.sh"):
        shutil.copy(REPO / "scripts" / script, scripts)
        subprocess.run(["bash", scripts / script], cwd=tmp_path, env=env, check=True)

    # Keep one real pipeline rule and accelerate its window and routing timers.
    rules = yaml.safe_load((alerting / "alert-rules.yml").read_text())
    group, = [g for g in rules["groups"] if g["name"] == "Pipeline health"]
    rule, = [r for r in group["rules"] if r["uid"] == "sib-falco-drops"]
    query = rule["data"][0]
    query["relativeTimeRange"]["from"] = 60
    query["model"]["expr"] = query["model"]["expr"].replace("[15m]", "[1m]")
    group.update(interval="10s", rules=[rule])
    rules["groups"] = [group]
    provision = tmp_path / "rules"
    provision.mkdir()
    (provision / "rule.yaml").write_text(yaml.safe_dump(rules))
    notifications = yaml.safe_load((alerting / "notifications.yml").read_text())
    for route in notifications["policies"][0]["routes"]:
        route.update(group_wait="1s", group_interval="10s")
    (provision / "notifications.yaml").write_text(yaml.safe_dump(notifications))

    storage = "victorialogs" if stack == "vm" else "loki"
    ready = "http://sib-victorialogs:9428/health" if stack == "vm" else "http://sib-loki:3100/ready"
    backend = service(f"storage/compose-{stack}.yaml", storage)
    grafana = service("grafana/compose.yaml", "grafana")
    shutil.copy(REPO / f"grafana/provisioning/datasources/templates/datasources-{stack}.yml",
                tmp_path / "sources.yml")
    services = {
        f"sib-{storage}": {"image": backend["image"], "command": backend["command"]},
        "probe": {"image": "python:3.12-alpine", "command": ["python", "-u", "/probe.py"],
                  "volumes": ["./probe.py:/probe.py:ro"]},
        "sidekick": {"image": service("alerting/compose.yaml", "sidekick")["image"],
                     "group_add": [str(os.getgid())], "command": ["-c", "/config.yaml"],
                     "volumes": ["./alerting/config/config.yaml:/config.yaml:ro"]},
        "grafana": {"image": grafana["image"],
                    "environment": [v for v in grafana["environment"] if v.startswith("GF_INSTALL_PLUGINS=")]
                    + ["GRAFANA_ALERT_WEBHOOK_URL=http://probe:8080/grafana"],
                    "volumes": ["./rules:/etc/grafana/provisioning/alerting:ro",
                                "./sources.yml:/etc/grafana/provisioning/datasources/sources.yml:ro"]},
    }
    if stack == "grafana":
        shutil.copy(REPO / "storage/config/loki-config.yml", tmp_path)
        services["sib-loki"]["volumes"] = ["./loki-config.yml:/etc/loki/loki-config.yml:ro"]
    (tmp_path / "probe.py").write_text(f"STORAGE = {ready!r}\n" + PROBE)
    (tmp_path / "compose.yaml").write_text(yaml.safe_dump({"services": services}))
    project = "sib-delivery-" + uuid.uuid4().hex[:12]

    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME") or k.startswith("DOCKER_")}

    def compose(*args, timeout=120):
        return subprocess.run(["docker", "compose", "-p", project, "-f", "compose.yaml", *args],
                              cwd=tmp_path, check=True, timeout=timeout, env=env)

    def diagnostic(*args):
        try:
            compose(*args)
        except (OSError, subprocess.SubprocessError) as error:
            print(f"Additional failure during compose {args[0]}: {error}")

    try:
        compose("up", "--exit-code-from", "probe", "--attach", "probe", timeout=420)
    except BaseException:
        diagnostic("logs", "--tail", "12", "sidekick", "grafana", f"sib-{storage}")
        diagnostic("down", "-v")
        raise
    else:
        compose("down", "-v")
