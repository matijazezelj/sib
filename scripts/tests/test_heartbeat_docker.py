"""Opt-in local check of the SIB Grafana heartbeat against a real metrics store.

SIB_TEST_HEARTBEAT=1 pytest -s scripts/tests/test_heartbeat_docker.py

The heartbeat rule, contact point and route come from the generator unchanged
except for their timers. A recorder container stands in for the external
monitor. The metrics store is stopped and started again to check that the
pings stop and resume. Isolated project, internal network, no published
ports, no host config, no external recipients.
"""

import itertools
import json
import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(os.getenv("SIB_TEST_HEARTBEAT") != "1",
                                reason="set SIB_TEST_HEARTBEAT=1 to test the heartbeat in local Docker")

HEARTBEAT_URL = "http://probe:8080/heartbeat"
ALERTS_URL = "http://probe:8080/alerts"
EVAL = 10          # rule interval (1m in SIB)
GROUP = 10         # heartbeat route group_interval (1m in SIB)
REPEAT = 20        # heartbeat route repeat_interval (5m in SIB)

# Records every POST as one JSON line on stdout; the test reads compose logs.
PROBE = r'''
import http.server, json, time

class Recorder(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            data = json.loads(body)
            alerts = [{"status": a.get("status"), "labels": a.get("labels", {})} for a in data.get("alerts", [])]
            status = data.get("status")
        except ValueError:
            alerts, status = None, None
        print("POST " + json.dumps({"t": time.time(), "path": self.path, "status": status,
                                    "alerts": alerts}), flush=True)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass

http.server.HTTPServer(("0.0.0.0", 8080), Recorder).serve_forever()
'''

BACKENDS = {
    # stack: (compose file, service, name Grafana's datasource URL uses, readiness URL)
    "vm": ("storage/compose-vm.yaml", "victoriametrics", "sib-victoriametrics", "http://127.0.0.1:8428/health"),
    "grafana": ("storage/compose-grafana.yaml", "prometheus", "sib-prometheus", "http://127.0.0.1:9090/-/ready"),
}


def service(path, name):
    return yaml.safe_load((REPO / path).read_text())["services"][name]


def generate(tmp_path, stack):
    """Run the real generator in a scratch copy; return the provisioning dir."""
    (tmp_path / "scripts").mkdir()
    alerting = tmp_path / "grafana/provisioning/alerting"
    shutil.copytree(REPO / "grafana/provisioning/alerting/templates", alerting / "templates")
    shutil.copy(REPO / "scripts/generate-grafana-alerting.sh", tmp_path / "scripts")
    env = {"PATH": os.environ["PATH"], "STACK": stack, "GRAFANA_HEARTBEAT_URL": HEARTBEAT_URL,
           "GRAFANA_ALERT_WEBHOOK_URL": ALERTS_URL, "GRAFANA_ALERT_WEBHOOK_TYPE": "webhook"}
    subprocess.run(["bash", "scripts/generate-grafana-alerting.sh"], cwd=tmp_path, env=env,
                   check=True, timeout=60)

    provision = tmp_path / "provision"
    provision.mkdir()
    # Timers only: rule, matcher, receiver, labels and contact point stay as generated.
    heartbeat = yaml.safe_load((alerting / "heartbeat.yml").read_text())
    group, = heartbeat["groups"]
    assert [r["uid"] for r in group["rules"]] == ["sib-heartbeat"]
    group["interval"] = f"{EVAL}s"
    (provision / "heartbeat.yaml").write_text(yaml.safe_dump(heartbeat))

    notifications = yaml.safe_load((alerting / "notifications.yml").read_text())
    route, = [r for r in notifications["policies"][0]["routes"] if r["receiver"] == "sib-heartbeat"]
    assert route["object_matchers"] == [["alertname", "=", "SIB heartbeat"]]
    route.update(group_interval=f"{GROUP}s", repeat_interval=f"{REPEAT}s")
    (provision / "notifications.yaml").write_text(yaml.safe_dump(notifications))

    # Only the metrics datasource; no logs store or plugin download needed.
    sources = yaml.safe_load(
        (REPO / f"grafana/provisioning/datasources/templates/datasources-{stack}.yml").read_text())
    sources["datasources"] = [d for d in sources["datasources"] if d["uid"] == "prometheus"]
    (tmp_path / "sources.yaml").write_text(yaml.safe_dump(sources))
    return provision


@pytest.mark.parametrize("stack", ["vm", "grafana"])
def test_heartbeat(tmp_path, stack):
    generate(tmp_path, stack)
    path, name, host, ready = BACKENDS[stack]
    backend = service(path, name)
    command = [c for c in backend["command"] if not c.startswith("-promscrape.config=")]
    grafana = service("grafana/compose.yaml", "grafana")
    services = {
        # Real image and flags, under the hostname the generated datasource uses.
        # No container_name/ports/volumes: nothing shared with a live SIB.
        host: {"image": backend["image"], "command": command,
               "healthcheck": {"test": ["CMD", "wget", "-q", "--spider", ready],
                               "interval": "2s", "timeout": "2s", "retries": 30}},
        "probe": {"image": "python:3.12-alpine", "command": ["python", "-u", "/probe.py"],
                  "volumes": ["./probe.py:/probe.py:ro"]},
        "grafana": {"image": grafana["image"],
                    "depends_on": {host: {"condition": "service_healthy"}, "probe": {"condition": "service_started"}},
                    "environment": [f"GRAFANA_HEARTBEAT_URL={HEARTBEAT_URL}",
                                    f"GRAFANA_ALERT_WEBHOOK_URL={ALERTS_URL}",
                                    "GF_ANALYTICS_REPORTING_ENABLED=false",
                                    "GF_ANALYTICS_CHECK_FOR_UPDATES=false",
                                    "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false"],
                    "volumes": ["./provision:/etc/grafana/provisioning/alerting:ro",
                                "./sources.yaml:/etc/grafana/provisioning/datasources/sources.yaml:ro"]},
    }
    (tmp_path / "probe.py").write_text(PROBE)
    # internal: no route out of the project network, so nothing can leave the host.
    compose_file = {"services": services, "networks": {"default": {"internal": True}}}
    (tmp_path / "compose.yaml").write_text(yaml.safe_dump(compose_file))
    project = "sib-heartbeat-" + uuid.uuid4().hex[:12]
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME") or k.startswith("DOCKER_")}

    def compose(*args, timeout=120, capture=False):
        return subprocess.run(["docker", "compose", "-p", project, "-f", "compose.yaml", *args],
                              cwd=tmp_path, check=True, timeout=timeout, env=env,
                              capture_output=capture, text=True)

    def posts():
        out = compose("logs", "--no-log-prefix", "probe", timeout=30, capture=True).stdout
        return [json.loads(line[5:]) for line in out.splitlines() if line.startswith("POST ")]

    def heartbeats(status=None, since=0):
        return [p for p in posts() if p["path"] == "/heartbeat" and p["t"] >= since
                and (status is None or p["status"] == status)]

    def wait_for(what, check, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = check()
            if result:
                return result
            time.sleep(2)
        pytest.fail(f"{stack}: timed out after {timeout}s waiting for {what}; got {posts()}")

    def non_firing():
        # Every heartbeat POST must be a firing notification: a push monitor
        # counts any POST as a ping, so a resolved one would be a false ping.
        return [p for p in heartbeats() if p["status"] != "firing"
                or any(a["status"] != "firing" for a in p["alerts"])]

    failed = False
    try:
        # Pulls only images that aren't cached yet.
        compose("up", "-d", "--pull", "missing", "--wait", "--wait-timeout", "120", timeout=600)

        # 1. Routed to the heartbeat receiver, and repeated while firing.
        firing = wait_for("3 firing heartbeats", lambda: (h := heartbeats("firing")) and len(h) >= 3 and h,
                          timeout=60 + 3 * REPEAT + 3 * GROUP)
        for p in firing:
            assert [a["labels"]["alertname"] for a in p["alerts"]] == ["SIB heartbeat"]
            assert p["alerts"][0]["labels"]["source"] == "sib-heartbeat"
        gaps = [b["t"] - a["t"] for a, b in itertools.pairwise(firing)]
        print(f"{stack}: firing heartbeat gaps {[round(g, 1) for g in gaps]}s")
        assert all(REPEAT - 2 <= g <= REPEAT + 2 * GROUP + EVAL for g in gaps), gaps

        # 2. Metrics store down: the pings stop, with no resolved message.
        compose("stop", host, timeout=60)
        stopped = time.time()
        quiet = 3 * (REPEAT + GROUP)
        wait_for(f"{quiet}s without heartbeats",
                 lambda: time.time() - max([stopped] + [p["t"] for p in heartbeats()]) >= quiet,
                 timeout=quiet + 2 * EVAL + 3 * GROUP + 30)
        # A firing ping already in flight when the store stopped is fine; nothing after it.
        late = heartbeats(since=stopped + EVAL + GROUP + 2)
        assert not late, f"{stack}: heartbeat URL got POSTs with the metrics store down: {late}"
        assert not non_firing(), f"{stack}: non-firing heartbeat POSTs: {non_firing()}"

        # 3. Metrics store back: the pings resume, and repeat again.
        compose("start", host, timeout=60)
        restarted = time.time()
        wait_for("heartbeats to resume", lambda: len(heartbeats("firing", since=restarted)) >= 2,
                 timeout=60 + REPEAT + 3 * GROUP + 2 * EVAL)

        assert not non_firing(), f"{stack}: non-firing heartbeat POSTs: {non_firing()}"
        # Nothing was routed to the alerts receiver.
        assert not [p for p in posts() if p["path"] != "/heartbeat"]
        print(f"{stack}: {len(heartbeats())} heartbeat POSTs, all firing")
    except BaseException:
        failed = True
        try:
            compose("logs", "--tail", "30", "grafana", timeout=30)
        except (OSError, subprocess.SubprocessError) as error:
            print(f"Additional failure collecting logs: {error}")
        raise
    finally:
        try:
            compose("down", "-v", "--remove-orphans", timeout=120)
        except (OSError, subprocess.SubprocessError) as error:
            # Don't let a cleanup error replace the test's own failure.
            if not failed:
                raise
            print(f"Additional failure during cleanup of {project}: {error}")
