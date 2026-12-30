"""Tests for the fleet Ansible playbooks and roles (ansible/).

Structural checks need only PyYAML. The behaviour checks run the real
playbook tasks with ansible-playbook against localhost, with stub `docker`
and `systemctl` scripts first on PATH, so no container or service is touched;
they are skipped when ansible-playbook is not installed.
"""

import json
import os
import shutil
import socket
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
ANSIBLE = REPO / "ansible"
HEALTH = ANSIBLE / "playbooks/health-check.yml"
DEPLOY = ANSIBLE / "playbooks/deploy-fleet.yml"
VM_TASKS = ANSIBLE / "roles/vm_collectors/tasks/main.yml"
FALCO_NATIVE = ANSIBLE / "roles/falco/tasks/native.yml"

needs_ansible = pytest.mark.skipif(
    shutil.which("ansible-playbook") is None, reason="ansible-playbook not installed")


def load(path):
    return yaml.safe_load(path.read_text())


def walk(tasks):
    """Every task, blocks flattened."""
    for t in tasks or []:
        yield t
        for key in ("block", "rescue", "always"):
            yield from walk(t.get(key))


def task(tasks, name):
    for t in walk(tasks):
        if t.get("name") == name:
            return t
    raise KeyError(name)


def health_tasks():
    return load(HEALTH)[0]["tasks"]


# ---------------------------------------------------------------------------
# Structural checks
# ---------------------------------------------------------------------------

def test_native_rule_copy_fails_on_missing_file():
    t = task(load(FALCO_NATIVE), "Deploy custom rules")
    assert "ignore_errors" not in t
    assert t["loop"] == "{{ falco_custom_rules }}"
    # rules.d is created first, so dropping ignore_errors can't fail on it.
    names = [x.get("name") for x in load(FALCO_NATIVE)]
    assert names.index("Ensure Falco rules.d exists (falco.yaml loads it)") < names.index(
        "Deploy custom rules")


def test_health_checks_each_vm_collector_separately():
    tasks = health_tasks()
    for name, container in [("Check vmagent container status", "sib-vmagent"),
                            ("Check Vector container status", "sib-vector"),
                            ("Check managed node_exporter container status", "sib-node-exporter")]:
        cmd = task(tasks, name)["ansible.builtin.command"]
        assert f"name=^{container}$" in cmd
        assert cmd.count("--filter") == 1


def test_health_container_filters_are_anchored():
    for t in walk(health_tasks()):
        cmd = t.get("ansible.builtin.command", "")
        if isinstance(cmd, str) and "docker ps" in cmd:
            for f in cmd.split("--filter ")[1:]:
                assert f.startswith("name=^") and "$" in f.split()[0], cmd


def test_node_exporter_container_is_reconciled_unless_external():
    tasks = load(VM_TASKS)
    run = task(tasks, "Run node_exporter container")
    assert run["when"] == "deploy_node_exporter"
    assert task(tasks, "Pull node_exporter image")["when"] == "deploy_node_exporter"
    names = [t.get("name") for t in tasks]
    # The container lookup must come before the port probe it short-circuits.
    assert names.index("Check for the managed node_exporter container") < names.index(
        "Check if port 9100 is already in use")


# ---------------------------------------------------------------------------
# Behaviour checks (ansible-playbook on localhost, stubbed docker/systemctl)
# ---------------------------------------------------------------------------

DOCKER_STUB = r"""#!/bin/bash
# Containers: $STUB_DIR/containers/<name> holds its `docker ps` status.
case "$1" in
  info) exit 0 ;;
  ps)
    shift; all=0; fmt='{{.Names}}'; names=()
    while [ $# -gt 0 ]; do
      case "$1" in
        -a) all=1 ;;
        -q) fmt='{{.Names}}' ;;
        --filter) [[ $2 == name=* ]] && names+=("${2#name=}"); shift ;;
        --format) fmt=$2; shift ;;
      esac
      shift
    done
    for file in "$STUB_DIR"/containers/*; do
      [ -e "$file" ] || continue
      n=$(basename "$file"); s=$(cat "$file")
      [ "$all" = 1 ] || [[ $s == Up* ]] || continue
      match=0; [ ${#names[@]} = 0 ] && match=1
      for p in "${names[@]}"; do [[ $n =~ $p ]] && match=1; done
      [ "$match" = 1 ] || continue
      out=${fmt//'{{.Status}}'/$s}; echo "${out//'{{.Names}}'/$n}"
    done
    ;;
  *) exit 0 ;;
esac
"""

SYSTEMCTL_STUB = r"""#!/bin/bash
# Active units: $STUB_DIR/units/<unit> exists.
cmd=$1; shift; quiet=0
[ "$1" = --quiet ] && { quiet=1; shift; }
case "$cmd" in
  is-active)
    if [ -e "$STUB_DIR/units/$1" ]; then [ $quiet = 1 ] || echo active; exit 0; fi
    [ $quiet = 1 ] || echo inactive; exit 3 ;;
  *) exit 0 ;;
esac
"""


@pytest.fixture
def host(tmp_path):
    """A stubbed localhost: .containers(...) / .units(...) set its state."""
    stub = tmp_path / "stub"
    (stub / "containers").mkdir(parents=True)
    (stub / "units").mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in [("docker", DOCKER_STUB), ("systemctl", SYSTEMCTL_STUB)]:
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    (tmp_path / "home").mkdir()

    class Host:
        root = tmp_path

        def containers(self, **status):
            for name, s in status.items():
                (stub / "containers" / name.replace("_", "-")).write_text(s)

        def units(self, *names):
            for n in names:
                (stub / "units" / n).touch()

        def env(self):
            return {
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "HOME": str(tmp_path / "home"),
                "STUB_DIR": str(stub),
                "ANSIBLE_CONFIG": str(tmp_path / "none.cfg"),
                "ANSIBLE_LOCAL_TEMP": str(tmp_path / "ansible-tmp"),
                "ANSIBLE_REMOTE_TEMP": str(tmp_path / "ansible-tmp"),
                "ANSIBLE_NOCOLOR": "1",
                "ANSIBLE_RETRY_FILES_ENABLED": "0",
                "ANSIBLE_PYTHON_INTERPRETER": "auto_silent",
            }

        def playbook(self, path, inventory="localhost,", args=(), **extra):
            extra.setdefault("ansible_become", False)
            r = subprocess.run(
                ["ansible-playbook", "-i", inventory, "-c", "local", str(path),
                 "-e", json.dumps(extra), *args],
                cwd=tmp_path, env=self.env(), capture_output=True, text=True, timeout=180)
            return r

    return Host()


def health(host, port, **extra):
    """Run a copy of health-check.yml whose exporter wait_for probes `port`
    instead of 9100, so parallel runs and real exporters can't collide.
    The central HTTP checks (tag connectivity) are skipped."""
    plays = load(HEALTH)
    waits = [t for t in walk(plays[0]["tasks"]) if "ansible.builtin.wait_for" in t]
    assert len(waits) == 1 and waits[0]["ansible.builtin.wait_for"]["port"] == 9100
    waits[0]["ansible.builtin.wait_for"]["port"] = port
    pb = host.root / "health-check.yml"
    pb.write_text(yaml.safe_dump(plays, sort_keys=False, allow_unicode=True))
    inv = host.root / "hosts.ini"
    inv.write_text("[fleet]\ntesthost ansible_connection=local\n")
    extra = {"sib_server": "127.0.0.1", **extra}
    r = host.playbook(pb, inventory=str(inv), args=["--skip-tags", "connectivity"], **extra)
    return r, r.stdout + r.stderr


@pytest.fixture
def exporter_port():
    """A port with a listener on it, standing in for an external exporter."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    yield s.getsockname()[1]
    s.close()


@pytest.fixture
def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


UP = "Up 5 minutes"


@needs_ansible
def test_health_all_vm_collectors_up(host, closed_port):
    host.containers(sib_falco=UP, sib_vmagent=UP, sib_vector=UP, sib_node_exporter=UP)
    r, out = health(host, closed_port)
    assert r.returncode == 0, out
    assert "node_exporter: ✅ Running (managed)" in out


@needs_ansible
def test_health_fails_when_vector_is_down(host, closed_port):
    host.containers(sib_falco=UP, sib_vmagent=UP, sib_vector="Exited (1) 2 minutes ago",
                    sib_node_exporter=UP)
    r, out = health(host, closed_port)
    assert r.returncode != 0
    assert "Critical services not healthy on testhost: vector" in out


@needs_ansible
def test_health_fails_when_only_the_exporter_runs(host, closed_port):
    host.containers(sib_falco=UP, sib_node_exporter=UP)
    r, out = health(host, closed_port)
    assert r.returncode != 0
    assert "Critical services not healthy on testhost: vmagent, vector" in out


@needs_ansible
def test_health_accepts_external_exporter(host, exporter_port):
    host.containers(sib_falco=UP, sib_vmagent=UP, sib_vector=UP)
    r, out = health(host, exporter_port)
    assert r.returncode == 0, out
    assert "node_exporter: ✅ Running (external)" in out


@needs_ansible
def test_health_fails_without_any_exporter(host, closed_port):
    host.containers(sib_falco=UP, sib_vmagent=UP, sib_vector=UP)
    r, out = health(host, closed_port)
    assert r.returncode != 0
    assert "Critical services not healthy on testhost: node_exporter" in out


@needs_ansible
def test_health_stopped_managed_exporter_is_down_even_if_9100_answers(host, exporter_port):
    host.containers(sib_falco=UP, sib_vmagent=UP, sib_vector=UP,
                    sib_node_exporter="Exited (2) 1 minute ago")
    r, out = health(host, exporter_port)
    assert r.returncode != 0
    assert "Critical services not healthy on testhost: node_exporter" in out


@needs_ansible
@pytest.mark.parametrize("unit", ["falco-modern-bpf", "falco"])
def test_health_native_falco_modern_or_legacy(host, exporter_port, unit):
    host.containers(sib_vmagent=UP, sib_vector=UP)
    host.units(unit)
    r, out = health(host, exporter_port)
    assert r.returncode == 0, out
    assert f"Falco:     ✅ Running (native: {unit})" in out


@needs_ansible
def test_health_sidekick_container_is_not_falco(host, exporter_port):
    host.containers(sib_falcosidekick=UP, sib_vmagent=UP, sib_vector=UP)
    r, out = health(host, exporter_port)
    assert r.returncode != 0
    assert "Critical services not healthy on testhost: falco" in out


@needs_ansible
def test_health_native_alloy_on_grafana_stack(host, closed_port):
    host.units("falco-modern-bpf", "alloy")
    r, out = health(host, closed_port, sib_stack="grafana")
    assert r.returncode == 0, out
    assert "Alloy:     ✅ Running (native)" in out


def run_tasks(host, tasks, vars_, report):
    """Run tasks lifted from a playbook/role on localhost; return `report` vars."""
    out = host.root / "out.json"
    play = [{
        "hosts": "localhost", "gather_facts": False, "vars": vars_,
        "tasks": [*tasks, {"ansible.builtin.copy": {
            "dest": str(out),
            "content": "{{ {" + ", ".join(f"'{k}': {k}" for k in report) + "} | to_json }}"}}],
    }]
    pb = host.root / "play.yml"
    pb.write_text(yaml.safe_dump(play, sort_keys=False))
    r = host.playbook(pb)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(out.read_text())


@needs_ansible
@pytest.mark.parametrize("container, port, mode, deploy", [
    # Our container exists: reconcile it, whatever holds 9100 (it does).
    ({"exists": True}, {"skipped": True}, "managed", True),
    # No container, 9100 answers: someone else's exporter, leave it alone.
    ({"exists": False}, {"failed": False}, "external", False),
    # No container, 9100 free: deploy ours.
    ({"exists": False}, {"failed": True}, "new", True),
])
def test_node_exporter_deployment_mode(host, container, port, mode, deploy):
    tasks = load(VM_TASKS)
    lifted = [task(tasks, "Set node_exporter deployment mode"),
              task(tasks, "Set node_exporter deployment flag")]
    got = run_tasks(host, lifted,
                    {"node_exporter_container": container, "port_9100_check": port},
                    ["node_exporter_mode", "deploy_node_exporter"])
    assert got["node_exporter_mode"].strip() == mode
    assert got["deploy_node_exporter"] is deploy


def deploy_verify(host, name, **vars_):
    t = dict(task(load(DEPLOY)[0]["post_tasks"], name))
    t.pop("tags", None)
    register = t["register"]
    return run_tasks(host, [t], {"sib_stack": "grafana", **vars_}, [register])[register]


@needs_ansible
@pytest.mark.parametrize("unit", ["falco-modern-bpf", "falco"])
def test_deploy_verifies_native_falco_modern_or_legacy(host, unit):
    host.units(unit)
    got = deploy_verify(host, "Verify Falco is running", effective_deployment="native")
    assert got["rc"] == 0
    assert got["stdout"] == f"{unit}: active"


@needs_ansible
def test_deploy_reports_native_falco_down(host):
    got = deploy_verify(host, "Verify Falco is running", effective_deployment="native")
    assert got["rc"] != 0
    assert got["stdout"].startswith("not running")


@needs_ansible
def test_deploy_verifies_docker_falco_not_sidekick(host):
    host.containers(sib_falcosidekick=UP)
    got = deploy_verify(host, "Verify Falco is running", effective_deployment="docker")
    assert got["stdout"] == ""
    host.containers(sib_falco=UP)
    got = deploy_verify(host, "Verify Falco is running", effective_deployment="docker")
    assert got["stdout"] == UP


@needs_ansible
def test_deploy_verifies_native_alloy(host):
    host.units("alloy")
    got = deploy_verify(host, "Verify Alloy is running", effective_deployment="native")
    assert got["stdout"] == "alloy: active"


@needs_ansible
def test_deploy_verifies_docker_alloy(host):
    host.containers(sib_alloy=UP)
    got = deploy_verify(host, "Verify Alloy is running", effective_deployment="docker")
    assert got["stdout"] == UP


@needs_ansible
@pytest.mark.parametrize("rules", [[], ["valid.yaml"], ["valid.yaml", "missing.yaml"]])
def test_native_rule_preflight(host, rules):
    (host.root / "valid.yaml").write_text("[]")
    check = load(FALCO_NATIVE)[0]
    assert check["name"] == "Check requested native rule sources before installation"
    assertion = check["ansible.builtin.assert"]["that"]
    assertion[0] = assertion[0].replace("/detection-config/rules/", f"{host.root}/")
    pb = host.root / "preflight.yml"
    pb.write_text(yaml.safe_dump([{"hosts": "localhost", "gather_facts": False, "tasks": [check]}]))
    result = host.playbook(pb, falco_custom_rules=rules)
    if "missing.yaml" in rules:
        assert result.returncode != 0
        assert "Missing custom Falco rule for localhost: missing.yaml" in result.stdout
    else:
        assert result.returncode == 0, result.stdout + result.stderr


def test_docker_falco_reconciles_without_unconditional_removal():
    tasks = load(ANSIBLE / "roles/falco/tasks/docker.yml")
    containers = [t["community.docker.docker_container"] for t in tasks if "community.docker.docker_container" in t]
    run, = containers
    assert run["state"] == "started"
    assert "falco_docker_config.stat.checksum" in run["labels"]["sib.falco.config-sha256"]
    assert run["restart"] == "{{ falco_docker_rules is changed }}"


@needs_ansible
@pytest.mark.parametrize("runtime", ["docker", "native"])
def test_rules_rejected_before_install(host, runtime):
    """Run the actual update tasks on temporary files. Fail the second rule."""
    root = host.root
    live = root / "live"
    live.mkdir()
    source = root / "source"
    source.mkdir()
    (live / "one.yaml").write_text("original")
    (source / "one.yaml").write_text("new")
    (source / "two.yaml").write_text("bad")
    validator = root / "bin/falco"
    validator.write_text("""#!/bin/sh
echo "$@" > "$STUB_DIR/args"
exit 1
""")
    validator.chmod(0o755)
    (root / "bin/docker").write_text("""#!/bin/sh
case "$1" in
  ps) if [ -f "$STUB_DIR/docker" ]; then echo test-id; else exit 1; fi ;;
  inspect) cat "$STUB_DIR/docker" ;;
  run) exec falco "$@" ;;
  *) exit 88 ;;
esac
""")
    if runtime == "docker":
        mounts = [{"Source": str(live), "Destination": "/etc/falco/rules.d"}]
        (root / "stub/docker").write_text("sha256:example " + json.dumps(mounts))
    plays = load(ANSIBLE / "playbooks/update-rules.yml")
    plays[0].update(hosts="localhost", gather_facts=False)
    pb = root / "update.yml"
    pb.write_text(yaml.safe_dump(plays, sort_keys=False))
    result = host.playbook(pb, args=["--tags", "deploy"], rules_source=str(source),
                           deployment_strategy=runtime, falco_rules_dir=str(live),
                           falco_custom_rules=["one.yaml", "two.yaml"])
    assert result.returncode != 0
    assert (live / "one.yaml").read_text() == "original"
    assert not (live / "two.yaml").exists()
    assert (root / "stub/args").exists(), result.stdout + result.stderr
    args = (root / "stub/args").read_text().split()
    assert args[-6:-3] == ["-V", "/etc/falco/falco_rules.yaml", "-V"]
    assert args[-3].endswith("/one.yaml") and args[-1].endswith("/two.yaml")
    if runtime == "docker":
        assert "sha256:example" in args
        stage = Path(args[args.index("-v") + 1].split(":")[0])
    else:
        stage = Path(args[-1]).parent
    assert not stage.exists()


def test_alloy_container_can_read_the_journal():
    """journald's files are found by the host's machine ID. Without it Alloy sends nothing, and reports no error."""
    block, = [t for t in load(ANSIBLE / "roles/alloy/tasks/main.yml") if t["name"] == "Deploy Alloy via Docker"]
    run, = [t["community.docker.docker_container"] for t in block["block"] if t["name"] == "Run Alloy container"]
    compose = load(REPO / "collectors/compose-grafana.yaml")["services"]["alloy"]
    machine_id, = [v for v in compose["volumes"] if isinstance(v, dict)]
    assert machine_id == {"type": "bind", "source": "/etc/machine-id", "target": "/etc/machine-id", "read_only": True,
                          "bind": {"create_host_path": False}}     # Docker must not create a folder of that name on the host
    assert "/etc/machine-id:/etc/machine-id:ro" in run["volumes"] and "alloy_machine_id.stat.isreg" in run["volumes"]
    for volumes, command in ((run["volumes"], run["command"]), (" ".join(v for v in compose["volumes"] if isinstance(v, str)), compose["command"])):
        assert "/run/log/journal:/run/log/journal:ro" in volumes
        assert "alloy-data:/var/lib/alloy/data" in volumes      # positions survive a new container
        assert "--storage.path=/var/lib/alloy/data" in command
