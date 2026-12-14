"""sib_server must come from the inventory and deploy-fleet must refuse to run without it.

ansible/inventory/group_vars/all.yml outranks all.vars in the inventory file,
so a `sib_server: ""` there silently replaced the value from hosts.yml and
every agent shipped to "http://:2801". These tests build a throwaway inventory
from hosts.yml.example next to a copy of the real group_vars directory (the
repo's inventory is never written to) and check what Ansible resolves.

Fixture hosts point at 127.0.0.1 port 1 over ssh with no ssh config, so any
task that does try to connect fails at once on this machine and nothing is
ever deployed anywhere, even if the guard regresses.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
ANSIBLE = REPO / "ansible"
GROUP_VARS = ANSIBLE / "inventory/group_vars"
EXAMPLE = ANSIBLE / "inventory/hosts.yml.example"
DEPLOY = ANSIBLE / "playbooks/deploy-fleet.yml"

needs_ansible = pytest.mark.skipif(
    shutil.which("ansible-playbook") is None, reason="ansible-playbook not installed")

HARMLESS = {
    "ansible_host": "127.0.0.1",
    "ansible_port": 1,
    "ansible_connection": "ssh",
    "ansible_ssh_common_args": "-F /dev/null -o BatchMode=yes -o ConnectTimeout=2",
}
GUARD_MSG = "sib_server is not set for"


def env(tmp_path):
    (tmp_path / "home").mkdir(exist_ok=True)
    (tmp_path / "none.cfg").write_text("")
    e = {k: v for k, v in os.environ.items()
         if not k.startswith("ANSIBLE_") and k != "SSH_AUTH_SOCK"}
    e.update({
        "HOME": str(tmp_path / "home"),
        "ANSIBLE_CONFIG": str(tmp_path / "none.cfg"),
        "ANSIBLE_ROLES_PATH": str(ANSIBLE / "roles"),
        "ANSIBLE_LOCAL_TEMP": str(tmp_path / "ansible-tmp"),
        "ANSIBLE_NOCOLOR": "1",
        "ANSIBLE_RETRY_FILES_ENABLED": "0",
        "ANSIBLE_HOST_KEY_CHECKING": "0",
        "ANSIBLE_STDOUT_CALLBACK": "default",
        "ANSIBLE_LOAD_CALLBACK_PLUGINS": "0",
    })
    return e


def make_inventory(tmp_path, inventory):
    """hosts.yml beside a fresh copy of the real group_vars, as in ansible/inventory."""
    inv_dir = tmp_path / "inventory"
    inv_dir.mkdir()
    shutil.copytree(GROUP_VARS, inv_dir / "group_vars")
    hosts = inv_dir / "hosts.yml"
    hosts.write_text(yaml.safe_dump(inventory, sort_keys=False))
    return hosts


def example_inventory():
    return yaml.safe_load(EXAMPLE.read_text())


def run(tmp_path, *args):
    return subprocess.run(list(args), cwd=tmp_path, env=env(tmp_path),
                          capture_output=True, text=True, timeout=120)


def resolved(tmp_path, hosts, host, var):
    """The fully templated value of var for host, without connecting to it."""
    r = run(tmp_path, "ansible", host, "-i", str(hosts), "-m", "ansible.builtin.debug",
            "-a", f"var={var}", "-o", "-e", json.dumps(HARMLESS))
    assert r.returncode == 0, r.stdout + r.stderr
    out = r.stdout
    return json.loads(out[out.index("{"):])[var]


def deploy(tmp_path, hosts):
    # CI installs ansible-core only. Exercise the real pre_tasks without
    # loading the Docker and community roles or allowing installation.
    play = yaml.safe_load(DEPLOY.read_text())[0]
    play.pop("roles")
    play.pop("post_tasks")
    path = tmp_path / "preflight.yml"
    path.write_text(yaml.safe_dump([play], sort_keys=False))
    return run(tmp_path, "ansible-playbook", "-i", str(hosts), str(path))


def fleet_inventory(all_vars, hosts):
    return {"all": {"vars": all_vars, "children": {"fleet": {"hosts": hosts}}}}


# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------

def test_group_vars_does_not_define_sib_server():
    # Any value here, even "", outranks all.vars in hosts.yml.
    assert "sib_server" not in yaml.safe_load((GROUP_VARS / "all.yml").read_text())


def test_example_sets_sib_server_in_all_vars():
    assert example_inventory()["all"]["vars"]["sib_server"]


def test_guard_runs_first_and_aborts_whole_play():
    play = yaml.safe_load(DEPLOY.read_text())[0]
    assert play["gather_facts"] is False  # no connection before the guard
    guard = play["pre_tasks"][0]
    assert guard["any_errors_fatal"] is True
    assert guard["tags"] in ("always", ["always"])  # survives --tags/--limit runs
    assert guard["block"][0]["ansible.builtin.assert"]


# ---------------------------------------------------------------------------
# Inventory precedence, with the real group_vars
# ---------------------------------------------------------------------------

@needs_ansible
def test_hosts_yml_all_vars_reaches_every_fleet_host(tmp_path):
    hosts = make_inventory(tmp_path, example_inventory())
    r = run(tmp_path, "ansible-inventory", "-i", str(hosts), "--list")
    assert r.returncode == 0, r.stderr
    hostvars = json.loads(r.stdout)["_meta"]["hostvars"]
    assert set(hostvars) >= {"webserver", "database"}
    for name in ("webserver", "database"):
        assert hostvars[name]["sib_server"] == "192.168.1.100", name


@needs_ansible
def test_derived_endpoints_use_inventory_server(tmp_path):
    hosts = make_inventory(tmp_path, example_inventory())
    assert resolved(tmp_path, hosts, "webserver", "sib_victoriametrics_url") == \
        "http://192.168.1.100:8428"
    assert resolved(tmp_path, hosts, "webserver", "sib_victorialogs_url") == \
        "http://192.168.1.100:9428"
    assert resolved(tmp_path, hosts, "webserver", "sib_loki_url") == "http://192.168.1.100:3100"
    assert resolved(tmp_path, hosts, "webserver", "falco_outputs")["http_url"] == \
        "http://192.168.1.100:2801"


# ---------------------------------------------------------------------------
# deploy-fleet.yml refuses a missing or blank target before doing anything
# ---------------------------------------------------------------------------

def assert_aborted_before_deploying(r):
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert GUARD_MSG in out, out
    # Nothing after the guard ran, and no host was contacted.
    assert "TASK [Display deployment info]" not in out, out
    assert "TASK [Gather facts]" not in out, out
    assert "TASK [common" not in out, out
    assert "UNREACHABLE" not in out, out


@needs_ansible
@pytest.mark.parametrize("all_vars", [
    {},
    {"sib_server": ""},
    {"sib_server": "   "},
    {"sib_server": None},
], ids=["missing", "empty", "whitespace", "null"])
def test_deploy_aborts_without_target(tmp_path, all_vars):
    hosts = make_inventory(tmp_path, fleet_inventory(all_vars, {"web": dict(HARMLESS)}))
    assert_aborted_before_deploying(deploy(tmp_path, hosts))


@needs_ansible
def test_one_blank_host_aborts_the_whole_fleet(tmp_path):
    # db overrides the inventory-wide value with a blank one; web is fine, but
    # must not be deployed either.
    hosts = make_inventory(tmp_path, fleet_inventory(
        {"sib_server": "192.0.2.10"},
        {"web": dict(HARMLESS), "db": {**HARMLESS, "sib_server": ""}}))
    r = deploy(tmp_path, hosts)
    assert_aborted_before_deploying(r)
    assert "sib_server is not set for db" in r.stdout + r.stderr


@needs_ansible
def test_deploy_with_target_passes_the_guard(tmp_path):
    # With a real value the guard passes and the play moves on; the first task
    # that needs a connection then fails against the closed local port.
    hosts = make_inventory(tmp_path, fleet_inventory(
        {"sib_server": "192.0.2.10"}, {"web": dict(HARMLESS)}))
    r = deploy(tmp_path, hosts)
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert GUARD_MSG not in out, out
    assert "SIB Server: 192.0.2.10" in out, out
    assert "UNREACHABLE" in out, out
    assert "TASK [common" not in out, out
