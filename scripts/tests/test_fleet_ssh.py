"""The fleet deployment's SSH: its own key, known hosts only, no agent."""

import configparser
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
KEYS = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti")


def test_container_gets_nothing_of_the_operator():
    service = yaml.safe_load((ROOT / "ansible/compose.yaml").read_text())["services"]["ansible"]
    text = yaml.safe_dump(service)
    assert "~" not in text and "HOME}" not in text and "SSH_AUTH_SOCK" not in text
    assert "ANSIBLE_HOST_KEY_CHECKING=true" in service["environment"]
    ssh = [v for v in service["volumes"] if isinstance(v, dict)]
    assert [(v["source"], v["read_only"]) for v in ssh] == [("./ssh", True)]


def test_only_known_hosts():
    c = configparser.ConfigParser()
    c.read(ROOT / "ansible/ansible.cfg")
    assert c["defaults"]["host_key_checking"] == "True"
    for option in ("StrictHostKeyChecking=yes", "UserKnownHostsFile=/home/ansible/.ssh/known_hosts", "ForwardAgent=no"):
        assert option in c["ssh_connection"]["ssh_args"]


def test_agent_only_on_request():
    def command(**env):
        return subprocess.run(["make", "-n", "fleet-health"], cwd=ROOT, env=os.environ | env, capture_output=True, text=True, check=True).stdout
    assert "compose.agent.yaml" not in command(FLEET_SSH_AGENT="")
    assert "compose.agent.yaml" in command(FLEET_SSH_AGENT="1")


def test_git_ignores_the_key():
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    for name in ("id_ed25519", "id_ed25519.pub", "known_hosts"):
        assert subprocess.run(["git", "check-ignore", "-q", f"ansible/ssh/{name}"], cwd=ROOT).returncode == 0


@pytest.fixture
def sib(tmp_path):
    """A copy with only what the script needs. The scan of the hosts is replaced by a file."""
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts/fleet-ssh.sh", tmp_path / "scripts")
    (tmp_path / "ansible/inventory").mkdir(parents=True)
    (tmp_path / "ansible/ssh").mkdir()
    (tmp_path / "ansible/inventory/hosts.yml").write_text("all: {}\n")
    fake = tmp_path / "compose"
    fake.write_text(f"#!/bin/sh\ncat '{tmp_path}/scan'\n")
    fake.chmod(0o755)

    def run(action, answer="", scan=""):
        (tmp_path / "scan").write_text(scan)
        return subprocess.run([tmp_path / "scripts/fleet-ssh.sh", action], input=answer, capture_output=True, text=True,
                              env=os.environ | {"ANSIBLE_COMPOSE": str(fake)})
    run.known = tmp_path / "ansible/ssh/known_hosts"
    return run


def test_check_stops_without_known_hosts(sib):
    x = sib("check")
    assert x.returncode == 1 and "make fleet-ssh-setup" in x.stderr


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not installed")
def test_setup_and_trust(sib):
    assert sib("setup").returncode == 0
    key = sib.known.with_name("id_ed25519")
    assert key.stat().st_mode & 0o077 == 0 and sib.known.parent.stat().st_mode & 0o077 == 0
    before = key.read_text()
    assert sib("setup").returncode == 0 and key.read_text() == before  # never replaced

    scan = f"web {KEYS[0]}\n[db]:2222 {KEYS[1]}\n"
    for answer in ("", "no\n", "y\n"):
        assert sib("trust", answer, scan).returncode == 1
        assert not sib.known.exists() or not sib.known.read_text()
    x = sib("trust", "yes\n", scan)
    assert x.returncode == 0 and "SHA256:" in x.stdout
    assert sib.known.read_text() == scan
    assert "No new host keys" in sib("trust", "", scan).stdout
    assert sib("check").returncode == 0

    changed = sib("trust", "yes\n", f"web {KEYS[1]}\nnew {KEYS[0]}\n")
    assert changed.returncode == 1 and "WARNING: web" in changed.stderr
    assert sib.known.read_text() == scan


def test_scan_reads_nested_groups_and_ports(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "ansible-inventory").write_text("""#!/bin/sh
cat <<'J'
{"_meta": {"hostvars": {"web": {"ansible_host": "192.0.2.1"}, "db": {"ansible_port": 2222}}},
 "fleet": {"children": ["prod"], "hosts": ["web"]}, "prod": {"hosts": ["db", "web"]}, "other": {"hosts": ["laptop"]}}
J
""")
    (bin_ / "ssh-keyscan").write_text('#!/bin/sh\necho "# comment"\necho "$*"\n')
    for f in bin_.iterdir():
        f.chmod(0o755)
    x = subprocess.run([sys.executable, ROOT / "ansible/scripts/scan-host-keys.py"], capture_output=True, text=True, check=True,
                       env=os.environ | {"PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}"})
    assert x.stdout.splitlines() == ["-T 5 -p 22 -- 192.0.2.1", "-T 5 -p 2222 -- db"]
