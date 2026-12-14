"""First-match invariants for the default server and fleet packs. See rule_order_vm.py."""

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "detection/config/rules"
HOOK = "user_known_read_sensitive_files_activities"


@pytest.mark.parametrize("template", [
    "detection/config/falco.yaml.template",
    "ansible/roles/falco/templates/falco.yaml.j2",
])
def test_first_match(template):
    config = (ROOT / template).read_text()
    mode = re.search(r"^rule_matching:\s*(\S+)", config, re.M)
    assert mode is None or yaml.safe_load(mode[1]) == "first"


def test_shadow_handoff():
    base = yaml.safe_load((RULES / "falco_rules.yaml").read_text())
    custom = yaml.safe_load((RULES / "custom_rules.yaml").read_text())
    warning = next(r for r in base if r.get("rule") == "Read sensitive file untrusted")
    assert f"not {HOOK}" in warning["condition"]
    alias = next(r for r in base if r.get("macro") == HOOK)
    assert alias["condition"] == "(user_known_read_sensitive_activities)"
    extension = next(r for r in custom if r.get("macro") == HOOK)
    assert extension["override"] == {"condition": "append"}
    assert " ".join(extension["condition"].split()) == (
        'or (fd.name = "/etc/shadow" and not (container.id = host and '
        'proc.name = sshd and proc.exepath = /usr/sbin/sshd))'
    )


def test_root_startup_notice_is_a_fallback():
    custom = yaml.safe_load((RULES / "custom_rules.yaml").read_text())
    rules = {r["rule"]: r for r in custom if "rule" in r}
    assert list(rules)[-1] == "Container Running as Root"
    assert rules["Container Running as Root"]["priority"] == "NOTICE"
    for name in ("Password File Modified", "File Deletion in Bulk"):
        assert rules[name]["priority"] == "CRITICAL"


@pytest.mark.skipif(os.getenv("SIB_TEST_FALCO") != "1", reason="requires Docker and SIB_TEST_FALCO=1")
@pytest.mark.parametrize("base", ["/sib/falco_rules.yaml", "/etc/falco/falco_rules.yaml"])
def test_compiled_sensitive_rules(base):
    version = os.getenv("FALCO_VERSION", "0.45.2")
    result = subprocess.run([
        "docker", "run", "--rm", "--network", "none", "-v", f"{RULES}:/sib:ro",
        "--entrypoint", "falco", f"falcosecurity/falco:{version}",
        "-r", base, "-r", "/sib/custom_rules.yaml", "-o", "json_output=true", "-L",
    ], check=True, capture_output=True, text=True)
    rules = {r["info"]["name"]: r["details"]["condition_compiled"]
             for r in json.loads(result.stdout)["rules"]}
    names = ["Read sensitive file untrusted"]
    if base.startswith("/etc/"):
        names.append("Read sensitive file trusted after startup")
    for name in names:
        assert "or (fd.name = /etc/shadow and not (" in rules[name]
        assert "proc.exepath = /usr/sbin/sshd" in rules[name]
