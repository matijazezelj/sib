"""Pin the scope of host-only exceptions in the critical Falco rules."""

import re
from pathlib import Path

import pytest
import yaml

RULES = Path(__file__).resolve().parents[2] / "detection/config/rules/custom_rules.yaml"


def condition(name, priority="CRITICAL"):
    rule, = [item for item in yaml.safe_load(RULES.read_text()) if item.get("rule") == name]
    assert rule["priority"] == priority
    return " ".join(rule["condition"].split())


def test_shadow_exception_is_for_the_reader_only():
    # A child of sudo, a container, or a process with just the same name
    # must not inherit the exception. Check the actual Falco predicate.
    assert condition("Critical Shadow File Read") == (
        'open_read and fd.name = "/etc/shadow" and '
        'not (container.id = host and proc.name = sudo and '
        'proc.exepath in (/usr/bin/sudo, /bin/sudo))'
    )


TASK = "/home/ubuntu/.ansible/tmp/ansible-tmp-1797244761.125326-27257-148671935263679"


@pytest.mark.parametrize(("command", "cleanup"), [
    (f"rm -f -r {TASK}/", True),
    (f"rm -f -r {TASK}", True),
    (f"rm -f -r {TASK} /etc", False),
    (f"rm -f -r /var {TASK}", False),
    (f"rm -f -r {TASK}/../../", False),
    (f"rm -f -r {TASK}/subdir", False),
    ("rm -f -r /home/ubuntu/.ansible/tmp/", False),
    ("rm -f -r /home/ubuntu/.ansible/tmp/ansible-tmp-backup/", False),
    ("rm -rf /home/ubuntu", False),
    ("rm -f -r /var/lib", False),
])
def test_bulk_cleanup_is_one_generated_task_directory(command, cleanup):
    predicate = condition("File Deletion in Bulk")
    assert predicate.endswith(" and not sib_ansible_task_cleanup")
    assert 'proc.name = "rm"' in predicate
    assert all(f'proc.cmdline contains "{target}"' in predicate for target in ("/home", "/var", "/etc", "/*"))
    assert condition("Ansible Task Directory Cleanup", "WARNING") == (
        'spawned_process and proc.name = "rm" and sib_ansible_task_cleanup'
    )
    macro, = [item for item in yaml.safe_load(RULES.read_text()) if item.get("macro") == "sib_ansible_task_cleanup"]
    guard = '(container.id = host and proc.exepath in (/usr/bin/rm, /bin/rm) and proc.cmdline regex "'
    expr = " ".join(macro["condition"].split())
    assert expr.startswith(guard)
    pattern = expr[len(guard):]
    assert pattern.endswith('")')
    # Exercise the literal pattern from the rule against actual argv shapes.
    assert bool(re.search(pattern[:-2], command)) == cleanup
