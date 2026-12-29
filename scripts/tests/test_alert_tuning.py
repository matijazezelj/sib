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


def pattern(text):
    """The regex of the one `proc.cmdline regex "..."` in a condition, as Falco reads it."""
    found, = re.findall(r'proc\.cmdline regex "((?:[^"\\]|\\.)*)"', text)
    return found.replace("\\\\", "\\")


CHECK = r'''exec 3<>/dev/tcp/127.0.0.1/12345 && echo -e "GET /-/ready HTTP/1.0\r\nHost: localhost\r\n\r\n" >&3 && grep -q "200 OK" <&3'''


@pytest.mark.parametrize(("command", "benign"), [
    (f"bash -c {CHECK}", True),
    (f"sh -c bash -c '{CHECK}'", True),
    (f"bash -c {CHECK.replace('127.0.0.1', '192.0.2.1')}", False),        # another machine
    (f"bash -c {CHECK.replace('127.0.0.1', '127.0.0.1.example')}", False),
    (f"bash -c {CHECK}; id", False),                                      # anything after it
    (f"bash -c id; {CHECK}", False),                                      # anything before it
    (f"bash -c {CHECK.replace('/-/ready', '/$(id)')}", False),            # a command inside it
    (f"bash -c {CHECK.replace('localhost', 'localhost$(id)')}", False),
    (f"bash -c {CHECK.replace('grep -q', 'cat #')}", False),              # reads the answer some other way
    (f"bash -c {CHECK.replace(chr(34), ';')}", False),                    # another character where a quote belongs
    (f"bash -c {CHECK.replace('-e ' + chr(34), '-e |')}", False),
    (f"bash -c {CHECK.replace('OK' + chr(34), 'OK;')}", False),
    ("bash -c : /dev/tcp/192.0.2.1/9", False),
])
def test_only_the_whole_health_check_is_exempt(command, benign):
    macro, = [i for i in yaml.safe_load(RULES.read_text()) if i.get("macro") == "sib_loopback_health_check"]
    assert bool(re.search(pattern(macro["condition"]), command)) == benign
    rule = condition("Reverse Shell Spawned")
    assert rule.endswith(" and not sib_loopback_health_check")
    assert 'proc.cmdline contains "/dev/tcp/"' in rule


def test_dpkg_exception_is_one_exact_command():
    rule = condition("File Deletion in Bulk")
    assert 'not (proc.pname = dpkg and proc.cmdline = "rm -rf -- /var/lib/dpkg/tmp.ci")' in rule
    assert rule.count("dpkg") == 2


@pytest.mark.parametrize(("command", "benign"), [
    ("modprobe -q -- binfmt-464c", True),
    ("modprobe -q -- binfmt-464c other", False),
    ("modprobe -q -- binfmt-4", False),
    ("modprobe -q -- other", False),
    ("modprobe binfmt-464c", False),
])
def test_binary_format_lookup_is_the_only_new_modprobe_exception(command, benign):
    assert bool(re.search(pattern(condition("Kernel Module Loading")), command)) == benign
