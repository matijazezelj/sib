#!/usr/bin/env python3
"""Asks every fleet host in the inventory for its SSH host keys. Runs in the Ansible container.

Prints known_hosts lines. It only asks: whether the answer is genuine is for the operator to decide.
"""
import json
import subprocess
import sys


def hosts_in(inventory, group, seen):
    if group in seen:
        return []
    seen.add(group)
    entry = inventory.get(group, {})
    found = list(entry.get("hosts", []))
    for child in entry.get("children", []):
        found += hosts_in(inventory, child, seen)
    return list(dict.fromkeys(found))


def main():
    inventory = json.loads(subprocess.run(["ansible-inventory", "-i", "inventory/hosts.yml", "--list"], check=True, capture_output=True, text=True).stdout)
    hostvars = inventory.get("_meta", {}).get("hostvars", {})
    silent = []
    for name in hosts_in(inventory, "fleet", set()):
        v = hostvars.get(name, {})
        address = str(v.get("ansible_ssh_host") or v.get("ansible_host") or name)
        port = str(v.get("ansible_port") or v.get("ansible_ssh_port") or 22)
        if address.startswith("-") or not port.isdigit():
            sys.exit(f"{name}: unusable address or port")
        found = subprocess.run(["ssh-keyscan", "-T", "5", "-p", port, "--", address], capture_output=True, text=True).stdout
        lines = [x for x in found.splitlines() if x and not x.startswith("#")]
        if not lines:
            silent.append(name)
        print("\n".join(lines))
    if silent:
        print("No answer from: " + ", ".join(silent), file=sys.stderr)


if __name__ == "__main__":
    main()
