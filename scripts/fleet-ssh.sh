#!/usr/bin/env bash
# The SSH key and known hosts of the fleet deployment, in ansible/ssh.
# The Ansible container sees only this folder, not your ~/.ssh.
#   setup  creates a key for the fleet
#   trust  shows the host keys of the fleet, and saves them once you confirm
#   check  stops with instructions if either is missing
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=ansible/ssh
KNOWN=$DIR/known_hosts

setup() {
    mkdir -p "$DIR"
    chmod 700 "$DIR"
    if [ -e "$DIR/id_ed25519" ]; then
        echo "The fleet already has a key: $DIR/id_ed25519"
    else
        ssh-keygen -q -t ed25519 -N "" -C "sib-fleet" -f "$DIR/id_ed25519"
        echo "Created $DIR/id_ed25519. It has no passphrase, so keep this folder private."
    fi
    echo
    echo "Add this line to ~/.ssh/authorized_keys of the deployment user on every fleet host:"
    echo
    cat "$DIR/id_ed25519.pub"
    echo
    echo "Then run: make fleet-trust"
}

trust() {
    [ -d "$DIR" ] || { echo "Run make fleet-ssh-setup first." >&2; exit 1; }
    [ -f ansible/inventory/hosts.yml ] || { echo "ansible/inventory/hosts.yml is missing. Copy hosts.yml.example and add your hosts." >&2; exit 1; }
    umask 077
    TMP=$(mktemp -d)
    trap 'rm -rf "$TMP"' EXIT
    # shellcheck disable=SC2086 # a command with its arguments
    ${ANSIBLE_COMPOSE:-docker compose -f ansible/compose.yaml} run --rm -T --entrypoint python3 ansible scripts/scan-host-keys.py </dev/null >"$TMP/scan"
    touch "$KNOWN"
    # Lines that aren't known yet. A host with another key than before is never replaced here.
    local changed=0 host type key known
    : >"$TMP/new"
    while read -r host type key; do
        [ -n "$key" ] || continue
        known=$(ssh-keygen -F "$host" -f "$KNOWN" 2>/dev/null || true)
        if [[ $known == *" $type $key"* ]]; then
            continue
        elif [[ $known == *" $type "* ]]; then
            echo "WARNING: $host has another $type key than the one you trusted." >&2
            changed=1
        else
            echo "$host $type $key" >>"$TMP/new"
        fi
    done <"$TMP/scan"
    if [ "$changed" = 1 ]; then
        echo "Nothing was saved. Somebody may be between you and the host. If you reinstalled it, remove the old key first:" >&2
        echo "  ssh-keygen -R HOST -f $KNOWN" >&2
        exit 1
    fi
    if [ ! -s "$TMP/new" ]; then
        echo "No new host keys."
        return
    fi
    echo "New host keys:"
    ssh-keygen -lf "$TMP/new"
    echo
    echo "Compare them with what each host shows on its own console, not over this network:"
    echo "  for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf \$f; done"
    local answer=""
    read -r -p "Do they match? Type yes to trust them: " answer || true
    [ "$answer" = yes ] || { echo "Nothing was saved."; exit 1; }
    cat "$TMP/new" >>"$KNOWN"
    echo "Saved to $KNOWN"
}

check() {
    [ -s "$KNOWN" ] && return
    cat >&2 <<'TEXT'
The fleet's SSH settings are missing. SIB no longer uses your ~/.ssh, and connects only to hosts it knows:
  1. make fleet-ssh-setup   creates a key for the fleet
  2. Add its public part to the fleet hosts
  3. make fleet-trust       shows the hosts' keys and asks you to confirm them
See docs/fleet.md.
TEXT
    exit 1
}

case "${1:-}" in
setup | trust | check) "$1" ;;
*) echo "Usage: $0 setup|trust|check" >&2; exit 2 ;;
esac
