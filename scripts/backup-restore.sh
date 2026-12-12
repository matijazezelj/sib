#!/usr/bin/env bash
# Called from the project root by make backup / restore.
set -eo pipefail
umask 077

fail() { echo "$*" >&2; exit 1; }

action=$1
path=${2:-}
backup_dir=${BACKUP_DIR:-backups}
if [[ $action == restore && -z $path ]]; then
    echo "Specify BACKUP=backups/sib_backup_<timestamp>. Available backups:"
    for dir in "$backup_dir"/sib_backup_*; do
        if [[ -d $dir && ! -e $dir/.incomplete ]]; then echo "$dir"; fi
    done
    exit 1
fi

# shellcheck disable=SC1091
source ./.env
case ${STACK:-vm} in
    vm) volumes=(storage_victorialogs-data storage_victoriametrics-data) ;;
    grafana) volumes=(storage_loki-data storage_prometheus-data) ;;
    *) fail "Invalid STACK: $STACK" ;;
esac
volumes+=(grafana_grafana-data)

# Read through EOF (including the gzip checksum) and reject empty tar files.
valid_archive() {
    [[ -s $1 ]] && tar -tzf "$1" | awk 'END { exit (NR == 0) }'
}

backup() {
    mkdir -p "$backup_dir"
    path="$backup_dir/sib_backup_$(date +%Y%m%d_%H%M%S)"
    mkdir "$path"
    touch "$path/.incomplete"
    echo "Backing up to $path"
    cp .env "$path/dot-env"
    # The enclosing backup stays private. Preserve the modes needed by
    # container users when restoring bind mounts on a fresh host.
    cp -Rp grafana/provisioning/dashboards "$path/"
    cp -p detection/config/rules/custom_rules.yaml "$path/"
    if [[ -f grafana/provisioning/datasources/datasources.yml ]]; then
        cp grafana/provisioning/datasources/datasources.yml "$path/"
    fi
    if [[ -f alerting/config/config.yaml ]]; then
        cp alerting/config/config.yaml "$path/alerting-config.yaml"
    fi

    local volume archive failed=()
    for volume in "${volumes[@]}"; do
        archive="$path/${volume#*_}.tar.gz"
        # Inspect first. Mounting a nonexistent name creates an empty volume.
        if ! docker volume inspect "$volume" >/dev/null ||
           ! docker run --rm -v "$volume:/data:ro" alpine tar czf - -C /data . > "$archive" ||
           ! valid_archive "$archive"; then
            failed+=("$volume")
        fi
    done
    if (( ${#failed[@]} )); then
        fail "Partial backup at $path. Failed volumes: ${failed[*]}"
    fi
    rm "$path/.incomplete"
    echo "Backup complete: $path"
}

cleanup_restore() {
    if [[ -n $pending_config ]]; then rm -f "$pending_config"; fi
    if [[ -n $stage ]]; then
        docker volume rm "$stage" >/dev/null || echo "Could not remove staging volume $stage" >&2
    fi
}

restore() {
    [[ -d $path && ! -e $path/.incomplete ]] || fail "Missing or incomplete backup: $path"
    local volume archive answer
    for volume in "${volumes[@]}"; do
        archive="$path/${volume#*_}.tar.gz"
        valid_archive "$archive" || fail "Missing or corrupt archive: $archive"
    done
    read -r -p "Stop services and overwrite ${volumes[*]} from $path? [y/N] " answer
    [[ $answer == y || $answer == Y ]] || fail "Cancelled"

    stage=
    pending_config=
    trap cleanup_restore EXIT

    # Check group access before touching volumes. Prepare the replacement
    # beside the bind mount so the final rename stays on one filesystem.
    if [[ -f $path/alerting-config.yaml ]]; then
        pending_config=$(mktemp alerting/config/.restore.XXXXXXXX)
        cp "$path/alerting-config.yaml" "$pending_config"
        chgrp "${SIDECAR_CONFIG_GID:-1000}" "$pending_config" ||
            fail "Cannot assign SIDECAR_CONFIG_GID. Check the configured group before restoring."
        chmod 0640 "$pending_config"
    fi

    # Stage every extraction before stopping services or touching live volumes.
    stage=$(docker volume create)
    [[ -n $stage ]] || fail "Could not create staging volume"
    for volume in "${volumes[@]}"; do
        docker run --rm -i -v "$stage:/stage" alpine sh -ec '
            mkdir "/stage/$1"
            tar xzf - -C "/stage/$1"
        ' sh "$volume" < "$path/${volume#*_}.tar.gz" || fail "Extraction failed: $volume"
    done

    make --no-print-directory stop
    for volume in "${volumes[@]}"; do
        docker run --rm -v "$stage:/stage:ro" -v "$volume:/data" alpine sh -ec '
            test -d "/stage/$1"
            find /data -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
            cp -a "/stage/$1/." /data/
        ' sh "$volume" || fail "Restore failed: $volume. Keep services stopped and check the volume."
    done
    if [[ -d $path/dashboards ]]; then
        cp -Rp "$path/dashboards" grafana/provisioning/
    fi
    if [[ -f $path/custom_rules.yaml ]]; then
        cp -p "$path/custom_rules.yaml" detection/config/rules/
    fi
    if [[ -n $pending_config ]]; then
        mv "$pending_config" alerting/config/config.yaml
        pending_config=
    fi
    echo "Restore complete. Run 'make start' to start services."
}

case $action in
    backup) backup ;;
    restore) restore ;;
    *) fail "Expected backup or restore" ;;
esac
