#!/bin/bash
# Generate Grafana alerting provisioning from .env settings
#
# Usage: ./scripts/generate-grafana-alerting.sh   (run by 'make install-grafana')
#
# Writes into grafana/provisioning/alerting/:
#   alert-rules.yml    rules for the active STACK (copied from templates/)
#   heartbeat.yml      always-firing heartbeat rule, when GRAFANA_HEARTBEAT_URL is set
#   falco-liveness.yml "Falco not reporting" rule for every expected host: the SIB
#                      server (when local detection is installed) and the fleet
#                      hosts in ansible/inventory/hosts.yml
#   notifications.yml  contact points + notification policy for what is enabled,
#                      and deletions for what is not
#
# Grafana keeps provisioned objects in its database after their file is gone,
# so turning a setting off has to delete them explicitly; otherwise a removed
# heartbeat would keep firing at an empty URL.
#
# URLs and tokens are not written to disk: the files reference
# $GRAFANA_ALERT_WEBHOOK_URL, $GRAFANA_ALERT_TELEGRAM_BOT_TOKEN and
# $GRAFANA_HEARTBEAT_URL, which Grafana fills in from its container environment.
# (The Telegram chat ID, not a secret, is written as is.)
# Files are regenerated on every run; edit the templates instead.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
DIR="$ROOT/grafana/provisioning/alerting"

STACK="${STACK:-vm}"
WEBHOOK_URL="${GRAFANA_ALERT_WEBHOOK_URL:-}"
WEBHOOK_TYPE="${GRAFANA_ALERT_WEBHOOK_TYPE:-slack}"
HEARTBEAT_URL="${GRAFANA_HEARTBEAT_URL:-}"
# Telegram: a second integration on the sib-alerts contact point.
TG_TOKEN="${GRAFANA_ALERT_TELEGRAM_BOT_TOKEN:-}"
TG_CHAT="${GRAFANA_ALERT_TELEGRAM_CHAT_ID:-}"
# false: SIB provisions its rules and contact points only and never touches the
# organisation's notification policy (shared/external Grafana).
MANAGE_POLICY="${GRAFANA_MANAGE_NOTIFICATION_POLICY:-true}"
# Datasource UIDs the rules query, for a Grafana that names them differently.
METRICS_UID="${GRAFANA_METRICS_DS_UID:-prometheus}"
if [ "$STACK" = "vm" ]; then DEFAULT_LOGS_UID="victorialogs"; else DEFAULT_LOGS_UID="loki"; fi
LOGS_UID="${GRAFANA_LOGS_DS_UID:-$DEFAULT_LOGS_UID}"

case "$WEBHOOK_TYPE" in
    slack|webhook) ;;
    *) echo "GRAFANA_ALERT_WEBHOOK_TYPE must be 'slack' or 'webhook', got '$WEBHOOK_TYPE'" >&2; exit 1 ;;
esac
if { [ -n "$TG_TOKEN" ] && [ -z "$TG_CHAT" ]; } || { [ -z "$TG_TOKEN" ] && [ -n "$TG_CHAT" ]; }; then
    echo "Set both GRAFANA_ALERT_TELEGRAM_BOT_TOKEN and GRAFANA_ALERT_TELEGRAM_CHAT_ID, or neither" >&2; exit 1
fi
if [ -n "$TG_CHAT" ] && ! [[ "$TG_CHAT" =~ ^-?[0-9]+$|^@[A-Za-z0-9_]{5,}$ ]]; then
    echo "GRAFANA_ALERT_TELEGRAM_CHAT_ID must be a numeric chat ID or @channelname, got '$TG_CHAT'" >&2; exit 1
fi
# sib-alerts (the contact point SIB's rules notify) exists when either is set.
ALERTS=""
if [ -n "$WEBHOOK_URL" ] || [ -n "$TG_TOKEN" ]; then ALERTS=1; fi

case "$MANAGE_POLICY" in
    true|false) ;;
    *) echo "GRAFANA_MANAGE_NOTIFICATION_POLICY must be 'true' or 'false', got '$MANAGE_POLICY'" >&2; exit 1 ;;
esac
for uid in "$METRICS_UID" "$LOGS_UID"; do
    case "$uid" in
        ''|*[!A-Za-z0-9_-]*) echo "Datasource UIDs may only contain letters, digits, '-' and '_', got '$uid'" >&2; exit 1 ;;
    esac
done

# Point a copied rule file at the configured datasource UIDs. Templates use
# SIB's own UIDs: prometheus for metrics, victorialogs or loki for logs.
set_datasources() {
    sed -i \
        -e "s/^\( *\)\(datasourceUid\|uid\): prometheus\$/\1\2: ${METRICS_UID}/" \
        -e "s/^\( *\)\(datasourceUid\|uid\): ${DEFAULT_LOGS_UID}\$/\1\2: ${LOGS_UID}/" \
        "$1"
}

if [ "$STACK" = "vm" ]; then
    cp "$DIR/templates/alert-rules-vm.yml" "$DIR/alert-rules.yml"
else
    cp "$DIR/templates/alert-rules-grafana.yml" "$DIR/alert-rules.yml"
fi
set_datasources "$DIR/alert-rules.yml"

# contact-point.yml is from an earlier version of this setup.
rm -f "$DIR/contact-point.yml" "$DIR/heartbeat.yml"
if [ -n "$HEARTBEAT_URL" ]; then
    cp "$DIR/templates/heartbeat.yml" "$DIR/heartbeat.yml"
    set_datasources "$DIR/heartbeat.yml"
fi

# --- expected Falco sensors ------------------------------------------------
# The SIB server's own Falco reports as host "sib-host" (storage/config/prometheus*.yml).
EXPECTED=()
if [ -f "$ROOT/detection/config/falco.yaml" ]; then
    EXPECTED+=("sib-host")
fi
# Fleet hosts come from the Ansible inventory, read inside the Ansible container.
# If that fails, stop: writing the rule without them would silently stop
# watching every fleet host.
if [ -f "$ROOT/ansible/inventory/hosts.yml" ]; then
    # Build first (only does work on the first run) so build output can't mix
    # into the host list on stdout.
    if ! (cd "$ROOT/ansible" && docker compose build -q ansible >&2) ||
       ! FLEET=$(cd "$ROOT/ansible" && docker compose run --rm -T --entrypoint python3 ansible scripts/expected-hosts.py 2>/dev/null </dev/null); then
        echo "Could not read fleet hosts from ansible/inventory/hosts.yml." >&2
        echo "Alert provisioning left unchanged." >&2
        exit 1
    fi
    while read -r h; do
        case "$h" in
            ''|*[!A-Za-z0-9._-]*) ;;
            *) EXPECTED+=("$h") ;;
        esac
    done <<< "$FLEET"
fi

rm -f "$DIR/falco-liveness.yml"
if [ ${#EXPECTED[@]} -gt 0 ]; then
    VECTOR=""
    for h in "${EXPECTED[@]}"; do
        case "$h" in *[!A-Za-z0-9._-]*) echo "Skipping host with unsupported name: $h" >&2; continue ;; esac
        VECTOR="${VECTOR:+$VECTOR or }label_replace(vector(1), \"host\", \"$h\", \"\", \"\")"
    done
    cat > "$DIR/falco-liveness.yml" <<EOF
# Generated by scripts/generate-grafana-alerting.sh - do not edit.
# Expected Falco sensors: ${EXPECTED[*]}
apiVersion: 1
groups:
- orgId: 1
  folder: SIB
  name: Fleet
  interval: 1m
  rules:
  - uid: sib-falco-down
    title: Falco not reporting
    condition: C
    data:
    - refId: A
      relativeTimeRange:
        from: 600
        to: 0
      datasourceUid: ${METRICS_UID}
      model:
        refId: A
        # Every expected host, minus those whose Falco was scraped successfully
        # in the last 5 minutes. A host stays here for as long as it is down.
        expr: >-
          (${VECTOR})
          unless on(host) (max by (host) (max_over_time(up{job="falco"}[5m])) == 1)
        instant: true
        range: false
        datasource:
          type: prometheus
          uid: ${METRICS_UID}
        intervalMs: 1000
        maxDataPoints: 43200
    - refId: C
      datasourceUid: __expr__
      model:
        refId: C
        datasource:
          type: __expr__
          uid: __expr__
        type: threshold
        expression: A
        conditions:
        - evaluator:
            type: gt
            params:
            - 0
    noDataState: OK
    execErrState: Error
    for: 0s
    annotations:
      summary: Falco on {{ \$labels.host }} is not reporting
      description: >-
        No Falco metrics from {{ \$labels.host }} for 5 minutes, so SIB is blind to
        that host: Falco or its collector is down, or the host is offline. Retired
        on purpose? Remove it from ansible/inventory/hosts.yml (or set
        sib_expected: false) and run make refresh-alerts.
    labels:
      severity: critical
      source: sib
    isPaused: false
EOF
fi

# Policies are organisation-wide. SIB only takes them over while a webhook or
# heartbeat is configured, and only resets them when it took them over before
# (the previous notifications.yml had a policies: section). A Grafana whose
# notification policy someone manages by hand is left alone. With
# GRAFANA_MANAGE_NOTIFICATION_POLICY=false SIB never owns the policy: no
# policies, no resetPolicies, no contact point deletions.
MANAGED=false
if [ "$MANAGE_POLICY" = true ] && { [ -n "$ALERTS" ] || [ -n "$HEARTBEAT_URL" ]; }; then MANAGED=true; fi
PREV_MANAGED=false
if [ "$MANAGE_POLICY" = true ] && [ -f "$DIR/notifications.yml" ] && grep -q '^policies:' "$DIR/notifications.yml"; then PREV_MANAGED=true; fi

{
    echo "# Generated by scripts/generate-grafana-alerting.sh - do not edit."
    echo "apiVersion: 1"

    # --- contact points -------------------------------------------------------
    if [ -n "$ALERTS" ] || [ -n "$HEARTBEAT_URL" ]; then
        echo ""
        echo "contactPoints:"
    fi
    if [ -n "$ALERTS" ]; then
        printf '  - orgId: 1\n    name: sib-alerts\n    receivers:\n'
    fi
    if [ -n "$WEBHOOK_URL" ]; then
        cat <<EOF
      - uid: sib-alerts
        type: ${WEBHOOK_TYPE}
        settings:
          url: \$GRAFANA_ALERT_WEBHOOK_URL
EOF
    fi
    if [ -n "$TG_TOKEN" ]; then
        # The chat ID is written literally (it's validated above and useless
        # without the token): Grafana re-types substituted values, so
        # "$GRAFANA_ALERT_TELEGRAM_CHAT_ID" would turn -100... into a number
        # and fail validation. Telegram bot tokens always contain ':' and stay
        # strings, so the secret can still come from the environment.
        cat <<EOF
      - uid: sib-alerts-telegram
        type: telegram
        settings:
          bottoken: \$GRAFANA_ALERT_TELEGRAM_BOT_TOKEN
          chatid: "${TG_CHAT}"
EOF
    fi
    if [ -n "$HEARTBEAT_URL" ]; then
        cat <<'EOF'
  - orgId: 1
    name: sib-heartbeat
    receivers:
      - uid: sib-heartbeat
        type: webhook
        # A push monitor counts any POST as healthy, including a resolution.
        disableResolveMessage: true
        settings:
          url: $GRAFANA_HEARTBEAT_URL
          httpMethod: POST
EOF
    fi

    # --- notification policy ---------------------------------------------------
    if [ "$MANAGED" = false ] && [ "$PREV_MANAGED" = true ]; then
        echo ""
        echo "# Notifications turned off: hand the policy back (Grafana's default)."
        echo "resetPolicies:"
        echo "  - 1"
    elif [ "$MANAGE_POLICY" = false ]; then
        echo ""
        echo "# GRAFANA_MANAGE_NOTIFICATION_POLICY=false: the notification policy is yours."
        echo "# Route source=sib to sib-alerts and alertname=\"SIB heartbeat\" to"
        echo "# sib-heartbeat yourself (docs/grafana-alerts.md)."
    elif [ "$MANAGED" = false ]; then
        echo ""
        echo "# No webhook or heartbeat configured: notification policy left untouched."
    else
        # The root needs a receiver even with only the heartbeat configured:
        # Grafana's built-in default email receiver is used then (it sends
        # nothing without SMTP). Policies use its receiver name, not its
        # "email receiver" display name.
        if [ -n "$ALERTS" ]; then ROOT_RECEIVER="sib-alerts"; else ROOT_RECEIVER="grafana-default-email"; fi
        cat <<EOF

policies:
  - orgId: 1
    receiver: ${ROOT_RECEIVER}
    # Host alerts group per host; alerts without a host label share a group per rule.
    group_by: ['grafana_folder', 'alertname', 'hostname', 'host']
    group_wait: 30s
    group_interval: 5m
    repeat_interval: 4h
    routes:
EOF
        if [ -n "$HEARTBEAT_URL" ]; then
            cat <<'EOF'
      # Re-sent every 5 minutes while Grafana is up; the external monitor
      # alerts when the pings stop.
      - receiver: sib-heartbeat
        object_matchers: [['alertname', '=', 'SIB heartbeat']]
        group_by: ['alertname']
        group_wait: 0s
        group_interval: 1m
        repeat_interval: 5m
EOF
        fi
        if [ -n "$ALERTS" ]; then
            cat <<'EOF'
      - receiver: sib-alerts
        object_matchers: [['severity', '=', 'critical']]
        group_wait: 10s
        group_interval: 1m
        repeat_interval: 1h
      - receiver: sib-alerts
        object_matchers: [['severity', '=', 'warning']]
        group_wait: 1m
        group_interval: 5m
        repeat_interval: 4h
EOF
        fi
    fi

    # --- remove what is turned off -----------------------------------------
    # sib-no-events and sib-silent-host were replaced by sib-falco-down: they
    # assumed hourly events, which Falco only sends at priority info or lower.
    echo ""
    echo "deleteRules:"
    for uid in sib-no-events sib-silent-host; do printf '  - orgId: 1\n    uid: %s\n' "$uid"; done
    if [ -z "$HEARTBEAT_URL" ]; then printf '  - orgId: 1\n    uid: sib-heartbeat\n'; fi
    if [ ! -f "$DIR/falco-liveness.yml" ]; then printf '  - orgId: 1\n    uid: sib-falco-down\n'; fi
    # Deleting a contact point fails while a policy still routes to it, so only
    # do it when SIB owns (or owned) the policy that referenced it. Never in
    # unmanaged mode: your own routes may point at SIB's contact points.
    if { [ "$MANAGED" = true ] || [ "$PREV_MANAGED" = true ]; } &&
       { [ -z "$WEBHOOK_URL" ] || [ -z "$TG_TOKEN" ] || [ -z "$HEARTBEAT_URL" ]; }; then
        echo ""
        echo "deleteContactPoints:"
        if [ -z "$WEBHOOK_URL" ]; then printf '  - orgId: 1\n    uid: sib-alerts\n'; fi
        if [ -z "$TG_TOKEN" ]; then printf '  - orgId: 1\n    uid: sib-alerts-telegram\n'; fi
        if [ -z "$HEARTBEAT_URL" ]; then printf '  - orgId: 1\n    uid: sib-heartbeat\n'; fi
    fi
} > "$DIR/notifications.yml"
