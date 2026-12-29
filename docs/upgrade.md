---
layout: default
title: Upgrade Guide
nav_order: 9
---

# Upgrade Guide

## General process

1. Back up your data before upgrading:
   ```bash
   make backup
   ```

   [Verify the backup archives](security-hardening.md#7-backups) before proceeding. Check that you have all three volume archives and space for an uncompressed copy.

2. Pull the latest code:
   ```bash
   git pull origin main
   ```

3. Read the version-specific notes below, and compare your `.env` with
   `.env.example`. Versions pinned in `.env` (`FALCO_VERSION`,
   `VICTORIALOGS_VERSION`, ...) override the new defaults:
   ```bash
   diff .env .env.example
   ```

4. Re-run the installer. It regenerates configs and recreates containers that
   changed (`make restart` alone does neither):
   ```bash
   make install
   make install-analysis   # only if you use AI analysis
   make deploy-fleet       # only if you have fleet hosts
   ```

5. Verify everything is healthy:
   ```bash
   make health
   ```

---

## Version-specific notes

### Unreleased

- **Fleet deployment over SSH needs a one-time setup.** SIB no longer mounts your `~/.ssh` or uses your SSH agent, and connects only to hosts it knows. Until this is done, the fleet commands stop with instructions. The agents already on your hosts keep running.
  1. `make fleet-ssh-setup`, then add the printed line to `authorized_keys` on the hosts. Or copy the key you use now into `ansible/ssh`.
  2. Set `ansible_ssh_private_key_file` in `ansible/inventory/hosts.yml` to `~/.ssh/<name of the key>`. In the container, `~/.ssh` is `ansible/ssh`.
  3. `make fleet-trust`, and compare the fingerprints with the hosts' own.
  4. `make fleet-ping`

### 0.11.0

- If you maintain a local `custom_rules.yaml`, merge the [sudo and Ansible tuning](detection.md#tuning-already-in-the-bundled-rules) before deploying. Run `make test-rules` to check the local packs. On existing fleet hosts use `make update-rules LIMIT=<host>` to validate and install the new rules.
- Move any local `sib_server` override from `ansible/inventory/group_vars/all.yml` to `all.vars` in `ansible/inventory/hosts.yml`. The fleet playbook now stops when the destination is missing or blank.
- Allow for a one-time Falco container replacement on the next Docker fleet deployment to add the configuration checksum. Use `LIMIT` to roll out one host at a time.
- Run `make refresh-alerts` to suppress resolved heartbeat messages. Keep the heartbeat URL and notification policy settings in place.

### 0.10.4

- Regenerate any Falco rules you converted with older versions of `sigma2sib`. Review the output and replace the old copies in your active rules file. See [Sigma conversion](sigma-rules.md).
- Run `make install-analysis` if you use the analysis API. Existing history remains available until expiry. The first request for each alert uses a new cache key and can incur a model call.
- Run `make deploy-fleet` to apply any pending image or argument changes to managed node_exporter containers. Ensure that each requested custom rule exists before deploying native Falco.
- Restore requires all three archives for your selected stack and space to stage their uncompressed contents. See [backups](security-hardening.md#7-backups).

### 0.10.3

- **SELinux hosts (RHEL, Rocky, Alma, Fedora):** run `make install` (and
  `make deploy-fleet` if you have fleet hosts) to recreate the containers
  with the new mount options; `make restart` keeps the old ones. If you
  added `:z` to the compose files by hand, drop those edits before pulling.
  Nothing to do on hosts without SELinux.

### 0.10.2

- **AI analysis:** `make install-analysis`. If `.env` sets `ANTHROPIC_MODEL`,
  that model is now used for every alert instead of the escalation ladder;
  clear it to keep the ladder.
- **Grafana:** `make install-grafana` picks up the root URL from
  `GRAFANA_PORT`, or set `GRAFANA_ROOT_URL` if people reach Grafana at
  another address.
- **VM-stack collectors:** redeploy them (`make deploy-fleet`, or
  `deploy.sh` / `docker compose up -d` with the new `collectors/` files) so
  vmagent and node-exporter listen on loopback only, and standalone
  collectors label their logs with `hostname`. Logs shipped before keep the
  old `host` field.
- **Fleet certificates:** `make generate-fleet-certs` now needs Docker. If
  it previously created certificates named after host variables, delete
  those from `certs/clients/`.

### 0.10.1

- **AI analysis:** run `make install-analysis` to rebuild the service with
  the obfuscation fix.
- **Coding-agent rules:** if you enabled `coding_agent_rules.yaml`, run
  `make install-detection` on the server and `make update-rules` for fleet
  hosts.
- **Alloy collectors (`STACK=grafana`):** redeploy them (`make deploy-fleet`,
  or `docker compose up -d` with the new `collectors/compose-grafana.yaml`)
  so Alloy listens on loopback only.
- **`make remove-fleet`** now asks before it starts. In scripts, pass
  `CONFIRM=yes`.

### 0.10.0

- **Grafana:** `make install-grafana` (or `make install`) loads the new
  Coding Agents (HIB) dashboard and the fixed VictoriaLogs dashboards, and
  installs the pinned VictoriaLogs plugin (0.34.0).
- **mTLS:** if your `.env` came from an older `.env.example`, it has
  `SIDEKICK_URL=http://sib-sidekick:2801/`. With `MTLS_ENABLED=true` it is now
  switched to https by itself; you can also delete the line.
  `make install-detection` applies it.
- **Fleet collectors deployed with `deploy.sh` on the VM stack** sent their
  metrics to their own `localhost`. Run `make deploy-collector` (or
  `deploy.sh`) for each again, or add `SIB_SERVER=<sib-server>` to
  `~/sib-collector/.env` on the host and run `docker compose up -d` there.
- **AI analysis:** `make install-analysis` picks up the new compose settings
  (cache TTL, storage URLs, Ollama on the host).
- **After `make rotate-certs`**, reinstall storage (`make install-storage-vm`
  or `install-storage-grafana`) to reissue the metrics scraper's certificate.

### 0.9.1

Nothing to change. `make update-threatintel` now also downloads the NetAPI
honeypot feed. It only reaches the Falco rules if you raise
`MAX_THREATINTEL_IPS` above the default 10000 (the feed alone has about
46,000 addresses); then copy the regenerated rules file as usual (see
[Threat Intelligence](threat-intel.md)).

### 0.9.0

**HIB hosts:** upgrade HIB to 0.4.0 or later and turn on session scopes
(`session_scope = true` under `[events]` in `~/.hib/config.toml`), then
restart it. Then:

- `make install-grafana`: adds *HIB running in test mode* and *HIB session
  scope unavailable*; *HIB critical security event* now also covers
  `home.changed`.
- `make update-rules` for fleet hosts with `coding_agent_rules.yaml` (or
  `make install-detection` on the SIB server): the pack now recognises
  session scopes and `HIB_SESSION`, and its alerts carry `session=` and
  `cgroups=`.

**Threat intel:** the generated rules never loaded before (they used fields
Falco doesn't have), so they are effectively new. Rules renamed or changed:
*Connection to Known Malicious IP* is gone, *Connection to Known C2 Server*
fires only on the C2 feeds, and inbound hits are NOTICE. To use them, run
`make update-threatintel`, copy `threatintel/falco_threatintel_rules.yaml` to
`detection/config/rules/` and enable it in `rules_files` (see
[Threat Intelligence](threat-intel.md)). The generated files are now
gitignored.

**Sigma:** if you converted rules that use `SourceIp`, `DestinationIp` or
`DestinationPort`, run `make convert-sigma` again: they mapped to fields Falco
doesn't have.

### 0.8.0: Falco 0.45.2

Falco moves from 0.44.1 to 0.45.2 everywhere (`FALCO_VERSION` in `.env`,
`falco_version` in `ansible/inventory/group_vars/all.yml`). 0.44.1's modern
eBPF probe doesn't load on newer kernels (Linux 7.2 aarch64: the verifier
rejects it), so Falco never started there. If your `.env` pins
`FALCO_VERSION=0.44.1`, change it to `0.45.2`, then run `make install-detection`
on the SIB server and `make deploy-fleet` for fleet hosts.

**HIB hosts:** `make deploy-fleet` now stops on a host whose `hib_events_dir`
isn't an existing absolute directory (before, Docker created a missing one as
root). Start HIB once on that host first. If you enabled
`coding_agent_rules.yaml`, run `make update-rules` (or `make install-detection`
on the SIB server) to load the revised pack.

### 0.7.0

Re-run these once after `git pull`; each is safe to repeat.

**Storage: generated scrape config** (`make install-storage-vm` or `make install-storage-grafana`)

The metrics scrape config the storage container mounts is now generated into
`storage/config/generated/` from `storage/config/prometheus-vm.yml` /
`prometheus.yml`. With `MTLS_ENABLED=true`, Falcosidekick is scraped over https
with a dedicated `metrics-scraper` client certificate (kept in a Docker volume);
before, *Falcosidekick down* fired with mTLS on. Re-run the target for your
`STACK`, and again whenever you change `MTLS_ENABLED`.

**Alerting: Falcosidekick config permissions** (`make install-alerting`)

The generated config is now given the group from `SIDECAR_CONFIG_GID`, and the
install fails (instead of silently running without outputs or mTLS) if
Falcosidekick can't read it. Falcosidekick also gained a Telegram output
(`TELEGRAM_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_MINIMUM_PRIORITY`).

**Grafana alerts** (`make install-grafana`)

Alert rules now live in a **SIB** folder, with Telegram, an optional heartbeat
and notification-policy control. Two rules are replaced: *No Falco events from
any host* and *Host stopped sending Falco events* are deleted, and **Falco not
reporting** takes over, based on Falco's `/metrics` instead of events. See
[Grafana Alerts](grafana-alerts.md). New `.env` settings are optional
(`GRAFANA_ALERT_WEBHOOK_URL`, `GRAFANA_ALERT_TELEGRAM_*`, `GRAFANA_HEARTBEAT_URL`,
`GRAFANA_MANAGE_NOTIFICATION_POLICY`, `GRAFANA_METRICS_DS_UID`,
`GRAFANA_LOGS_DS_UID`). If you manage Grafana's notification policy by hand, see
the policy rules in [Grafana Alerts](grafana-alerts.md#notifications) first.

**Fleet: Falco 0.44.1, metrics, rules.d** (`make deploy-fleet`, once)

Falco is now 0.44.1 (`falco_version` in `ansible/inventory/group_vars/all.yml`
and `FALCO_VERSION` in `.env`; keep them in sync). `make deploy-fleet` upgrades
native installs to it, loads `/etc/falco/config.d` and the container plugin,
mounts custom rules at `/etc/falco/rules.d` on Docker hosts, enables Falco's
`/metrics` (on `127.0.0.1:8765`) and adds the collector's `falco` scrape job.
Without it, **Falco not reporting** fires for every fleet host. The run also
refreshes the expected-hosts list (`make refresh-alerts`). On the SIB server,
`make install-detection` applies the same version and metrics settings. After
this, `make update-rules` detects Docker or native hosts itself.

**AI analysis** (`make install-analysis`)

The Anthropic provider now starts each alert on Claude Haiku 5.5 and escalates
to a higher effort, then Sonnet 5.5, only when the answer fails validation. A
pinned `ANTHROPIC_MODEL` skips this. `*_FILE` secrets (`ANTHROPIC_API_KEY_FILE`,
`OPENAI_API_KEY_FILE`, `ANALYSIS_API_TOKEN_FILE`) are read from `./secrets`,
mounted at `/app/secrets`. See [AI Analysis](ai-analysis.md).

---

### 0.5.0

**New container images on GHCR**

`sib-analysis` and `sib-ansible` are now published to GHCR. If you previously
built these locally, the pre-built images are available at
`ghcr.io/matijazezelj/sib-analysis` and `ghcr.io/matijazezelj/sib-ansible`.

The compose files in this repo still use `build:` (they do not reference the
GHCR images), so `docker compose pull` fetches nothing. Your local builds keep
working as before; rebuild them after upgrading with `make install-analysis`.

**New detection rules**

Five new rules were added to `custom_rules.yaml`. They activate automatically
on restart — no manual action needed.

---

### 0.4.0

**Environment variable changes**

Several new variables were added to `.env.example`. Compare your `.env` with
`.env.example` and add any missing variables:

```bash
diff .env .env.example
```

Key additions:
- `LLM_PROVIDER` — `anthropic`, `openai`, or `ollama`
- `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OLLAMA_URL`
- `MTLS_ENABLED` — set to `true` to enable encrypted fleet communication

**Backup/restore targets**

`make backup` and `make restore` are new. Backups are stored in `./backups/`.
No migration needed — existing data is unaffected.

**Ansible fleet deployment**

The `ansible/` directory is new. Existing single-host deployments are not
affected. See [Fleet Deployment](fleet.md) to opt in.

---

### 0.3.0

**Default stack changed to `vm`**

If you were running the `grafana` stack (Loki + Prometheus) and want to keep
it, set `STACK=grafana` in your `.env` before upgrading. The `vm` stack
(VictoriaLogs + VictoriaMetrics) is now the default.

To switch from Loki to VictoriaLogs, back up and verify the existing Grafana
stack first. Stop the old stack with `make stop` while `STACK=grafana` is
still set. Change to `STACK=vm` and run `make install`. VictoriaLogs starts
empty. Keep the Loki backup for reference. `make restore` cannot convert
Loki data to VictoriaLogs.

---

## Rolling back

If something goes wrong after upgrading, check out the previous version and
restore from backup:

```bash
git checkout <previous-tag>               # revert code
cp backups/<name>/dot-env .env            # make restore doesn't restore .env
make restore BACKUP=backups/<name>        # volumes, dashboards, rules, alerting config
make install
make install-analysis                     # only if you use AI analysis
```

## Getting help

- Run `make doctor` to diagnose common issues
- See [Troubleshooting](troubleshooting.md)
- Open an issue at [github.com/matijazezelj/sib](https://github.com/matijazezelj/sib/issues)
