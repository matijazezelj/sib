# Changelog

All notable changes to SIB are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [Unreleased]

## [0.12.0] - 2026-12-30

### Security

- Fleet deployment turned off SSH host key checking, and gave its container your whole `~/.ssh` and SSH agent. Anyone between SIB and a host could have posed as that host and received the deployment with its certificates. It now uses a key of its own in `ansible/ssh` and connects only to hosts whose key you confirmed. The agent is available only with `FLEET_SSH_AGENT=1`. **This needs a [one-time setup](docs/upgrade.md#unreleased).**

### Added

- *Sensor Health* dashboard on both stacks: which Falco sensors are healthy, degraded, unavailable or unknown, how many events each one loses, and its CPU and memory use.
- *Falco losing events* alert: fires when a host loses more than 1% of its events for 10 minutes. The existing drop alert only says that something was lost, not how much.
- *Falco falling behind* alert, and *Degraded* on Sensor Health: Falco uses a full core and loses events. The share alone can hide this. In a test, Falco's own clock reads made up most of the total, and a sensor that lost 4,000 events per second and missed three alerts stood at 0.9%.
- Troubleshooting for Falco using a full core on some virtual machines.

### Fixed

- Alloy in a container never sent the systemd journal: it lacked the host's `/etc/machine-id` and found no journal, without an error. This affects fleet hosts deployed with Docker and `collectors/compose-grafana.yaml`. After the update such hosts also send system logs, so expect more log volume.
- Alloy on a Docker fleet host kept its log positions inside the container. They are now on the volume `sib-alloy-data`, so a redeployment no longer repeats or skips lines.
- *Events by MITRE Tactic Over Time* on the Grafana stack searched the alert's text for the tactic, which is only in its tags, so it missed most events. *MITRE-Tagged Events* listed all events, and *Last Event* was empty unless something happened in the last minute.
- Three false critical alerts, each excepted by its exact command: a container health check that asks a local port for `200 OK` through `/dev/tcp` (*Reverse Shell Spawned*), dpkg removing its own `tmp.ci` folder (*File Deletion in Bulk*), and the kernel looking up a binary format with `modprobe` (*Kernel Module Loading*). Anything added to these commands still alerts.
- Host Risk Assessment on the Grafana stack showed `NaN` instead of a score for a host without events of every severity. Such a host now counts as 0 for the missing ones.
- Event totals on the Grafana stack (Loki) were many times too high on Security Overview, Fleet Overview and Host Risk Scores, and the risk score with them. The tiles and pie charts added up a running total at every step of the time range. They now ask Loki for the total once, like the VictoriaLogs dashboards already did. *Top Detection Rules* now shows eight rules, as intended. Expect lower numbers and risk scores after the update.
- Falco rule priority (#112). Ordinary shadow reads now reach the critical rule on both server and fleet. Specific process alerts take precedence over the generic root container startup notice. First-match reporting and host sudo tuning remain in place.

---

## [0.11.0] - 2026-12-14

This release adds direct alert query checks and safer fleet updates. Query checks, heartbeat outage and recovery, and fleet deployment were verified only in isolated local tests and a disposable VM. Production alert delivery and the external heartbeat monitor remain unverified. Read the [upgrade notes](docs/upgrade.md#0110) before the next fleet deployment.

### Added
- `make check-alert-queries` checks active VictoriaLogs alert expressions directly, including queries Grafana may report as healthy with no data. VM end-to-end runs now perform the same check.
- An opt-in local Docker test checks heartbeat delivery, interruption and recovery on both stacks.

### Fixed
- Host authentication by `/usr/bin/sudo` or `/bin/sudo` no longer triggers *Critical Shadow File Read*. Reads by the invoked command remain covered (#110).
- Host commands matching single-directory Ansible task cleanup now produce a Warning instead of a Critical alert. Bulk removals with additional targets retain Critical priority.
- Unchanged Docker fleet deployments keep Falco running. The first deployment recreates the sensor once to track its configuration checksum (#107).
- Fleet deployments respect the inventory's `sib_server` and reject missing or blank destinations (#108).
- `make update-rules` validates staged rules before replacing live files and checks Docker mounts even when the sensor is restarting (#109).
- Grafana no longer sends a resolved notification to the heartbeat URL when the metrics backend goes down. Run `make refresh-alerts` to update the contact point (#106).

---

## [0.10.4] - 2026-12-12

This release improves recovery, upgrades, fleet checks and alert analysis. Read the [upgrade notes](docs/upgrade.md#0104) before restoring a backup.

### Added
- Opt-in Docker tests exercise backup and restore on disposable volumes and check local webhook delivery through Falcosidekick, storage and Grafana on both stacks.
- HIB end-to-end tests now check the stored denial count and require every alert rule to fire for a test host, including runs without a HIB checkout.

### Fixed
- Sigma conversion preserves Boolean conditions and uses the appropriate Falco event source. Unsupported conversions report errors, and repeat runs skip generated files (#60, #91).
- Backup and restore now report volume failures. Restore checks and stages all three archives before stopping services or replacing data (#92).
- `make update` recreates changed core containers after pulling images (#93).
- Analysis history hides expired entries and leaves hit counts unchanged when viewed. Cache keys now distinguish hosts, priorities, network endpoints and obfuscation mappings (#94, #95).
- Fleet deployments update managed node_exporter containers, check native Falco and Alloy services, and fail if requested native rules cannot be copied. VM health checks require vmagent, Vector and node_exporter individually (#96, #97, #98, #100).
- Threat intelligence refreshes retain the last good feed when a download returns a blank page, HTML or unusable entries (#99).

---

## [0.10.3] - 2026-12-06

SELinux support: SIB now runs on RHEL, Rocky, Alma and Fedora hosts with SELinux enforcing, with Podman or Docker.

### Fixed
- On SELinux-enforcing hosts, containers couldn't read SIB's bind-mounted config (falcosidekick, VictoriaMetrics, Grafana provisioning). SIB's own config, rules, certs and secrets are now mounted with `:z`; services that read host paths (node-exporter, Vector, the Ansible runner, the fleet collectors and Alloy) run with `label=disable`, so host directories are never relabeled. No change on hosts without SELinux (#5, #89)

---

## [0.10.2] - 2026-12-05

Fixes for the remaining open bugs from the 0.10.0 audit, and loopback-only listeners on VM-stack collectors.

### Changed
- `make generate-fleet-certs` reads the inventory with Ansible, in the Ansible container, so it now needs Docker (#62, #86)
- An explicit `ANTHROPIC_MODEL` now replaces the `tiers` escalation ladder; leave it empty to keep the ladder (#56, #79)
- New optional `GRAFANA_ROOT_URL` for Grafana behind a proxy or another name (#65, #83)

### Fixed
- AI analysis: `ANTHROPIC_MODEL` and `ANTHROPIC_EFFORT` had no effect, because the shipped `config.yaml` always sets `tiers` (#56, #79)
- AI analysis: the page failed to render when AIB returned a blast-radius count (#57, #80)
- AI analysis: a failed LLM call was cached for the whole `ANALYSIS_CACHE_TTL` and not logged; failures are no longer cached, errors are logged, and the AIB lookup cache is shared across requests (#58, #81)
- `generate-fleet-certs.sh` issued certificates to host variables (`deployment_strategy`, `team`, …) and skipped host names with dots (#62, #86)
- Standalone Vector collectors (`collectors/config/vector.toml`) labelled logs `host`, so they didn't show on the Fleet Overview; they now use `hostname` (#63, #82)
- Grafana's root URL, and the links and health checks the Makefile and scripts print, ignored `GRAFANA_PORT` (#65, #83)
- VM-stack collectors exposed vmagent (8429) and node-exporter (9100) on every interface; both now listen on 127.0.0.1 (#78, #85)
- `make help`: the `deploy-fleet` description (#67, #84)

### Known issues
- `sigma2sib` doesn't parse Sigma conditions: `not` and `or` are lost, so converted rules match the wrong events. The docs and `make convert-sigma` now warn about it; review converted rules by hand (#60, #87)

---

## [0.10.1] - 2026-12-05

Fixes for the four known issues in 0.10.0.

### Fixed
- AI analysis: obfuscation now replaces a mapped user name everywhere, including `/home/<user>` and `/Users/<user>` paths (standard and paranoid), and paranoid mode replaces host names without dots, including the alert's own host name. Before, both could reach the LLM provider (#59, #73)
- The Alloy collector (`STACK=grafana`) listened on 0.0.0.0:12345 on collector hosts, because host networking ignores the localhost port mapping; it now listens on 127.0.0.1, in the compose file and the Ansible role (#64, #74)
- `make remove-fleet` removed a `falco` container instead of `sib-falco`, left `sib-vector` and its data, and didn't ask. It now removes all the agents and asks first; `CONFIRM=yes` skips the prompt (#61, #75)
- Coding-agent rules: Claude Code's sandbox setup (bwrap started by the CLI), the CLI's own reads of `.netrc`, `.git-credentials`, `~/.docker/config.json` and `.pgpass`, and reads of `~/.ssh/known_hosts` no longer alert. The CLI reading an SSH or cloud key still does (#71, #76)

---

## [0.10.0] - 2026-11-26

A dashboard for coding agents under HIB, documentation rebuilt and checked against the code, and fixes for the bugs that audit turned up.

### Added
- **Coding Agents (HIB)** dashboard on both stacks: HIB daemons and sessions per host, HIB events by type and severity, critical and security events, and Falco coding-agent alerts by rule and by HIB session and scope (#70)
- `scripts/tests/test_dashboards.py`: every dashboard's JSON, uids and datasources, and the HIB dashboards' parity and hostname filtering (#70)
- docs: a "How it looks" section for the HIB integration, with screenshots from a real Claude Code turn under HIB (#70)

### Changed
- Documentation: the README is now a short overview, and the detail lives in `docs/`, with new pages for architecture, configuration (every `.env` setting), commands (every `make` target), dashboards and detection rules. The existing pages and component READMEs were checked against the code and corrected. The dashboard screenshots were retaken on the VictoriaLogs stack (#69)
- The VictoriaLogs Grafana plugin is pinned to 0.34.0 (#68)
- MITRE ATT&CK (VictoriaLogs): *Top Detected Techniques* follows the hostname filter (#68)

### Fixed
- VictoriaLogs dashboards: *Security Posture* and *Host Risk Assessment* (Host Risk Scores) and *Top Detected Techniques* (MITRE) were broken by the plugin's per-series frames: a posture score of 0, one host or rule behind a frame dropdown (#66, #68)
- mTLS: `.env.example`'s `http://` `SIDEKICK_URL` overrode the https default, so Falco couldn't deliver to an mTLS Sidekick. The example no longer sets it, and an `http://` URL is switched to `https://` when mTLS is on (#42, #49)
- `make install`'s first-alert check and `test-pipeline.sh` checked Sidekick by a container name the host can't resolve, and not over mTLS; both now check from inside Falco, with its client certificate when mTLS is on (#43, #50)
- `make install-analysis`: the Grafana links now get their token from `ANALYSIS_API_TOKEN_FILE` when it's set; `make doctor` no longer reports the token as unset then (#44, #51)
- `make rotate-certs` left the `local` and `metrics-scraper` client certificates on the old CA; it now renews `local`, and storage installs reissue a scraper certificate that doesn't match the CA (#45, #52)
- `collectors/scripts/deploy.sh` (VM stack) didn't pass the server address, so vmagent sent metrics to the collector's own `localhost`; it now writes `SIB_SERVER` to the collector's `.env` and validates the address (#46, #53)
- AI analysis: `ANALYSIS_CACHE_TTL`, `LOKI_URL` and `VICTORIALOGS_URL` are passed into the container, and `host.docker.internal` reaches an Ollama on the Docker host on Linux too (#47, #54)
- `make demo` prints LogsQL example queries on the VictoriaLogs stack (#48, #55)

### Known issues
- AI analysis: paranoid obfuscation leaves user names in paths and dotless host names in what goes to the LLM (#59)
- The Alloy collector (`STACK=grafana`) listens on 0.0.0.0:12345 on collector hosts (#64)
- `make remove-fleet` removes the wrong Falco container and doesn't ask for confirmation (#61)
- The coding-agent rules raise false positives for Claude Code's sandbox setup and the CLI's own credential-file reads (#71)

---

## [0.9.1] - 2026-11-25

A new threat intel feed, contributed by Slava Olesik (@slavaolesik) in #37: SIB's first external contribution. Thanks, Slava!

### Added
- Threat intel feed: NetAPI honeypot attackers (`netapi_honeypot`, IPv4 addresses that attacked NetAPI's honeypot sensors in the last 48 hours, CC BY 4.0), kind `ip`, after Spamhaus DROP and before blocklist.de in the feed order. It is large (about 46,000 addresses), so with the default `MAX_THREATINTEL_IPS=10000` the higher-priority feeds fill the cap; raise the cap to load it into Falco. `lookup-ip.sh` checks it either way (#37, @slavaolesik)

---

## [0.9.0] - 2026-11-25

Monitoring coding agents under HIB 0.2–0.4, an end-to-end test of the HIB pipeline, and threat intel rules that work. HIB 0.4.0 or later is recommended, with session scopes on.

### Added
- HIB events (docs/hib-events-spec.md):
  - `home.changed` (HIB 0.2.0): an agent turn changed shell startup files or the user's agent config. Raises "HIB critical security event". The known limits no longer list the home folder as a gap when the agent runs under HIB
  - `prefs_only` (HIB 0.3.0): a settings change limited to preference keys such as `model` is a warning, so `/model` in another session doesn't raise the critical alert
  - `daemon.start` `script_driver`, `session_scope`; `session.start` `scope`; `scope.unavailable` (HIB 0.2.0–0.4.0)
- Alerts, both stacks: "HIB running in test mode" (`script_driver: true`) and "HIB session scope unavailable" (`scope.unavailable`)
- Coding agent Falco rules, two more ways to tie a process to an agent session under HIB:
  - session scopes (HIB 0.4.0+, `[events] session_scope = true`): a process in a `hib-w_…` systemd user scope counts as agent activity, through `env -i`, `setsid` and any shell. Alerts carry `cgroups=` naming the scope
  - `HIB_SESSION` (best effort: Falco reads only the first 4 KB of a process's environment). Alerts carry `session=`
  - the runtime test has 33 cases, 4 of them in real transient user scopes
- `make e2e` (`STACK=vm|grafana`): HIB's event log through Vector/Alloy and VictoriaLogs/Loki to Grafana's HIB alert rules, in an isolated Docker project. A real HIB daemon (0.4.0+) runs scripted agent turns (denials, a reverted git hook, `~/.bashrc` and `settings.json` changes), a refused hash key and unavailable scopes; recorded events cover the rest. Every HIB rule must fire for exactly the expected hosts (24 checks per stack)

### Fixed
- Threat intel rules (`make update-threatintel`) never loaded in Falco: they used `fd.dip`/`fd.dport`, which Falco doesn't have, and an `inbound` macro its default rules no longer define. They now match by direction (`fd.sip`/`fd.cip`, ranges via `fd.snet`/`fd.cnet`) and were checked firing on live connections. "Connection to Known C2 Server" now covers only the C2 feeds; the duplicate "Connection to Known Malicious IP" is gone; inbound hits are NOTICE (mostly scanners)
- Threat intel feeds: the address cap keeps feeds in priority order (C2 first) instead of the first 10,000 of a sorted list; Spamhaus DROP ranges are kept as ranges (were cut to their first address); Feodo's CRLF line ends no longer leave every C2 address unmatchable; feeds without a final newline no longer glue lines together (as found in #37); the combined list no longer reads itself back; only public IPv4 addresses and ranges are kept; a failed download keeps the previous copy instead of stopping the update. Docs: the rules must be copied and enabled in `rules_files` (commented entry added)
- Sigma converter: `SourceIp`/`DestinationIp`/`DestinationPort` map to `fd.cip`/`fd.sip`/`fd.sport` (were the nonexistent `fd.dip`/`fd.dport`)
- Alloy shipped no HIB events on a host with `alloy_collect_logs: false`: the HIB block and the Loki writer sat inside the host-logs section (found by `make e2e`)

---

## [0.8.0] - 2026-11-16

### Added
- HIB integration (docs/hib-integration.md): opt-in Falco rule pack for coding agents (`coding_agent_rules.yaml`: credential reads, persistence writes, hook tampering, HIB secret access), collection of HIB's security event log via `hib_events_dir` (Vector and Alloy), and a HIB alert group (critical events, auth failures, denial bursts, sandbox unavailable)
- "HIB daemon not running" alert from HIB's `daemon.alive` heartbeats
- "HIB event hash key refused" alert (`events.key_refused`, HIB #13): with hashing on and a bad `~/.hib/events.key`, HIB drops session and tool events; spec updated
- `scripts/test-coding-agent-rules.sh`: runtime test of the coding agent Falco rules (13 positive, 9 negative cases) with live kernel events

### Changed
- Falco 0.45.2 on the SIB server and fleet hosts (was 0.44.1, whose modern eBPF probe doesn't load on Linux 7.2 aarch64)

### Fixed
- "Coding Agent Write Repository or Agent Hook" no longer fires on the `*.sample` hooks `git init`/`git clone` write
- The opt-in `cloud_rules.yaml` and `webserver_rules.yaml` packs failed to load (priority `HIGH` doesn't exist in Falco, now `ERROR`; `not in` operator), so enabling them stopped Falco
- Coding agent rules (code review): files renamed or linked into place (`mv`, `sed -i`, `ln`) are caught like direct writes; a git hook alerts whoever writes it; the CLI is also recognised by executable path (Claude Code's `Bun Pool` threads), and so is HIB's daemon; credential stores read by their own tool (`gh`, git helpers, gpg, docker, kubectl, `aws`, psql) no longer alert; more shell startup files (`.zshenv`, fish, `/etc/profile.d`, …); cheaper condition order. The runtime test has 22 cases and fails cases whose command didn't run. Documented limit: Claude Code's own Write/Edit tool writes through `/proc/self/fd/<n>/` paths that Falco doesn't resolve, so where the CLI itself writes is invisible to path rules (HIB's `protected.reverted` covers the workspace's hooks and agent config, nothing in the home folder)
- "HIB daemon not running" stayed silent for 24 hours after any clean `daemon.stop`, even if HIB was restarted and crashed again; it now compares the last heartbeat or start with the last stop (VictoriaLogs and Loki)
- `make test-rules` never validated anything (missing `falco.yaml` in the mount, exit status masked); it now loads all packs together and fails on errors
- `hib_events_dir` must be an existing absolute directory, checked before deploying, so Docker can't create it as root; Alloy's path is quoted, and its Docker/native default matches the rest of the template
- Docs: Alloy can read all of `~/.hib` through its host mount, not only the events directory

---

## [0.7.0] - 2026-11-13

### Added
- Grafana alert rules in a **SIB** folder (pipeline health, Critical/Error bursts, event spikes, disk/memory, storage down), installed by `make install-grafana`; see `docs/grafana-alerts.md`
- Falco liveness alert "Falco not reporting" for expected hosts (fleet inventory plus the SIB host); `sib_expected: false` opts a host out; `make refresh-alerts` regenerates the list and `make deploy-fleet` runs it
- Alert notifications: `GRAFANA_ALERT_WEBHOOK_URL` (Slack or generic webhook), `GRAFANA_ALERT_TELEGRAM_*`, severity routing and an external heartbeat (`GRAFANA_HEARTBEAT_URL`)
- Shared Grafana support: `GRAFANA_MANAGE_NOTIFICATION_POLICY=false`, `GRAFANA_METRICS_DS_UID`, `GRAFANA_LOGS_DS_UID`
- Falcosidekick Telegram output (`TELEGRAM_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_MINIMUM_PRIORITY`) and an authenticated webhook output
- Authenticated multi-host Falco sensors with per-sensor client certificates, and `make fleet-certs`
- Appliance syslog ingestion in VictoriaLogs and a UniFi syslog dashboard
- AIB asset context for alerts (obfuscated before it reaches the LLM); `AIB_BASE_URL` / `AIB_API_TOKEN` work in Docker
- `_FILE` secrets for `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` and `ANALYSIS_API_TOKEN` (`./secrets` mounted in the analysis container)
- `config/custom-outputs.yaml` for extra Falcosidekick outputs

### Changed
- Claude alert analysis starts each alert on Haiku 5.5 and escalates answers that fail validation (Haiku high, then Sonnet 5.5); `ANTHROPIC_MODEL` / `ANTHROPIC_EFFORT` pin one model
- Fleet hosts run Falco 0.44.1 like the SIB host (fleet was on 0.40.0); native fleet installs are pinned to it
- The analysis API requires a token; placeholder tokens are rejected
- With `MTLS_ENABLED=true`, VictoriaMetrics/Prometheus scrape Falcosidekick over https with a dedicated `metrics-scraper` client certificate (per-stack generated scrape config)
- `make test-rules` validates with `FALCO_VERSION` from `.env`

### Fixed
- Configuration in `.env` now takes effect (Makefile, compose and generators); the Grafana alert settings reach the container on every `make install-grafana`
- "Falcosidekick down" no longer fires permanently with mTLS enabled
- `make install-alerting` fails when Falcosidekick cannot read its config (it used to run on defaults) or when Telegram is half-configured
- Custom rules are now loaded on Docker fleet hosts; `make update-rules` works for Docker and native hosts
- Paranoid obfuscation now applies the generic secret patterns
- Grafana notification policies SIB does not manage are no longer reset
- Detection tuning: non-mutating kernel module probes, root/qBittorrent rules and local VictoriaLogs queries no longer alert noisily
- UniFi dashboard counts unique senders and separates uplink-monitor noise

### Removed
- Grafana rules "No Falco events from any host" and "Host stopped sending Falco events" (replaced by Falco liveness; deleted from existing installs)
- `LOKI_RETENTION_PERIOD` from `.env.example` (nothing read it)

---

## [0.6.0] - 2026-04-08

### Added
- 6 new obfuscator tests for real Falco alert patterns (`container_id=host`, system users, hex IDs)
- Auto-detection of host IP for `make install-analysis` (no interactive prompt)
- `ANALYSIS_BIND` and `ANALYSIS_HOST` settings in `.env.example`
- Rule packs for cloud and web server environments (`cloud_rules.yaml`, `webserver_rules.yaml`)
- `docs/upgrade.md` with upgrade instructions
- `docs/kubernetes.md` documenting sib-k8s integration

### Fixed
- Falco upgraded from 0.39.2 to 0.40.0 (fixes `scap_init` crash on kernel 6.12+)
- `make test-rules` pinned to `falco:0.40.0` (was using `:latest`)
- `test-pipeline.sh` access URLs now correctly show `127.0.0.1` for localhost-bound services
- Privacy banner in analysis UI no longer claims data was obfuscated when nothing changed
- Falco config generator improved with output format and metrics settings

### Changed
- `make install-analysis` no longer prompts for IP — auto-detects via `hostname -I` with fallback chain (CLI arg → `.env` → auto-detect)
- Detection rules consolidated and refined

---

## [0.5.0] - 2026-04-08

### Added
- Container images published to GHCR (`ghcr.io/matijazezelj/sib-analysis`, `sib-ansible`)
- CI workflow to build and push images on every push to `main` and on version tags
- 35 automated tests for the `analysis/` obfuscator module
- 5 new detection rules: SSH authorized keys modification (T1098.004), shell profile
  modification (T1546.004), at job scheduling (T1053.002), firewall rule tampering
  (T1562.004), network sniffing tool launch (T1040)
- Demo script coverage for all new detection rules (12 MITRE ATT&CK categories)

### Fixed
- GitHub Actions Node.js 20 deprecation warnings (upgraded `actions/checkout` to v6)
- `sigma2sib` field modifier parsing (`Image|endswith` was treated as a single field name)
- Operator precedence bug in Firewall Rules Modified detection rule
- `analysis/` Docker image missing `templates/` directory (caused `TemplateNotFound` crash)
- All semgrep security findings in `analysis/api.py` (NaN injection, SSTI, HTTP transport)

### Changed
- Sigma converter README documents wildcard selector and nested logic limitations
- CI `lint` job added (shellcheck + ruff)

---

## [0.4.0] - 2026-02-10

### Added
- Fleet deployment via Ansible (Dockerized, no local Ansible install needed)
- mTLS support for encrypted fleet communication
- `make backup` / `make restore` for storage volumes and configuration
- AI-powered alert analysis with obfuscation (Anthropic, OpenAI, Ollama)
- 65 detection rules mapped across all 12 MITRE ATT&CK tactics
- Grafana data link integration for one-click alert analysis
- `make doctor` target for diagnosing common issues
- `make demo` with realistic multi-category security event generation

### Fixed
- Fleet dashboard host filter
- mTLS certificate distribution via Ansible
- 30+ Makefile target bugs and documentation issues

---

## [0.3.0] - 2025-12-01

### Added
- Sigma rule converter (`sigma/sigma2sib.py`) with MITRE tag preservation
- Threat intelligence IP blocklist feeds (`threatintel/`)
- Custom Grafana dashboards: Security Overview, Events Explorer, MITRE ATT&CK matrix
- VictoriaLogs + VictoriaMetrics stack (10x less RAM than Loki/Prometheus)
- Remote collector support (Vector/vmagent for vm stack, Alloy for grafana stack)

### Changed
- Default storage stack switched from `grafana` to `vm`
- All sensitive API keys moved to `.env` with Docker Secrets `_FILE` pattern support

---

## [0.2.0] - 2025-10-01

### Added
- Dual storage stack support (`STACK=vm` / `STACK=grafana`)
- Falcosidekick alert routing with webhook and Slack output
- `make test-alert` and `make test-rules` targets
- Onboarding docs: minimal install, FAQ, hardening guide, troubleshooting

---

## [0.1.0] - 2025-08-01

### Added
- Initial release: one-command security monitoring stack
- Falco eBPF syscall detection
- Grafana visualization
- Docker Compose orchestration via Makefile
- CI pipeline with Docker Compose validation
