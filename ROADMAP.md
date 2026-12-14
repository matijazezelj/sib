# Roadmap

This is a living roadmap. Priorities may shift based on feedback and community contributions.

## Recently shipped
- CI pipeline with shellcheck, Python linting, and Docker Compose validation
- Onboarding docs: minimal install, FAQ, hardening guide, troubleshooting
- 61 custom detection rules (plus optional cloud and web server packs) mapped across all 12 MITRE ATT&CK tactics
- Fleet deployment via Ansible (Dockerized, no local install needed)
- AI-powered alert analysis with obfuscation (Anthropic, OpenAI, Ollama)
- mTLS support for encrypted fleet communication
- Built-in backup/restore for storage volumes and config
- Container images published to GHCR (`ghcr.io/matijazezelj/sib-analysis`, `sib-ansible`)
- Upgrade notes and CHANGELOG
- Rule packs for cloud and web server environments
- Grafana alert rules (Falco liveness, pipeline health, spikes, resources) with Slack, webhook and Telegram notifications
- Authenticated multi-host Falco sensors; Falcosidekick webhook and Telegram outputs
- Claude alert analysis starting on Haiku 5.5, escalating failed answers
- Kubernetes support via [sib-k8s](https://github.com/matijazezelj/sib-k8s) (Helm chart, EKS/GKE/AKS/webhook)
- Coding agent monitoring with HIB, with a Falco rule pack, HIB event alerts, a dashboard and an isolated end-to-end test
- Asset context from [AIB](docs/aib-integration.md) in AI alert analysis (metadata, blast radius, audit findings)
- SELinux-enforcing hosts with Podman or Docker
- Safer backup, restore, upgrades and threat intel refreshes, with isolated delivery and recovery tests (v0.10.4)
- Direct alert query checks and safer fleet updates, with isolated heartbeat outage tests and a disposable VM test of fleet deployment, rule updates and upgrades (v0.11.0)

## Next
Production checks still pending
- Verify production alert delivery and recovery
- Schedule `make check-alert-queries` with a job monitor after deployment
- Verify the external heartbeat with a separate monitor during real outages and recovery

## 3–6 months
- Dashboards for compliance views (e.g., CIS focus)
- Alert enrichment in stored alerts (GeoIP, asset tags)
- Lightweight installer script for fresh hosts

## 6–12 months
- Multi-tenant mode for MSP or shared environments
- Built-in alert correlation rules
- Pluggable rule marketplace
- Expanded integrations (SOAR/webhooks)

## How you can help
- Testing on different distros/kernel versions
- Writing or tuning detection rules
- Creating dashboards and docs
- Reporting bugs and UX issues
