# ==========================================
# SIEM in a Box (SIB) - Main Makefile
# ==========================================
# Usage: make <target>
# Run 'make help' for available commands
# ==========================================

# Colors for output
GREEN := \033[32m
YELLOW := \033[33m
RED := \033[31m
CYAN := \033[36m
RESET := \033[0m
BOLD := \033[1m

# Docker compose command - include root .env file for all stacks
DOCKER_COMPOSE := docker compose --env-file $(CURDIR)/.env

# Grafana's host port, from .env (GRAFANA_PORT), for the links and health
# checks printed here. GRAFANA_PORT=... on the command line or in the
# environment wins.
GRAFANA_PORT ?= $(or $(shell sed -n 's/^GRAFANA_PORT=//p' $(CURDIR)/.env 2>/dev/null | tail -1 | tr -d '"'),3000)

# Default target
.DEFAULT_GOAL := help

help: ## Show this help message
	@echo ""
	@echo "$(BOLD)🛡️  SIEM in a Box (SIB)$(RESET)"
	@echo ""
	@echo "$(CYAN)Usage:$(RESET)"
	@echo "  make $(GREEN)<target>$(RESET)"
	@echo ""
	@echo "$(CYAN)Installation:$(RESET)"
	@grep -E '^(install|install-detection|install-alerting|install-storage-grafana|install-storage-vm|install-grafana|install-analysis|refresh-alerts):.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "$(CYAN)Management:$(RESET)"
	@grep -E '^(start|stop|restart|status|uninstall):.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "$(CYAN)Health & Logs:$(RESET)"
	@grep -E '^(health|doctor|logs|logs-falco|logs-sidekick|logs-storage|logs-grafana|logs-analysis):.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "$(CYAN)Testing & Demo:$(RESET)"
	@grep -E '^(test-alert|demo|demo-quick|test-rules):.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "$(CYAN)Threat Intel & Sigma:$(RESET)"
	@grep -E '^(update-threatintel|convert-sigma):.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "$(CYAN)Utilities:$(RESET)"
	@grep -E '^(open|info|ps|clean|check-ports|validate|backup|restore):.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "$(CYAN)Remote Collectors:$(RESET)"
	@grep -E '^(enable-remote|deploy-collector):.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "$(CYAN)Fleet Management (Ansible):$(RESET)"
	@grep -E '^(fleet-build|deploy-fleet|update-rules|fleet-certs|fleet-health|fleet-docker-check|remove-fleet|fleet-ping|fleet-shell):.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "$(CYAN)mTLS Certificates:$(RESET)"
	@grep -E '^(generate-certs|generate-client-cert|generate-fleet-certs|verify-certs|rotate-certs|test-mtls|test-alert-mtls):.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "$(CYAN)Stack-specific commands:$(RESET)"
	@echo "  Commands follow the pattern: $(GREEN)<action>-<stack>$(RESET)"
	@echo "  Example: make install-detection, make stop-alerting, make logs-storage"
	@echo ""

# ==================== Network ====================

network: ## Create shared Docker network
	@docker info >/dev/null 2>&1 || (echo "$(RED)✗ Docker is not running. Please start Docker first.$(RESET)" && exit 1)
	@docker network inspect sib-network >/dev/null 2>&1 || \
		(docker network create sib-network && echo "$(GREEN)✓ Created sib-network$(RESET)")

# ==================== Installation ====================

install: network ## Install all security stacks
	@if [ ! -f .env ]; then \
		echo "$(YELLOW)! No .env file found. Creating from .env.example...$(RESET)"; \
		cp .env.example .env; \
	fi
	@# Anchor to the assignment: an unanchored CHANGE_ME match also hits comment
	@# lines, which silently rotated the admin password on every install.
	@if grep -q "^GRAFANA_ADMIN_PASSWORD=\(CHANGE_ME\)\?$$" .env 2>/dev/null; then \
		GRAFANA_PASS=$$(openssl rand -base64 16 | tr -d '/+='); \
		if [ "$$(uname)" = "Darwin" ]; then \
			sed -i '' "s/GRAFANA_ADMIN_PASSWORD=.*/GRAFANA_ADMIN_PASSWORD=$$GRAFANA_PASS/" .env; \
		else \
			sed -i "s/GRAFANA_ADMIN_PASSWORD=.*/GRAFANA_ADMIN_PASSWORD=$$GRAFANA_PASS/" .env; \
		fi; \
		echo ""; \
		echo "$(GREEN)🔐 Generated Grafana admin password$(RESET)"; \
		echo "$(BOLD)   Password: $$GRAFANA_PASS$(RESET)"; \
		echo "$(YELLOW)   (saved in .env file)$(RESET)"; \
		echo ""; \
	fi
	@# Install based on STACK selection (grafana or vm)
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		echo "$(CYAN)📦 Installing VictoriaMetrics Stack...$(RESET)"; \
		$(MAKE) --no-print-directory install-storage-vm; \
	else \
		echo "$(CYAN)📦 Installing Grafana Stack...$(RESET)"; \
		$(MAKE) --no-print-directory install-storage-grafana; \
	fi
	@$(MAKE) --no-print-directory install-grafana
	@$(MAKE) --no-print-directory install-alerting
	@$(MAKE) --no-print-directory install-detection
	@echo ""
	@echo "$(GREEN)$(BOLD)✓ SIB installation complete!$(RESET)"
	@echo ""
	@./scripts/first-alert-test.sh || true
	@echo ""
	@echo "$(CYAN)Access points:$(RESET)"
	@echo "  $(BOLD)Grafana:$(RESET)           $(YELLOW)http://localhost:$(GRAFANA_PORT)$(RESET)"
	@echo "  $(BOLD)Falcosidekick:$(RESET)     $(YELLOW)http://localhost:2801$(RESET)"
	@echo ""
	@echo "$(CYAN)Next steps:$(RESET)"
	@echo "  $(GREEN)make demo$(RESET)        Run full security demo"
	@echo "  $(GREEN)make open$(RESET)        Open Grafana in browser"
	@echo "  $(GREEN)make health$(RESET)      Verify all services are healthy"
	@echo "  $(GREEN)make info$(RESET)        Show all endpoints and ports"
	@echo ""

install-detection: network ## Install Falco detection stack
	@echo "$(CYAN)🔍 Installing Falco Detection Stack...$(RESET)"
	@# Generate Falco config from template with mTLS settings
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if [ "$${MTLS_ENABLED:-false}" = "true" ]; then \
		echo "$(CYAN)  mTLS enabled - using HTTPS to Falcosidekick$(RESET)"; \
		MTLS_ENABLED=true ./scripts/generate-falco-config.sh; \
	else \
		./scripts/generate-falco-config.sh; \
	fi
	@cd detection && $(DOCKER_COMPOSE) up -d
	@# falco.yaml is a bind mount; same reload caveat as Falcosidekick above.
	@cd detection && $(DOCKER_COMPOSE) restart falco >/dev/null 2>&1 || true
	@echo "$(GREEN)✓ Detection stack installed$(RESET)"

install-alerting: network ## Install Falcosidekick alerting stack
	@echo "$(CYAN)🔔 Installing Alerting Stack...$(RESET)"
	@# Generate Falcosidekick config with mTLS settings if enabled
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if [ "$${MTLS_ENABLED:-false}" = "true" ]; then \
		echo "$(CYAN)  mTLS enabled - configuring TLS for Falcosidekick$(RESET)"; \
	fi; \
	STACK=$${STACK:-vm} MTLS_ENABLED=$${MTLS_ENABLED:-false} ./scripts/generate-sidekick-config.sh
	@cd alerting && $(DOCKER_COMPOSE) up -d
	@# config.yaml is a bind mount, so 'up -d' does not notice content changes.
	@# Falcosidekick reads it once at startup — restart or new outputs never load.
	@cd alerting && $(DOCKER_COMPOSE) restart sidekick >/dev/null 2>&1 || true
	@# An unreadable config makes Falcosidekick fall back to defaults (plain HTTP,
	@# no mTLS, no outputs) without exiting. Treat that as a failed install.
	@sleep 2; if docker logs --since 10s sib-sidekick 2>&1 | grep -q "Error when reading config file"; then \
		echo "$(RED)✗ Falcosidekick could not read alerting/config/config.yaml and is running without it$(RESET)"; \
		echo "$(YELLOW)  (no mTLS, no outputs). Check its group matches SIDECAR_CONFIG_GID in .env.$(RESET)"; \
		docker logs --since 10s sib-sidekick 2>&1 | grep "Error when reading config file" | tail -1; \
		exit 1; \
	fi
	@echo "$(GREEN)✓ Alerting stack installed$(RESET)"

install-storage-grafana: network ## Install Loki + Prometheus storage stack (Grafana ecosystem)
	@echo "$(CYAN)💾 Installing Grafana Storage Stack (Loki + Prometheus)...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; STACK=grafana ./scripts/generate-scrape-config.sh
	@cd storage && $(DOCKER_COMPOSE) -f compose-grafana.yaml up -d
	@# The scrape config is bind-mounted: restart so a changed one is loaded.
	@docker restart sib-prometheus >/dev/null
	@echo "$(GREEN)✓ Grafana storage stack installed$(RESET)"

install-storage-vm: network ## Install VictoriaLogs + VictoriaMetrics + node_exporter (VM ecosystem)
	@echo "$(CYAN)💾 Installing VictoriaMetrics Storage Stack (VictoriaLogs + VictoriaMetrics + node_exporter)...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; STACK=vm ./scripts/generate-scrape-config.sh
	@cd storage && $(DOCKER_COMPOSE) -f compose-vm.yaml up -d
	@# The scrape config is bind-mounted: restart so a changed one is loaded.
	@docker restart sib-victoriametrics >/dev/null
	@echo "$(GREEN)✓ VictoriaMetrics storage stack installed$(RESET)"

install-grafana: network ## Install Grafana dashboard
	@echo "$(CYAN)📊 Installing Grafana...$(RESET)"
	@# Write all provisioning first, then recreate the container so it starts with
	@# the current .env (alert webhook URLs are read from its environment).
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		cp grafana/provisioning/datasources/templates/datasources-vm.yml grafana/provisioning/datasources/datasources.yml; \
		cp grafana/provisioning/dashboards/templates/dashboards-vm.yml grafana/provisioning/dashboards/dashboards.yml; \
		[ -f grafana/provisioning/dashboards/victorialogs/events-explorer-victorialogs.json ] || \
			cp grafana/provisioning/dashboards/templates/events-explorer-victorialogs.json grafana/provisioning/dashboards/victorialogs/events-explorer-victorialogs.json; \
		echo "$(GREEN)✓ Datasources: VictoriaLogs + VictoriaMetrics$(RESET)"; \
		echo "$(GREEN)✓ Dashboards: VictoriaLogs set$(RESET)"; \
	else \
		cp grafana/provisioning/datasources/templates/datasources-grafana.yml grafana/provisioning/datasources/datasources.yml; \
		cp grafana/provisioning/dashboards/templates/dashboards-grafana.yml grafana/provisioning/dashboards/dashboards.yml; \
		[ -f grafana/provisioning/dashboards/loki/events-explorer.json ] || \
			cp grafana/provisioning/dashboards/templates/events-explorer-loki.json grafana/provisioning/dashboards/loki/events-explorer.json; \
		echo "$(GREEN)✓ Datasources: Loki + Prometheus$(RESET)"; \
		echo "$(GREEN)✓ Dashboards: Loki set$(RESET)"; \
	fi; \
	./scripts/generate-grafana-alerting.sh || exit 1; \
	echo "$(GREEN)✓ Alert rules: SIB folder (pipeline, detection, resources)$(RESET)"; \
	if [ -n "$${GRAFANA_ALERT_WEBHOOK_URL:-}$${GRAFANA_ALERT_TELEGRAM_BOT_TOKEN:-}" ]; then \
		via=""; [ -n "$${GRAFANA_ALERT_WEBHOOK_URL:-}" ] && via="$${GRAFANA_ALERT_WEBHOOK_TYPE:-slack}"; \
		[ -n "$${GRAFANA_ALERT_TELEGRAM_BOT_TOKEN:-}" ] && via="$${via:+$$via + }telegram"; \
		echo "$(GREEN)✓ Alert notifications: contact point sib-alerts ($$via)$(RESET)"; \
	else \
		echo "$(YELLOW)! Alert notifications off: set GRAFANA_ALERT_WEBHOOK_URL or GRAFANA_ALERT_TELEGRAM_* in .env$(RESET)"; \
	fi; \
	if [ -n "$${GRAFANA_HEARTBEAT_URL:-}" ]; then \
		echo "$(GREEN)✓ Heartbeat: pinging GRAFANA_HEARTBEAT_URL every 5 minutes$(RESET)"; \
	fi
	@cd grafana && $(DOCKER_COMPOSE) up -d --force-recreate
	@echo "$(GREEN)✓ Grafana installed$(RESET)"

refresh-alerts: ## Regenerate Grafana alerting (expected Falco hosts from the inventory) and reload it
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	./scripts/generate-grafana-alerting.sh || exit 1; \
	echo "$(GREEN)✓ Alerting regenerated: $$(sed -n 's/^# Expected Falco sensors: //p' grafana/provisioning/alerting/falco-liveness.yml 2>/dev/null || echo 'no expected Falco hosts')$(RESET)"; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx sib-grafana; then \
		auth=$$(printf 'admin:%s' "$${GRAFANA_ADMIN_PASSWORD:-admin}" | base64 | tr -d '\n'); \
		if docker exec sib-grafana wget -q -O /dev/null --header "Authorization: Basic $$auth" --post-data '' \
			http://127.0.0.1:3000/api/admin/provisioning/alerting/reload; then \
			echo "$(GREEN)✓ Grafana reloaded alerting provisioning$(RESET)"; \
		else \
			echo "$(RED)✗ Grafana reload failed; run make install-grafana$(RESET)"; exit 1; \
		fi; \
	else \
		echo "$(YELLOW)! Grafana not running; changes apply on the next make install-grafana$(RESET)"; \
	fi

install-analysis: network ## Install AI Analysis API service
	@echo "$(CYAN)🤖 Installing AI Analysis API...$(RESET)"
	@# Generate an API token if unset — the API triggers billed LLM calls
	@if [ ! -f .env ]; then cp .env.example .env; fi
	@# With ANALYSIS_API_TOKEN_FILE set, the API reads the token from that file instead
	@if grep -q "^ANALYSIS_API_TOKEN_FILE=." .env 2>/dev/null; then :; \
	elif ! grep -q "^ANALYSIS_API_TOKEN=" .env 2>/dev/null; then \
		echo "ANALYSIS_API_TOKEN=CHANGE_ME" >> .env; \
	fi
	@if ! grep -q "^ANALYSIS_API_TOKEN_FILE=." .env 2>/dev/null && \
	    grep -q "^ANALYSIS_API_TOKEN=\(CHANGE_ME\)\?$$" .env 2>/dev/null; then \
		TOKEN=$$(openssl rand -hex 24); \
		if [ "$$(uname)" = "Darwin" ]; then \
			sed -i '' "s|^ANALYSIS_API_TOKEN=.*|ANALYSIS_API_TOKEN=$$TOKEN|" .env; \
		else \
			sed -i "s|^ANALYSIS_API_TOKEN=.*|ANALYSIS_API_TOKEN=$$TOKEN|" .env; \
		fi; \
		echo "$(GREEN)🔐 Generated Analysis API token (saved in .env)$(RESET)"; \
	fi
	@# Auto-detect server IP (override with ANALYSIS_HOST= or in .env)
	@if [ -n "$(ANALYSIS_HOST)" ]; then \
		host="$(ANALYSIS_HOST)"; \
	else \
		set -a; . ./.env 2>/dev/null || true; set +a; \
		if [ -n "$$ANALYSIS_HOST" ]; then \
			host="$$ANALYSIS_HOST"; \
		else \
			host=$$(hostname -I 2>/dev/null | awk '{print $$1}'); \
			host=$${host:-$$(hostname 2>/dev/null || echo "localhost")}; \
		fi; \
	fi; \
	echo "  Analysis API host: $$host (override with ANALYSIS_HOST in .env)"; \
	set -a; . ./.env 2>/dev/null || true; set +a; \
	if [ -n "$$ANALYSIS_API_TOKEN_FILE" ]; then \
		tf="secrets/$${ANALYSIS_API_TOKEN_FILE#/app/secrets/}"; \
		if [ -r "$$tf" ]; then \
			ANALYSIS_API_TOKEN=$$(tr -d '[:space:]' < "$$tf"); \
		else \
			echo "$(YELLOW)⚠ ANALYSIS_API_TOKEN_FILE is set but $$tf can't be read: dashboard links will have no token$(RESET)"; \
			ANALYSIS_API_TOKEN=; \
		fi; \
	fi; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		echo "$(CYAN)Using VictoriaLogs Events Explorer dashboard...$(RESET)"; \
		sed -e "s|ANALYSIS_HOST|$$host|g" -e "s|ANALYSIS_PORT|$${ANALYSIS_PORT:-5000}|g" -e "s|ANALYSIS_TOKEN|$$ANALYSIS_API_TOKEN|g" analysis/events-explorer-ai-victorialogs.json > grafana/provisioning/dashboards/victorialogs/events-explorer-victorialogs.json; \
	else \
		echo "$(CYAN)Using Loki Events Explorer dashboard...$(RESET)"; \
		sed -e "s|ANALYSIS_HOST|$$host|g" -e "s|ANALYSIS_PORT|$${ANALYSIS_PORT:-5000}|g" -e "s|ANALYSIS_TOKEN|$$ANALYSIS_API_TOKEN|g" analysis/events-explorer-ai.json > grafana/provisioning/dashboards/loki/events-explorer.json; \
	fi; \
	cd analysis && $(DOCKER_COMPOSE) up -d --build
	@echo "$(GREEN)✓ AI Analysis API installed$(RESET)"
	@if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-grafana; then \
		echo "$(CYAN)Restarting Grafana to load new dashboard...$(RESET)"; \
		docker restart sib-grafana >/dev/null; \
		echo "$(GREEN)✓ Grafana restarted$(RESET)"; \
	fi
	@echo ""
	@echo "$(CYAN)AI Analysis is now available:$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	echo "  • API: $(YELLOW)http://localhost:$${ANALYSIS_PORT:-5000}$(RESET)"
	@echo "  • Dashboard: $(YELLOW)Events Explorer$(RESET) now has AI analysis links"

# ==================== Start ====================

start: ## Start all stacks based on STACK setting
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		$(MAKE) --no-print-directory start-storage-vm; \
	else \
		$(MAKE) --no-print-directory start-storage-grafana; \
	fi
	@$(MAKE) --no-print-directory start-grafana
	@$(MAKE) --no-print-directory start-alerting
	@$(MAKE) --no-print-directory start-detection
	@echo "$(GREEN)✓ All stacks started$(RESET)"

start-detection: ## Start Falco detection stack
	@cd detection && $(DOCKER_COMPOSE) start

start-alerting: ## Start alerting stack
	@cd alerting && $(DOCKER_COMPOSE) start

start-storage-grafana: ## Start Grafana storage stack (Loki + Prometheus)
	@cd storage && $(DOCKER_COMPOSE) -f compose-grafana.yaml start

start-storage-vm: ## Start VM storage stack (VictoriaLogs + VictoriaMetrics)
	@cd storage && $(DOCKER_COMPOSE) -f compose-vm.yaml start

start-grafana: ## Start Grafana
	@cd grafana && $(DOCKER_COMPOSE) start

start-analysis: ## Start AI Analysis API
	@cd analysis && $(DOCKER_COMPOSE) start

# ==================== Stop ====================

stop: ## Stop all stacks based on STACK setting
	@$(MAKE) --no-print-directory stop-detection
	@$(MAKE) --no-print-directory stop-alerting
	@$(MAKE) --no-print-directory stop-grafana
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		$(MAKE) --no-print-directory stop-storage-vm; \
	else \
		$(MAKE) --no-print-directory stop-storage-grafana; \
	fi
	@echo "$(GREEN)✓ All stacks stopped$(RESET)"

stop-detection: ## Stop Falco detection stack
	@cd detection && $(DOCKER_COMPOSE) stop

stop-alerting: ## Stop alerting stack
	@cd alerting && $(DOCKER_COMPOSE) stop

stop-storage-grafana: ## Stop Grafana storage stack
	@cd storage && $(DOCKER_COMPOSE) -f compose-grafana.yaml stop

stop-storage-vm: ## Stop VM storage stack
	@cd storage && $(DOCKER_COMPOSE) -f compose-vm.yaml stop

stop-grafana: ## Stop Grafana
	@cd grafana && $(DOCKER_COMPOSE) stop

stop-analysis: ## Stop AI Analysis API
	@cd analysis && $(DOCKER_COMPOSE) stop

# ==================== Restart ====================

restart: ## Restart all stacks based on STACK setting
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		$(MAKE) --no-print-directory restart-storage-vm; \
	else \
		$(MAKE) --no-print-directory restart-storage-grafana; \
	fi
	@$(MAKE) --no-print-directory restart-grafana
	@$(MAKE) --no-print-directory restart-alerting
	@$(MAKE) --no-print-directory restart-detection
	@echo "$(GREEN)✓ All stacks restarted$(RESET)"

restart-detection: ## Restart Falco detection stack
	@cd detection && $(DOCKER_COMPOSE) restart

restart-alerting: ## Restart alerting stack
	@cd alerting && $(DOCKER_COMPOSE) restart

restart-storage-grafana: ## Restart Grafana storage stack
	@cd storage && $(DOCKER_COMPOSE) -f compose-grafana.yaml restart

restart-storage-vm: ## Restart VM storage stack
	@cd storage && $(DOCKER_COMPOSE) -f compose-vm.yaml restart

restart-grafana: ## Restart Grafana
	@cd grafana && $(DOCKER_COMPOSE) restart

restart-analysis: ## Restart AI Analysis API
	@cd analysis && $(DOCKER_COMPOSE) restart

# ==================== Uninstall ====================

uninstall: ## Remove all stacks and volumes (with confirmation)
	@echo "$(RED)$(BOLD)⚠️  WARNING: This will delete ALL security data!$(RESET)"
	@echo ""
	@read -p "Are you sure you want to uninstall? [y/N] " confirm && [ "$$confirm" = "y" ] || [ "$$confirm" = "Y" ] || (echo "Cancelled." && exit 1)
	@$(MAKE) --no-print-directory uninstall-detection
	@$(MAKE) --no-print-directory uninstall-alerting
	@$(MAKE) --no-print-directory uninstall-grafana
	@$(MAKE) --no-print-directory uninstall-storage
	@$(MAKE) --no-print-directory uninstall-collectors
	@$(MAKE) --no-print-directory uninstall-analysis
	@docker network rm sib-network 2>/dev/null || true
	@echo "$(GREEN)✓ All stacks removed$(RESET)"

uninstall-detection: ## Remove detection stack and volumes
	@echo "$(YELLOW)Removing detection stack...$(RESET)"
	@cd detection && $(DOCKER_COMPOSE) down -v
	@echo "$(GREEN)✓ Detection stack removed$(RESET)"

uninstall-alerting: ## Remove alerting stack and volumes
	@echo "$(YELLOW)Removing alerting stack...$(RESET)"
	@cd alerting && $(DOCKER_COMPOSE) down -v
	@echo "$(GREEN)✓ Alerting stack removed$(RESET)"

uninstall-storage: ## Remove storage stack and volumes
	@echo "$(YELLOW)Removing storage stack...$(RESET)"
	@# Read STACK from .env to decide which compose file to remove
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	cd storage; \
	if [ "$$STACK" = "vm" ]; then \
		$(DOCKER_COMPOSE) -f compose-vm.yaml down -v; \
	else \
		$(DOCKER_COMPOSE) -f compose-grafana.yaml down -v; \
	fi
	@echo "$(GREEN)✓ Storage stack removed$(RESET)"

uninstall-grafana: ## Remove Grafana and volumes
	@echo "$(YELLOW)Removing Grafana...$(RESET)"
	@cd grafana && $(DOCKER_COMPOSE) down -v
	@echo "$(GREEN)✓ Grafana removed$(RESET)"

uninstall-analysis: ## Remove AI Analysis API and volumes
	@echo "$(YELLOW)Removing AI Analysis API...$(RESET)"
	@cd analysis && $(DOCKER_COMPOSE) down -v
	@echo "$(GREEN)✓ AI Analysis API removed$(RESET)"

uninstall-collectors: ## Remove collectors and volumes
	@echo "$(YELLOW)Removing collectors...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "grafana" ]; then \
		cd collectors && $(DOCKER_COMPOSE) -f compose-grafana.yaml down -v 2>/dev/null || true; \
	else \
		cd collectors && $(DOCKER_COMPOSE) -f compose-vm.yaml down -v 2>/dev/null || true; \
	fi
	@echo "$(GREEN)✓ Collectors removed$(RESET)"

# ==================== Status ====================

status: ## Show status of all stacks with health indicators
	@echo ""
	@echo "$(BOLD)🛡️  SIB Stack Status$(RESET)"
	@echo ""
	@printf "  %-22s %-12s %s\n" "SERVICE" "STATUS" "HEALTH"
	@echo "  ────────────────────────────────────────────────────"
	@if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-falco; then \
		health=$$(docker inspect sib-falco --format '{{.State.Health.Status}}' 2>/dev/null || echo "no-healthcheck"); \
		if [ "$$health" = "healthy" ]; then \
			printf "  %-22s $(GREEN)%-12s$(RESET) $(GREEN)✓ healthy$(RESET)\n" "Falco" "running"; \
		else \
			printf "  %-22s $(GREEN)%-12s$(RESET) $(YELLOW)? $$health$(RESET)\n" "Falco" "running"; \
		fi; \
	else \
		printf "  %-22s $(RED)%-12s$(RESET)\n" "Falco" "stopped"; \
	fi
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-sidekick; then \
		if [ "$${MTLS_ENABLED:-false}" = "true" ]; then \
			health=$$(curl -sf -o /dev/null --cacert certs/ca/ca.crt --cert certs/clients/local.crt --key certs/clients/local.key https://localhost:2801/healthz 2>/dev/null && echo "$(GREEN)✓ healthy (mTLS)$(RESET)" || echo "$(YELLOW)? starting$(RESET)"); \
		else \
			health=$$(curl -sf -o /dev/null http://localhost:2801/healthz 2>/dev/null && echo "$(GREEN)✓ healthy$(RESET)" || echo "$(YELLOW)? starting$(RESET)"); \
		fi; \
		printf "  %-22s $(GREEN)%-12s$(RESET) %b\n" "Falcosidekick" "running" "$$health"; \
	else \
		printf "  %-22s $(RED)%-12s$(RESET)\n" "Falcosidekick" "stopped"; \
	fi
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-loki; then \
		health=$$(curl -sf -o /dev/null http://localhost:3100/ready 2>/dev/null && echo "$(GREEN)✓ healthy$(RESET)" || echo "$(YELLOW)? starting$(RESET)"); \
		printf "  %-22s $(GREEN)%-12s$(RESET) %b\n" "Loki" "running" "$$health"; \
	elif [ "$${STACK:-vm}" = "vm" ]; then \
		printf "  %-22s $(CYAN)%-12s$(RESET) %s\n" "Loki" "n/a" "(STACK=vm)"; \
	else \
		printf "  %-22s $(RED)%-12s$(RESET)\n" "Loki" "stopped"; \
	fi
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-victorialogs; then \
		health=$$(curl -sf -o /dev/null http://localhost:$${VICTORIALOGS_PORT:-9428}/health 2>/dev/null && echo "$(GREEN)✓ healthy$(RESET)" || echo "$(YELLOW)? starting$(RESET)"); \
		printf "  %-22s $(GREEN)%-12s$(RESET) %b\n" "VictoriaLogs" "running" "$$health"; \
	elif [ "$${STACK:-vm}" = "vm" ]; then \
		printf "  %-22s $(RED)%-12s$(RESET)\n" "VictoriaLogs" "stopped"; \
	else \
		printf "  %-22s $(CYAN)%-12s$(RESET) %s\n" "VictoriaLogs" "n/a" "(STACK=grafana)"; \
	fi
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-prometheus; then \
		health=$$(curl -sf -o /dev/null http://localhost:9090/-/ready 2>/dev/null && echo "$(GREEN)✓ healthy$(RESET)" || echo "$(YELLOW)? starting$(RESET)"); \
		printf "  %-22s $(GREEN)%-12s$(RESET) %b\n" "Prometheus" "running" "$$health"; \
	elif [ "$${STACK:-vm}" = "vm" ]; then \
		printf "  %-22s $(CYAN)%-12s$(RESET) %s\n" "Prometheus" "n/a" "(STACK=vm)"; \
	else \
		printf "  %-22s $(RED)%-12s$(RESET)\n" "Prometheus" "stopped"; \
	fi
	@if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-grafana; then \
		health=$$(curl -sf -o /dev/null http://localhost:$(GRAFANA_PORT)/api/health 2>/dev/null && echo "$(GREEN)✓ healthy$(RESET)" || echo "$(YELLOW)? starting$(RESET)"); \
		printf "  %-22s $(GREEN)%-12s$(RESET) %b\n" "Grafana" "running" "$$health"; \
	else \
		printf "  %-22s $(RED)%-12s$(RESET)\n" "Grafana" "stopped"; \
	fi
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-analysis; then \
		health=$$(curl -sf -o /dev/null http://localhost:$${ANALYSIS_PORT:-5000}/health 2>/dev/null && echo "$(GREEN)✓ healthy$(RESET)" || echo "$(YELLOW)? starting$(RESET)"); \
		printf "  %-22s $(GREEN)%-12s$(RESET) %b\n" "AI Analysis" "running" "$$health"; \
	else \
		printf "  %-22s $(CYAN)%-12s$(RESET) %s\n" "AI Analysis" "not installed" "(optional)"; \
	fi
	@echo ""

# ==================== Health ====================

health: ## Quick health check of all services
	@echo ""
	@echo "$(BOLD)🏥 SIB Health Check$(RESET)"
	@echo ""
	@echo "$(CYAN)Detection:$(RESET)"
	@docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-falco && echo "  $(GREEN)✓$(RESET) Falco is running" || echo "  $(RED)✗$(RESET) Falco is not running"
	@echo ""
	@echo "$(CYAN)Alerting:$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if [ "$${MTLS_ENABLED:-false}" = "true" ]; then \
		curl -sf --cacert certs/ca/ca.crt --cert certs/clients/local.crt --key certs/clients/local.key https://localhost:2801/healthz >/dev/null 2>&1 && \
			echo "  $(GREEN)✓$(RESET) Falcosidekick is healthy (mTLS)" || echo "  $(RED)✗$(RESET) Falcosidekick is not responding"; \
	else \
		curl -sf http://localhost:2801/healthz >/dev/null 2>&1 && \
			echo "  $(GREEN)✓$(RESET) Falcosidekick is healthy" || echo "  $(RED)✗$(RESET) Falcosidekick is not responding"; \
	fi
	@echo ""
	@echo "$(CYAN)Storage:$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		curl -sf http://localhost:9428/health >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) VictoriaLogs is healthy" || echo "  $(RED)✗$(RESET) VictoriaLogs is not responding"; \
		curl -sf http://localhost:8428/health >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) VictoriaMetrics is healthy" || echo "  $(RED)✗$(RESET) VictoriaMetrics is not responding"; \
		docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-node-exporter && echo "  $(GREEN)✓$(RESET) node_exporter is running" || echo "  $(RED)✗$(RESET) node_exporter is not running"; \
	else \
		curl -sf http://localhost:3100/ready >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) Loki is healthy" || echo "  $(RED)✗$(RESET) Loki is not responding"; \
		curl -sf http://localhost:9090/-/ready >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) Prometheus is healthy" || echo "  $(RED)✗$(RESET) Prometheus is not responding"; \
	fi
	@echo ""
	@echo "$(CYAN)Visualization:$(RESET)"
	@curl -sf http://localhost:$(GRAFANA_PORT)/api/health >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) Grafana is healthy" || echo "  $(RED)✗$(RESET) Grafana is not responding"
	@echo ""
	@echo "$(CYAN)AI Analysis (optional):$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-analysis; then \
		curl -sf http://localhost:$${ANALYSIS_PORT:-5000}/health >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) Analysis API is healthy" || echo "  $(RED)✗$(RESET) Analysis API is not responding"; \
	else \
		echo "  $(CYAN)-$(RESET) Not installed (run 'make install-analysis')"; \
	fi
	@echo ""

doctor: ## Diagnose common issues
	@echo ""
	@echo "$(BOLD)🩺 SIB Doctor$(RESET)"
	@echo ""
	@echo "$(CYAN)Checking Docker...$(RESET)"
	@docker info >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) Docker is running" || echo "  $(RED)✗$(RESET) Docker is not running"
	@docker compose version >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) Docker Compose is available" || echo "  $(RED)✗$(RESET) Docker Compose not found"
	@echo ""
	@echo "$(CYAN)Checking configuration...$(RESET)"
	@test -f .env && echo "  $(GREEN)✓$(RESET) .env file exists" || echo "  $(YELLOW)!$(RESET) .env file missing (copy from .env.example)"
	@if [ -f .env ]; then \
		grep -q "^GRAFANA_ADMIN_PASSWORD=\(CHANGE_ME\)\?$$" .env && echo "  $(YELLOW)!$(RESET) Default password in use - please change" || echo "  $(GREEN)✓$(RESET) Password has been changed"; \
		! grep -q "^ANALYSIS_API_TOKEN_FILE=." .env && grep -q "^ANALYSIS_API_TOKEN=\(CHANGE_ME\)\?$$" .env && echo "  $(YELLOW)!$(RESET) Analysis API token not set - API is unauthenticated" || echo "  $(GREEN)✓$(RESET) Analysis API token is set"; \
	fi
	@echo ""
	@echo "$(CYAN)Checking network...$(RESET)"
	@docker network inspect sib-network >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) sib-network exists" || echo "  $(YELLOW)!$(RESET) sib-network not created (run 'make network')"
	@echo ""
	@echo "$(CYAN)Checking privileged mode (required for Falco)...$(RESET)"
	@docker run --rm --privileged alpine echo "ok" >/dev/null 2>&1 && echo "  $(GREEN)✓$(RESET) Privileged containers supported" || echo "  $(RED)✗$(RESET) Privileged containers not supported"
	@echo ""
	@echo "$(CYAN)Checking ports...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		PORTS="2801 3000 9428 8428"; \
	else \
		PORTS="2801 3000 3100 9090"; \
	fi; \
	for port in $$PORTS; do \
		if lsof -Pi :$$port -sTCP:LISTEN -t >/dev/null 2>&1; then \
			echo "  $(GREEN)✓$(RESET) Port $$port is in use (expected if SIB is running)"; \
		else \
			echo "  $(GREEN)✓$(RESET) Port $$port is available"; \
		fi; \
	done
	@echo ""

# ==================== Logs ====================

logs: ## Tail logs from all stacks
	@echo "$(CYAN)Tailing all stack logs (Ctrl+C to stop)...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		docker compose -f detection/compose.yaml -f alerting/compose.yaml -f storage/compose-vm.yaml -f grafana/compose.yaml logs -f; \
	else \
		docker compose -f detection/compose.yaml -f alerting/compose.yaml -f storage/compose-grafana.yaml -f grafana/compose.yaml logs -f; \
	fi

logs-falco: ## Tail Falco logs
	@cd detection && $(DOCKER_COMPOSE) logs -f

logs-sidekick: ## Tail Falcosidekick logs
	@cd alerting && $(DOCKER_COMPOSE) logs -f sidekick

logs-storage: ## Tail storage stack logs based on STACK setting
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		cd storage && $(DOCKER_COMPOSE) -f compose-vm.yaml logs -f; \
	else \
		cd storage && $(DOCKER_COMPOSE) -f compose-grafana.yaml logs -f; \
	fi

logs-grafana: ## Tail Grafana logs
	@cd grafana && $(DOCKER_COMPOSE) logs -f

logs-analysis: ## Tail AI Analysis API logs
	@cd analysis && $(DOCKER_COMPOSE) logs -f

# ==================== Shell Access ====================

shell-falco: ## Open shell in Falco container
	@docker exec -it sib-falco /bin/sh

shell-grafana: ## Open shell in Grafana container
	@docker exec -it sib-grafana /bin/bash

shell-storage: ## Open shell in storage container (VictoriaLogs or Loki)
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "grafana" ]; then \
		docker exec -it sib-loki /bin/sh; \
	else \
		docker exec -it sib-victorialogs /bin/sh; \
	fi

shell-analysis: ## Open shell in Analysis container
	@docker exec -it sib-analysis /bin/bash

# ==================== Testing ====================

test-alert: ## Generate a test security alert
	@echo ""
	@echo "$(BOLD)🧪 Generating Test Alert$(RESET)"
	@echo ""
	@echo "$(CYAN)Sending test event to Falcosidekick...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if [ "$${MTLS_ENABLED:-false}" = "true" ]; then \
		curl -sf -X POST -H "Content-Type: application/json" -H "Accept: application/json" \
			--cacert certs/ca/ca.crt --cert certs/clients/local.crt --key certs/clients/local.key \
			https://localhost:2801/test 2>/dev/null && \
			echo "$(GREEN)✓ Test alert sent successfully! (mTLS)$(RESET)" || \
			echo "$(RED)✗ Failed to send test alert. Is Falcosidekick running?$(RESET)"; \
	else \
		curl -sf -X POST -H "Content-Type: application/json" -H "Accept: application/json" \
			http://localhost:2801/test 2>/dev/null && \
			echo "$(GREEN)✓ Test alert sent successfully!$(RESET)" || \
			echo "$(RED)✗ Failed to send test alert. Is Falcosidekick running?$(RESET)"; \
	fi
	@echo ""
	@echo "$(CYAN)Check the alert in:$(RESET)"
	@echo "  • Grafana: $(YELLOW)http://localhost:$(GRAFANA_PORT)$(RESET)"
	@echo ""

demo: ## Run comprehensive security demo (generates ~30 events)
	@./scripts/demo.sh

demo-quick: ## Run quick security demo (1s delay between events)
	@./scripts/demo.sh --quick

e2e: ## End-to-end test: HIB events -> collector -> storage -> Grafana alerts (STACK=vm|grafana)
	@STACK=$${STACK:-vm} ./scripts/e2e/run.sh

# Uses the image's own falco.yaml; falco_rules.yaml goes first because the other
# packs use its macros. Fails if any file doesn't load.
test-rules: ## Validate Falco rules syntax (all packs, loaded together)
	@echo "$(CYAN)Validating Falco rules...$(RESET)"
	@log=$$(mktemp); ver=$$(grep -sE '^FALCO_VERSION=' .env | cut -d= -f2); \
	files=$$(cd detection/config/rules && ls falco_rules.yaml; ls *.yaml | grep -vx falco_rules.yaml); \
	docker run --rm -v $(PWD)/detection/config/rules:/sib-rules:ro -w /sib-rules \
		falcosecurity/falco:$${ver:-0.45.2} \
		falco $$(printf -- '-V %s ' $$files) > $$log 2>&1; \
	rc=$$?; grep -oE '[A-Za-z0-9_.-]+\.yaml: (Ok|Invalid).*' $$log | sort -u; \
	if [ $$rc -ne 0 ]; then grep -iE 'error|invalid' $$log | head -20; rm -f $$log; \
		echo "$(RED)Rule validation failed$(RESET)"; exit $$rc; fi; rm -f $$log
	@echo "$(GREEN)All rule files load$(RESET)"

# ==================== Threat Intel & Sigma ====================

update-threatintel: ## Download/update threat intelligence feeds
	@./threatintel/update-feeds.sh

convert-sigma: ## Convert Sigma rules to Falco format
	@echo "$(CYAN)Converting Sigma rules...$(RESET)"
	@python3 ./sigma/sigma2sib.py ./sigma/rules/ -o falco
	@echo ""
	@echo "$(GREEN)✓ Converted rules saved to sigma/rules/converted_falco_rules.yaml$(RESET)"
	@echo "$(YELLOW)⚠️  Review every rule before loading it: Sigma conditions aren't parsed yet, so 'not' and 'or'$(RESET)"
	@echo "$(YELLOW)   are lost (see docs/sigma-rules.md, issue #60). Then copy what you keep with:$(RESET)"
	@echo "  $(YELLOW)cp sigma/rules/converted_falco_rules.yaml detection/config/rules/$(RESET)"

# ==================== Utilities ====================

open: ## Open Grafana in browser
	@echo "$(CYAN)Opening Grafana...$(RESET)"
	@open http://localhost:$(GRAFANA_PORT) 2>/dev/null || xdg-open http://localhost:$(GRAFANA_PORT) 2>/dev/null || echo "Open http://localhost:$(GRAFANA_PORT) in your browser"

info: ## Show all endpoints and ports
	@echo ""
	@echo "$(BOLD)📡 SIB Endpoints$(RESET)"
	@echo ""
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	echo "$(CYAN)Web Interfaces:$(RESET)"; \
	echo "  Grafana:            $(YELLOW)http://localhost:$(GRAFANA_PORT)$(RESET)"; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-analysis; then \
		echo "  AI Analysis API:    $(YELLOW)http://localhost:$${ANALYSIS_PORT:-5000}$(RESET)"; \
	fi; \
	echo ""; \
	echo "$(CYAN)APIs:$(RESET)"; \
	echo "  Falcosidekick:      $(YELLOW)http://localhost:2801$(RESET)"; \
	if [ "$$STACK" = "vm" ]; then \
		echo "  VictoriaLogs:       $(YELLOW)http://localhost:9428$(RESET)"; \
		echo "  VictoriaMetrics:    $(YELLOW)http://localhost:8428$(RESET)"; \
		echo ""; \
		echo "$(CYAN)Internal (sib-network):$(RESET)"; \
		echo "  Falcosidekick:      sib-sidekick:2801"; \
		echo "  VictoriaLogs:       sib-victorialogs:9428"; \
		echo "  VictoriaMetrics:    sib-victoriametrics:8428"; \
	else \
		echo "  Loki:               $(YELLOW)http://localhost:3100$(RESET)"; \
		echo "  Prometheus:         $(YELLOW)http://localhost:9090$(RESET)"; \
		echo ""; \
		echo "$(CYAN)Internal (sib-network):$(RESET)"; \
		echo "  Falcosidekick:      sib-sidekick:2801"; \
		echo "  Loki:               sib-loki:3100"; \
		echo "  Prometheus:         sib-prometheus:9090"; \
	fi; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -q sib-analysis; then \
		echo "  Analysis API:       sib-analysis:5000"; \
	fi
	@echo ""

ps: ## Show running SIB containers
	@echo ""
	@docker ps --filter "network=sib-network" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
	@echo ""

check-ports: ## Check if required ports are available
	@echo ""
	@echo "$(BOLD)🔌 Port Check$(RESET)"
	@echo ""
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		PORTS="2801 3000 9428 8428"; \
	else \
		PORTS="2801 3000 3100 9090"; \
	fi; \
	for port in $$PORTS; do \
		if lsof -Pi :$$port -sTCP:LISTEN -t >/dev/null 2>&1; then \
			proc=$$(lsof -Pi :$$port -sTCP:LISTEN -t 2>/dev/null | head -1); \
			echo "  $(YELLOW)!$(RESET) Port $$port is in use (PID: $$proc)"; \
		else \
			echo "  $(GREEN)✓$(RESET) Port $$port is available"; \
		fi; \
	done
	@echo ""

validate: ## Validate all configuration files
	@echo ""
	@echo "$(BOLD)🔍 Validating configurations...$(RESET)"
	@echo ""
	@echo "$(CYAN)Docker Compose files:$(RESET)"
	@for dir in detection alerting storage grafana; do \
		if [ -f "$$dir/compose.yaml" ]; then \
			cd $$dir && $(DOCKER_COMPOSE) config --quiet 2>/dev/null && echo "  $(GREEN)✓$(RESET) $$dir/compose.yaml" || echo "  $(RED)✗$(RESET) $$dir/compose.yaml has errors"; \
			cd ..; \
		fi; \
	done
	@echo ""
	@echo "$(CYAN)YAML syntax:$(RESET)"
	@for file in storage/config/loki-config.yml storage/config/prometheus.yml; do \
		if [ -f "$$file" ]; then \
			docker run --rm -v "$(PWD)/$$file:/file.yml:ro" mikefarah/yq '.' /file.yml >/dev/null 2>&1 && \
			echo "  $(GREEN)✓$(RESET) $$file" || echo "  $(RED)✗$(RESET) $$file has syntax errors"; \
		fi; \
	done
	@echo ""

clean: ## Remove unused Docker resources
	@echo "$(CYAN)Cleaning up unused Docker resources...$(RESET)"
	@docker system prune -f
	@echo "$(GREEN)✓ Cleanup complete$(RESET)"

# ==================== Backup & Restore ====================

BACKUP_DIR := $(CURDIR)/backups

backup: ## Backup storage volumes and Grafana dashboards
	@echo ""
	@echo "$(BOLD)💾 SIB Backup$(RESET)"
	@echo ""
	@mkdir -p "$(BACKUP_DIR)"
	@TIMESTAMP=$$(date +%Y%m%d_%H%M%S); \
	BACKUP_PATH="$(BACKUP_DIR)/sib_backup_$$TIMESTAMP"; \
	mkdir -p "$$BACKUP_PATH"; \
	set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	echo "$(CYAN)Stack: $$STACK$(RESET)"; \
	echo ""; \
	echo "$(CYAN)Backing up Grafana dashboards...$(RESET)"; \
	cp -r grafana/provisioning/dashboards "$$BACKUP_PATH/dashboards" 2>/dev/null && \
		echo "  $(GREEN)✓$(RESET) Dashboards saved" || echo "  $(YELLOW)!$(RESET) No dashboards found"; \
	if [ -f grafana/provisioning/datasources/datasources.yml ]; then \
		cp grafana/provisioning/datasources/datasources.yml "$$BACKUP_PATH/datasources.yml"; \
		echo "  $(GREEN)✓$(RESET) Datasource config saved"; \
	fi; \
	echo ""; \
	echo "$(CYAN)Backing up storage volumes...$(RESET)"; \
	if [ "$$STACK" = "vm" ]; then \
		docker run --rm -v storage_victorialogs-data:/data -v "$$BACKUP_PATH":/backup alpine \
			tar czf /backup/victorialogs-data.tar.gz -C /data . 2>/dev/null && \
			echo "  $(GREEN)✓$(RESET) VictoriaLogs data backed up" || echo "  $(YELLOW)!$(RESET) VictoriaLogs volume not found"; \
		docker run --rm -v storage_victoriametrics-data:/data -v "$$BACKUP_PATH":/backup alpine \
			tar czf /backup/victoriametrics-data.tar.gz -C /data . 2>/dev/null && \
			echo "  $(GREEN)✓$(RESET) VictoriaMetrics data backed up" || echo "  $(YELLOW)!$(RESET) VictoriaMetrics volume not found"; \
	else \
		docker run --rm -v storage_loki-data:/data -v "$$BACKUP_PATH":/backup alpine \
			tar czf /backup/loki-data.tar.gz -C /data . 2>/dev/null && \
			echo "  $(GREEN)✓$(RESET) Loki data backed up" || echo "  $(YELLOW)!$(RESET) Loki volume not found"; \
		docker run --rm -v storage_prometheus-data:/data -v "$$BACKUP_PATH":/backup alpine \
			tar czf /backup/prometheus-data.tar.gz -C /data . 2>/dev/null && \
			echo "  $(GREEN)✓$(RESET) Prometheus data backed up" || echo "  $(YELLOW)!$(RESET) Prometheus volume not found"; \
	fi; \
	docker run --rm -v grafana_grafana-data:/data -v "$$BACKUP_PATH":/backup alpine \
		tar czf /backup/grafana-data.tar.gz -C /data . 2>/dev/null && \
		echo "  $(GREEN)✓$(RESET) Grafana data backed up" || echo "  $(YELLOW)!$(RESET) Grafana volume not found"; \
	echo ""; \
	echo "$(CYAN)Backing up configuration...$(RESET)"; \
	cp .env "$$BACKUP_PATH/dot-env" 2>/dev/null && echo "  $(GREEN)✓$(RESET) .env saved" || true; \
	cp detection/config/rules/custom_rules.yaml "$$BACKUP_PATH/custom_rules.yaml" 2>/dev/null && \
		echo "  $(GREEN)✓$(RESET) Custom Falco rules saved" || true; \
	cp alerting/config/config.yaml "$$BACKUP_PATH/alerting-config.yaml" 2>/dev/null && \
		echo "  $(GREEN)✓$(RESET) Alerting config saved" || true; \
	echo ""; \
	SIZE=$$(du -sh "$$BACKUP_PATH" | cut -f1); \
	echo "$(GREEN)✓ Backup complete: $$BACKUP_PATH ($$SIZE)$(RESET)"

restore: ## Restore SIB data from backup (BACKUP=path/to/backup)
	@if [ -z "$(BACKUP)" ]; then \
		echo "$(RED)✗ Please specify BACKUP=path/to/backup$(RESET)"; \
		echo ""; \
		echo "$(CYAN)Available backups:$(RESET)"; \
		ls -1d $(BACKUP_DIR)/sib_backup_* 2>/dev/null | while read b; do \
			SIZE=$$(du -sh "$$b" | cut -f1); \
			echo "  $$(basename $$b) ($$SIZE)"; \
		done || echo "  No backups found in $(BACKUP_DIR)/"; \
		echo ""; \
		echo "$(CYAN)Usage:$(RESET) make restore BACKUP=backups/sib_backup_20250101_120000"; \
		exit 1; \
	fi
	@if [ ! -d "$(BACKUP)" ]; then \
		echo "$(RED)✗ Backup directory not found: $(BACKUP)$(RESET)"; \
		exit 1; \
	fi
	@echo ""
	@echo "$(BOLD)♻️  SIB Restore$(RESET)"
	@echo "$(YELLOW)⚠️  This will overwrite current data with the backup.$(RESET)"
	@echo "$(YELLOW)   Services will be stopped during restore.$(RESET)"
	@read -p "Continue? [y/N] " confirm && [ "$$confirm" = "y" ] || exit 1
	@echo ""
	@echo "$(CYAN)Stopping services...$(RESET)"
	@$(MAKE) --no-print-directory stop 2>/dev/null || true
	@echo ""
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	echo "$(CYAN)Restoring storage volumes...$(RESET)"; \
	if [ "$$STACK" = "vm" ]; then \
		if [ -f "$(BACKUP)/victorialogs-data.tar.gz" ]; then \
			docker volume create storage_victorialogs-data 2>/dev/null || true; \
			docker run --rm -v storage_victorialogs-data:/data -v "$$(cd $(BACKUP) && pwd)":/backup alpine \
				sh -c "rm -rf /data/* && tar xzf /backup/victorialogs-data.tar.gz -C /data" && \
				echo "  $(GREEN)✓$(RESET) VictoriaLogs data restored" || echo "  $(RED)✗$(RESET) VictoriaLogs restore failed"; \
		fi; \
		if [ -f "$(BACKUP)/victoriametrics-data.tar.gz" ]; then \
			docker volume create storage_victoriametrics-data 2>/dev/null || true; \
			docker run --rm -v storage_victoriametrics-data:/data -v "$$(cd $(BACKUP) && pwd)":/backup alpine \
				sh -c "rm -rf /data/* && tar xzf /backup/victoriametrics-data.tar.gz -C /data" && \
				echo "  $(GREEN)✓$(RESET) VictoriaMetrics data restored" || echo "  $(RED)✗$(RESET) VictoriaMetrics restore failed"; \
		fi; \
	else \
		if [ -f "$(BACKUP)/loki-data.tar.gz" ]; then \
			docker volume create storage_loki-data 2>/dev/null || true; \
			docker run --rm -v storage_loki-data:/data -v "$$(cd $(BACKUP) && pwd)":/backup alpine \
				sh -c "rm -rf /data/* && tar xzf /backup/loki-data.tar.gz -C /data" && \
				echo "  $(GREEN)✓$(RESET) Loki data restored" || echo "  $(RED)✗$(RESET) Loki restore failed"; \
		fi; \
		if [ -f "$(BACKUP)/prometheus-data.tar.gz" ]; then \
			docker volume create storage_prometheus-data 2>/dev/null || true; \
			docker run --rm -v storage_prometheus-data:/data -v "$$(cd $(BACKUP) && pwd)":/backup alpine \
				sh -c "rm -rf /data/* && tar xzf /backup/prometheus-data.tar.gz -C /data" && \
				echo "  $(GREEN)✓$(RESET) Prometheus data restored" || echo "  $(RED)✗$(RESET) Prometheus restore failed"; \
		fi; \
	fi; \
	if [ -f "$(BACKUP)/grafana-data.tar.gz" ]; then \
		docker volume create grafana_grafana-data 2>/dev/null || true; \
		docker run --rm -v grafana_grafana-data:/data -v "$$(cd $(BACKUP) && pwd)":/backup alpine \
			sh -c "rm -rf /data/* && tar xzf /backup/grafana-data.tar.gz -C /data" && \
			echo "  $(GREEN)✓$(RESET) Grafana data restored" || echo "  $(RED)✗$(RESET) Grafana restore failed"; \
	fi
	@echo ""
	@echo "$(CYAN)Restoring configuration...$(RESET)"
	@if [ -d "$(BACKUP)/dashboards" ]; then \
		cp -r "$(BACKUP)/dashboards" grafana/provisioning/ && echo "  $(GREEN)✓$(RESET) Dashboards restored"; \
	fi
	@if [ -f "$(BACKUP)/custom_rules.yaml" ]; then \
		cp "$(BACKUP)/custom_rules.yaml" detection/config/rules/custom_rules.yaml && echo "  $(GREEN)✓$(RESET) Custom Falco rules restored"; \
	fi
	@if [ -f "$(BACKUP)/alerting-config.yaml" ]; then \
		cp "$(BACKUP)/alerting-config.yaml" alerting/config/config.yaml && echo "  $(GREEN)✓$(RESET) Alerting config restored"; \
	fi
	@echo ""
	@echo "$(GREEN)✓ Restore complete$(RESET)"
	@echo "$(CYAN)Run 'make start' to start services with restored data.$(RESET)"

# ==================== Update ====================

update: ## Pull latest images and restart all stacks
	@echo "$(CYAN)Pulling latest images...$(RESET)"
	@cd detection && $(DOCKER_COMPOSE) pull
	@cd alerting && $(DOCKER_COMPOSE) pull
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "grafana" ]; then \
		cd storage && $(DOCKER_COMPOSE) -f compose-grafana.yaml pull; \
	else \
		cd storage && $(DOCKER_COMPOSE) -f compose-vm.yaml pull; \
	fi
	@cd grafana && $(DOCKER_COMPOSE) pull
	@echo ""
	@echo "$(CYAN)Restarting stacks with new images...$(RESET)"
	@$(MAKE) --no-print-directory restart
	@echo ""
	@echo "$(GREEN)✓ All stacks updated$(RESET)"

.PHONY: help network install install-detection e2e install-alerting install-storage-grafana install-storage-vm install-grafana install-analysis refresh-alerts \
	start start-detection start-alerting start-storage-grafana start-storage-vm start-grafana start-analysis \
	stop stop-detection stop-alerting stop-storage-grafana stop-storage-vm stop-grafana stop-analysis \
        restart restart-detection restart-alerting restart-storage-grafana restart-storage-vm restart-grafana restart-analysis \
        uninstall uninstall-detection uninstall-alerting uninstall-storage uninstall-grafana uninstall-analysis uninstall-collectors \
	status health doctor logs logs-falco logs-sidekick logs-storage logs-grafana logs-analysis \
        shell-falco shell-grafana shell-storage shell-analysis \
        test-alert demo demo-quick test-rules open info ps check-ports validate clean update backup restore \
	enable-remote deploy-collector \
	generate-certs generate-client-cert generate-fleet-certs verify-certs rotate-certs \
	test-mtls test-alert-mtls \
	fleet-build deploy-fleet update-rules fleet-certs fleet-health fleet-docker-check remove-fleet fleet-shell fleet-ping \
	convert-sigma update-threatintel

# ==================== Remote Collectors ====================

enable-remote: ## Enable remote connections from collectors
	@echo "$(CYAN)🌐 Enabling remote connections for collectors...$(RESET)"
	@echo ""
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		echo "$(YELLOW)This will expose VictoriaLogs (9428) and VictoriaMetrics (8428) externally.$(RESET)"; \
	else \
		echo "$(YELLOW)This will expose Loki (3100) and Prometheus (9090) externally.$(RESET)"; \
	fi
	@echo "$(YELLOW)Make sure your firewall is configured appropriately.$(RESET)"
	@echo ""
	@read -p "Continue? [y/N] " confirm && [ "$$confirm" = "y" ] || exit 1
	@if grep -q "^STORAGE_BIND=" .env 2>/dev/null; then \
		sed -i.bak 's/^STORAGE_BIND=.*/STORAGE_BIND=0.0.0.0/' .env && rm -f .env.bak; \
	else \
		echo "STORAGE_BIND=0.0.0.0" >> .env; \
	fi
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	STACK=$${STACK:-vm}; \
	if [ "$$STACK" = "vm" ]; then \
		cd storage && $(DOCKER_COMPOSE) -f compose-vm.yaml up -d; \
		echo ""; \
		echo "$(GREEN)✓ Remote connections enabled$(RESET)"; \
		echo ""; \
		echo "$(CYAN)Collectors can now send data to:$(RESET)"; \
		echo "  VictoriaLogs:    http://$$(hostname -I 2>/dev/null | awk '{print $$1}' || echo 'YOUR_IP'):9428"; \
		echo "  VictoriaMetrics: http://$$(hostname -I 2>/dev/null | awk '{print $$1}' || echo 'YOUR_IP'):8428"; \
	else \
		cd storage && $(DOCKER_COMPOSE) -f compose-grafana.yaml up -d; \
		echo ""; \
		echo "$(GREEN)✓ Remote connections enabled$(RESET)"; \
		echo ""; \
		echo "$(CYAN)Collectors can now send data to:$(RESET)"; \
		echo "  Loki:       http://$$(hostname -I 2>/dev/null | awk '{print $$1}' || echo 'YOUR_IP'):3100"; \
		echo "  Prometheus: http://$$(hostname -I 2>/dev/null | awk '{print $$1}' || echo 'YOUR_IP'):9090"; \
	fi
	@echo ""
	@echo "$(CYAN)Deploy a collector with:$(RESET)"
	@echo "  make deploy-collector HOST=user@remote-host"
	@echo ""

deploy-collector: ## Deploy collector to remote host (HOST=user@host)
	@if [ -z "$(HOST)" ]; then \
		echo "$(RED)✗ Please specify HOST=user@remote-host$(RESET)"; \
		echo "  Example: make deploy-collector HOST=ubuntu@192.168.1.50"; \
		exit 1; \
	fi
	@SIB_IP=$$(hostname -I 2>/dev/null | awk '{print $$1}'); \
	if [ -z "$$SIB_IP" ]; then \
		read -p "Enter SIB server IP: " SIB_IP; \
	fi; \
	chmod +x collectors/scripts/deploy.sh && \
	./collectors/scripts/deploy.sh $(HOST) $$SIB_IP

# ==================== mTLS Certificates ====================

generate-certs: ## Generate CA, server, and local client certificates for mTLS
	@echo "$(CYAN)🔐 Generating mTLS certificates...$(RESET)"
	@./scripts/generate-certs.sh all
	@echo ""
	@echo "$(GREEN)✓ Certificates generated in certs/$(RESET)"

generate-client-cert: ## Generate client certificate for a host (HOST=hostname)
	@if [ -z "$(HOST)" ]; then \
		echo "$(RED)✗ Please specify HOST=hostname$(RESET)"; \
		echo "  Example: make generate-client-cert HOST=fleet-host-1"; \
		exit 1; \
	fi
	@./scripts/generate-client-cert.sh $(HOST)

generate-fleet-certs: ## Generate client certificates for all hosts in Ansible inventory
	@echo "$(CYAN)🔐 Generating certificates for all fleet hosts...$(RESET)"
	@./scripts/generate-fleet-certs.sh
	@echo ""
	@echo "$(GREEN)✓ Fleet certificates generated$(RESET)"

verify-certs: ## Verify all mTLS certificates
	@echo "$(CYAN)🔍 Verifying certificates...$(RESET)"
	@./scripts/generate-certs.sh verify

rotate-certs: ## Regenerate all certificates (CA + server + clients)
	@echo "$(YELLOW)⚠️  This will regenerate ALL certificates!$(RESET)"
	@echo "$(YELLOW)   All fleet agents will need to be redeployed.$(RESET)"
	@read -p "Continue? [y/N] " confirm && [ "$$confirm" = "y" ] || exit 1
	@./scripts/generate-certs.sh ca
	@./scripts/generate-certs.sh server
	@./scripts/generate-certs.sh client
	@./scripts/generate-fleet-certs.sh --force
	@echo ""
	@echo "$(GREEN)✓ All certificates regenerated$(RESET)"
	@echo "$(CYAN)Next steps:$(RESET)"
	@echo "  1. Restart alerting: make restart-alerting"
	@echo "  2. Restart detection: make restart-detection"
	@echo "  3. Reinstall storage (reissues the metrics scraper's certificate):"
	@set -a; . ./.env 2>/dev/null || true; set +a; echo "     make install-storage-$${STACK:-vm}"
	@echo "  4. Redeploy fleet: make deploy-fleet"

test-mtls: ## Test mTLS connection to Falcosidekick
	@echo "$(CYAN)🔐 Testing mTLS connection...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if [ "$${MTLS_ENABLED:-false}" != "true" ]; then \
		echo "$(YELLOW)! mTLS is not enabled (MTLS_ENABLED=false)$(RESET)"; \
		echo "$(YELLOW)  Testing HTTP connection instead...$(RESET)"; \
		curl -sf http://localhost:2801/healthz >/dev/null && \
			echo "$(GREEN)✓ Falcosidekick HTTP endpoint is healthy$(RESET)" || \
			echo "$(RED)✗ Falcosidekick is not responding$(RESET)"; \
	else \
		if [ ! -f certs/ca/ca.crt ] || [ ! -f certs/clients/local.crt ]; then \
			echo "$(RED)✗ Certificates not found. Run 'make generate-certs' first.$(RESET)"; \
			exit 1; \
		fi; \
		echo "Testing HTTPS with client certificate..."; \
		curl -sf --cacert certs/ca/ca.crt \
			--cert certs/clients/local.crt \
			--key certs/clients/local.key \
			https://localhost:2801/healthz >/dev/null && \
			echo "$(GREEN)✓ mTLS connection successful!$(RESET)" || \
			echo "$(RED)✗ mTLS connection failed$(RESET)"; \
	fi

test-alert-mtls: ## Send test alert via mTLS
	@echo "$(CYAN)🧪 Sending test alert via mTLS...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if [ "$${MTLS_ENABLED:-false}" != "true" ]; then \
		echo "$(YELLOW)! mTLS not enabled, using HTTP$(RESET)"; \
		curl -sf -X POST http://localhost:2801/test && \
			echo "$(GREEN)✓ Test alert sent$(RESET)" || \
			echo "$(RED)✗ Failed to send test alert$(RESET)"; \
	else \
		curl -sf -X POST --cacert certs/ca/ca.crt \
			--cert certs/clients/local.crt \
			--key certs/clients/local.key \
			https://localhost:2801/test && \
			echo "$(GREEN)✓ Test alert sent via mTLS$(RESET)" || \
			echo "$(RED)✗ Failed to send test alert$(RESET)"; \
	fi

# ==================== Fleet Management (Ansible) ====================

# Ansible runs in Docker - no local installation needed
ANSIBLE_RUN := docker compose -f ansible/compose.yaml run --rm ansible
ANSIBLE_LIMIT := $(if $(LIMIT),--limit $(LIMIT),)
ANSIBLE_ARGS := $(if $(ARGS),$(ARGS),)

fleet-build: ## Build Ansible Docker image for fleet management
	@echo "$(CYAN)🔨 Building Ansible container...$(RESET)"
	@docker compose -f ansible/compose.yaml build
	@echo "$(GREEN)✓ Ansible container ready$(RESET)"

deploy-fleet: ## Deploy Falco + collectors to fleet hosts, then refresh alerts (LIMIT=host to target specific)
	@if [ ! -f ansible/inventory/hosts.yml ]; then \
		echo "$(RED)✗ No inventory found at ansible/inventory/hosts.yml$(RESET)"; \
		echo "$(YELLOW)  Copy the example: cp ansible/inventory/hosts.yml.example ansible/inventory/hosts.yml$(RESET)"; \
		echo "$(YELLOW)  Then edit it with your hosts.$(RESET)"; \
		exit 1; \
	fi
	@docker compose -f ansible/compose.yaml build -q 2>/dev/null || true
	@echo "$(CYAN)🚀 Deploying SIB agents to fleet...$(RESET)"
	@$(ANSIBLE_RUN) -i inventory/hosts.yml playbooks/deploy-fleet.yml $(ANSIBLE_LIMIT) $(ANSIBLE_ARGS)
	@$(MAKE) --no-print-directory refresh-alerts
	@echo ""
	@echo "$(GREEN)✓ Fleet deployment complete$(RESET)"

update-rules: ## Push updated Falco rules to fleet hosts
	@echo "$(CYAN)📤 Pushing rules to fleet...$(RESET)"
	@$(ANSIBLE_RUN) -i inventory/hosts.yml playbooks/update-rules.yml $(ANSIBLE_LIMIT) $(ANSIBLE_ARGS)

fleet-certs: ## Push mTLS certificates to fleet hosts without a full redeploy
	@echo "$(CYAN)🔐 Deploying certificates to fleet...$(RESET)"
	@$(ANSIBLE_RUN) -i inventory/hosts.yml playbooks/deploy-certs.yml $(ANSIBLE_LIMIT) $(ANSIBLE_ARGS)

fleet-health: ## Check health of all fleet agents
	@echo "$(CYAN)🏥 Checking fleet health...$(RESET)"
	@$(ANSIBLE_RUN) -i inventory/hosts.yml playbooks/health-check.yml $(ANSIBLE_LIMIT) $(ANSIBLE_ARGS)

fleet-docker-check: ## Check Docker on fleet, install if missing (ARGS="-e auto_install=false" for check only)
	@echo "$(CYAN)🐳 Checking Docker on fleet...$(RESET)"
	@$(ANSIBLE_RUN) -i inventory/hosts.yml playbooks/docker-check.yml $(ANSIBLE_LIMIT) $(ANSIBLE_ARGS)

remove-fleet: ## Remove SIB agents from fleet hosts (asks first; CONFIRM=yes skips the prompt)
	@echo "$(YELLOW)⚠️  This will remove SIB agents (Falco, Alloy, vmagent, node-exporter, Vector) from $(if $(LIMIT),$(LIMIT),EVERY host in ansible/inventory/hosts.yml)$(RESET)"
	@if [ "$(CONFIRM)" != "yes" ]; then \
		read -p "Continue? [y/N] " confirm; \
		case "$$confirm" in y|Y|yes) ;; *) echo "Cancelled."; exit 1 ;; esac; \
	fi
	@$(ANSIBLE_RUN) -i inventory/hosts.yml playbooks/remove-fleet.yml $(ANSIBLE_LIMIT) -e confirm_removal=true $(ANSIBLE_ARGS)
	@echo "$(YELLOW)! Removed hosts stay expected by the Falco liveness alert until you delete them from$(RESET)"
	@echo "$(YELLOW)  ansible/inventory/hosts.yml (or set sib_expected: false) and run make refresh-alerts$(RESET)"

fleet-shell: ## Open shell in Ansible container for manual commands
	@docker compose -f ansible/compose.yaml run --rm --entrypoint /bin/bash ansible

fleet-ping: ## Test SSH connectivity to all fleet hosts
	@docker compose -f ansible/compose.yaml run --rm --entrypoint ansible ansible \
		-i inventory/hosts.yml fleet -m ping
