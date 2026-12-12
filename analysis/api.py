#!/usr/bin/env python3
"""
SIB Analysis API - REST API for AI-powered alert analysis

Provides endpoints for Grafana to trigger alert analysis via data links.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import sys
import tempfile
from datetime import datetime
from functools import wraps
from pathlib import Path
from urllib.parse import urlencode

from flask import Flask, jsonify, render_template_string, request
from flask_cors import CORS
from markupsafe import escape

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from analyzer import AlertAnalyzer, load_config, read_secret
from obfuscator import obfuscate_alert

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Cross-origin access is off unless explicitly configured. The Grafana data link
# is a plain navigation, not an XHR, so it needs no CORS grant.
_cors_origins = [o.strip() for o in os.environ.get('ANALYSIS_CORS_ORIGINS', '').split(',') if o.strip()]
if _cors_origins:
    CORS(app, origins=_cors_origins)

# Load config once at startup
config = load_config()

# ==================== Authentication ====================

# Shared secret guarding every endpoint except /health. Analysis triggers billed
# LLM calls, so an open endpoint is a way to drain someone's API budget.
API_TOKEN = read_secret('ANALYSIS_API_TOKEN') or ''

# Example-file placeholders are public credentials, not secrets. Refuse to start
# rather than presenting a publicly known token as working authentication when
# someone launches the Compose stack without the Makefile bootstrap.
_TOKEN_PLACEHOLDERS = {'CHANGE_ME', 'CHANGE_ME_TO_SECURE_TOKEN'}
if API_TOKEN.strip().upper() in _TOKEN_PLACEHOLDERS:
    raise RuntimeError(
        "ANALYSIS_API_TOKEN still contains a public placeholder; "
        "generate a secret token before starting the analysis API"
    )

if not API_TOKEN:
    logger.warning(
        "ANALYSIS_API_TOKEN is not set — the analysis API is UNAUTHENTICATED. "
        "Anyone who can reach this port can trigger billed LLM calls. "
        "Set ANALYSIS_API_TOKEN in .env and re-run 'make install-analysis'."
    )


def _request_token() -> str:
    """Extract the caller's token from the Authorization header or query string.

    The query string is supported because Grafana data links open a plain browser
    tab and cannot set headers.
    """
    auth = request.headers.get('Authorization', '')
    if auth.startswith('Bearer '):
        return auth[7:].strip()
    return request.args.get('token', '')


def require_token(view):
    """Reject requests without a valid token. No-op when no token is configured."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not API_TOKEN:
            return view(*args, **kwargs)
        if hmac.compare_digest(_request_token(), API_TOKEN):
            return view(*args, **kwargs)
        wants_html = 'text/html' in request.headers.get('Accept', '')
        if wants_html:
            body = (
                "<h1>401 Unauthorized</h1><p>Missing or invalid API token. "
                "Grafana data links must include <code>&amp;token=...</code>; "
                "re-run <code>make install-analysis</code> to refresh them.</p>"
            )
            return body, 401
        return jsonify({'error': 'Missing or invalid API token'}), 401
    return wrapper


def token_qs(prefix: str = '?') -> str:
    """Query-string fragment that propagates the token to in-page links."""
    if not API_TOKEN:
        return ''
    return prefix + urlencode({'token': API_TOKEN})


@app.context_processor
def inject_token_qs():
    """Make {{ token_qs }} available to every rendered template."""
    return {'token_qs': token_qs()}

# Analysis cache directory
CACHE_DIR = Path(os.environ.get('ANALYSIS_CACHE_DIR', '/app/cache'))
CACHE_DIR.mkdir(parents=True, exist_ok=True)

# Cache TTL in seconds (default 24h). Entries older than this are re-analyzed.
CACHE_TTL = int(os.environ.get('ANALYSIS_CACHE_TTL', '86400'))

# HTML template for analysis results page
ANALYSIS_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SIB Alert Analysis</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            background: #111217;
            color: #d8d9da;
            padding: 20px;
            line-height: 1.6;
        }
        .container { max-width: 900px; margin: 0 auto; }
        h1 { color: #ff9830; margin-bottom: 20px; font-size: 1.5em; }
        h2 { color: #73bf69; margin: 20px 0 10px; font-size: 1.2em; }
        .card {
            background: #1f2129;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 20px;
            border-left: 4px solid #3274d9;
        }
        .card.critical { border-left-color: #f2495c; }
        .card.high { border-left-color: #ff9830; }
        .card.medium { border-left-color: #fade2a; }
        .card.low { border-left-color: #73bf69; }
        .original-alert {
            background: #181b1f;
            padding: 15px;
            border-radius: 4px;
            font-family: monospace;
            font-size: 0.9em;
            overflow-x: auto;
            margin-bottom: 20px;
            border: 1px solid #2c3235;
        }
        .section { margin-bottom: 25px; }
        .label {
            color: #8e8e8e;
            font-size: 0.85em;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 5px;
        }
        .value { font-size: 1em; }
        .mitre-badge {
            display: inline-block;
            background: #3274d9;
            color: white;
            padding: 4px 10px;
            border-radius: 4px;
            font-size: 0.85em;
            margin-right: 8px;
        }
        .severity-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 4px;
            font-weight: bold;
            font-size: 0.9em;
        }
        .severity-critical { background: #f2495c; color: white; }
        .severity-high { background: #ff9830; color: black; }
        .severity-medium { background: #fade2a; color: black; }
        .severity-low { background: #73bf69; color: black; }
        .mitigation-list { list-style: none; padding-left: 0; }
        .mitigation-list li {
            padding: 8px 0;
            border-bottom: 1px solid #2c3235;
        }
        .mitigation-list li:last-child { border-bottom: none; }
        .mitigation-category {
            color: #ff9830;
            font-weight: bold;
            margin-top: 15px;
            margin-bottom: 8px;
        }
        .false-positive {
            background: #2a2d35;
            padding: 15px;
            border-radius: 4px;
        }
        .fp-likelihood {
            font-size: 1.1em;
            font-weight: bold;
        }
        .fp-low { color: #73bf69; }
        .fp-medium { color: #fade2a; }
        .fp-high { color: #f2495c; }
        .investigate-list {
            background: #181b1f;
            padding: 15px;
            border-radius: 4px;
            list-style: decimal;
            padding-left: 35px;
        }
        .investigate-list li { padding: 5px 0; }
        .loading {
            text-align: center;
            padding: 60px;
            color: #8e8e8e;
        }
        .spinner {
            border: 3px solid #2c3235;
            border-top: 3px solid #3274d9;
            border-radius: 50%;
            width: 40px;
            height: 40px;
            animation: spin 1s linear infinite;
            margin: 0 auto 20px;
        }
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
        .error {
            background: #f2495c22;
            border: 1px solid #f2495c;
            padding: 20px;
            border-radius: 8px;
            color: #f2495c;
        }
        .privacy-note {
            background: #73bf6922;
            border: 1px solid #73bf69;
            padding: 15px;
            border-radius: 8px;
            margin-bottom: 20px;
            font-size: 0.9em;
        }
        .privacy-note strong { color: #73bf69; }
        .obfuscation-map {
            font-family: monospace;
            font-size: 0.85em;
            background: #181b1f;
            padding: 10px;
            border-radius: 4px;
            margin-top: 10px;
        }
        .footer {
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #2c3235;
            text-align: center;
            color: #6e6e6e;
            font-size: 0.85em;
        }
        .cached-badge {
            display: inline-block;
            background: #3274d9;
            color: white;
            padding: 4px 10px;
            border-radius: 4px;
            font-size: 0.85em;
            margin-left: 10px;
        }
        .nav-link {
            color: #3274d9;
            text-decoration: none;
            margin-right: 15px;
        }
        .nav { margin-bottom: 20px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="nav">
            <a href="/{{ token_qs }}" class="nav-link">← API Home</a>
            <a href="/history{{ token_qs }}" class="nav-link">📜 History</a>
        </div>
        <h1>🛡️ SIB Alert Analysis {% if cached %}<span class="cached-badge">📋 Cached</span>{% endif %}</h1>
        
        {% if error %}
        <div class="error">
            <strong>Analysis Error:</strong> {{ error }}
        </div>
        {% else %}
        
        <div class="privacy-note">
            {% if obfuscated_output and obfuscated_output != original_output %}
            <strong>🔐 Privacy Protected:</strong> Sensitive data was obfuscated before AI analysis. 
            IPs, usernames, hostnames, and secrets are replaced with tokens.
            {% else %}
            <strong>🔐 Privacy Protected:</strong> No sensitive data detected — alert was sent to AI unchanged.
            {% endif %}
            {% if cached %}<br><em>This is a cached result from {{ timestamp }}.</em>{% endif %}
        </div>
        
        <div class="section">
            <div class="label">Original Alert</div>
            <div class="original-alert">{{ original_output }}</div>
        </div>
        
        {% if obfuscated_output and obfuscated_output != original_output %}
        <div class="section">
            <div class="label">🔒 What Was Sent to AI (Obfuscated)</div>
            <div class="original-alert" style="border-left: 3px solid #73bf69;">{{ obfuscated_output }}</div>
        </div>
        {% endif %}
        
        {% if obfuscation_mapping and show_mapping %}
        <div class="section">
            <div class="label">Obfuscation Mapping</div>
            <div class="obfuscation-map">
                {% for category, mappings in obfuscation_mapping.items() %}
                {% if mappings and category != 'secrets_count' %}
                <div><strong>{{ category }}:</strong> {{ mappings }}</div>
                {% endif %}
                {% endfor %}
            </div>
        </div>
        {% endif %}
        
        <div class="card {{ severity_class }}">
            <div class="section">
                <div class="label">Attack Vector</div>
                <div class="value">{{ analysis.attack_vector or 'N/A' }}</div>
            </div>
            
            <div class="section">
                <div class="label">MITRE ATT&CK</div>
                <div class="value">
                    {% if analysis.mitre_attack %}
                    <span class="mitre-badge">{{ analysis.mitre_attack.tactic or 'Unknown' }}</span>
                    <span class="mitre-badge">{{ analysis.mitre_attack.technique_id or 'Unknown' }} - {{ analysis.mitre_attack.technique_name or '' }}</span>
                    {% if analysis.mitre_attack.sub_technique %}
                    <span class="mitre-badge">{{ analysis.mitre_attack.sub_technique }}</span>
                    {% endif %}
                    {% else %}
                    N/A
                    {% endif %}
                </div>
            </div>
            
            <div class="section">
                <div class="label">Risk Assessment</div>
                <div class="value">
                    {% if analysis.risk %}
                    <span class="severity-badge severity-{{ (analysis.risk.severity or 'medium')|lower }}">
                        {{ analysis.risk.severity or 'Unknown' }}
                    </span>
                    <span style="margin-left: 10px;">Confidence: {{ analysis.risk.confidence or 'Unknown' }}</span>
                    <p style="margin-top: 10px; color: #b0b0b0;">{{ analysis.risk.impact or '' }}</p>
                    {% else %}
                    N/A
                    {% endif %}
                </div>
            </div>
        </div>
        
        <h2>🛡️ Mitigations</h2>
        <div class="card">
            {% if analysis.mitigations %}
                {% if analysis.mitigations.immediate %}
                <div class="mitigation-category">⚡ Immediate Actions</div>
                <ul class="mitigation-list">
                    {% for item in analysis.mitigations.immediate %}
                    <li>{{ item }}</li>
                    {% endfor %}
                </ul>
                {% endif %}
                
                {% if analysis.mitigations.short_term %}
                <div class="mitigation-category">📅 Short-term</div>
                <ul class="mitigation-list">
                    {% for item in analysis.mitigations.short_term %}
                    <li>{{ item }}</li>
                    {% endfor %}
                </ul>
                {% endif %}
                
                {% if analysis.mitigations.long_term %}
                <div class="mitigation-category">🎯 Long-term</div>
                <ul class="mitigation-list">
                    {% for item in analysis.mitigations.long_term %}
                    <li>{{ item }}</li>
                    {% endfor %}
                </ul>
                {% endif %}
            {% else %}
            <p>No mitigation recommendations available.</p>
            {% endif %}
        </div>
        
        <h2>🤔 False Positive Assessment</h2>
        <div class="false-positive">
            {% if analysis.false_positive %}
            <p class="fp-likelihood fp-{{ (analysis.false_positive.likelihood or 'medium')|lower }}">
                Likelihood: {{ analysis.false_positive.likelihood or 'Unknown' }}
            </p>
            {% if analysis.false_positive.common_causes %}
            <p style="margin-top: 10px;"><strong>Common legitimate causes:</strong></p>
            <ul style="margin-top: 5px; padding-left: 20px;">
                {% for cause in analysis.false_positive.common_causes %}
                <li>{{ cause }}</li>
                {% endfor %}
            </ul>
            {% endif %}
            {% else %}
            <p>No false positive assessment available.</p>
            {% endif %}
        </div>
        
        {% if analysis.investigate %}
        <h2>🔍 Investigation Steps</h2>
        <ol class="investigate-list">
            {% for step in analysis.investigate %}
            <li>{{ step }}</li>
            {% endfor %}
        </ol>
        {% endif %}
        
        <h2>📝 Summary</h2>
        <div class="card">
            <p>{{ analysis.summary or 'No summary available.' }}</p>
        </div>
        
        {% if aib_context and aib_context.node %}
        <h2>🗺️ Asset Context (AIB)</h2>
        <div class="card">
            <div class="section">
                <div class="label">Asset ID</div>
                <div class="value" style="font-family: monospace;">{{ aib_context.node_id }}</div>
            </div>
            {% set meta = aib_context.node.get('metadata') or aib_context.node.get('properties') or {} %}
            {% for key in ['environment', 'team', 'criticality', 'owner', 'service'] %}
            {% if meta.get(key) %}
            <div class="section">
                <div class="label">{{ key|title }}</div>
                <div class="value">{{ meta[key] }}</div>
            </div>
            {% endif %}
            {% endfor %}
            {% if aib_context.blast_radius %}
            {# AIB returns affected_nodes as a count; older versions only a nodes list. #}
            {% set br = aib_context.blast_radius %}
            {% set affected = br.get('affected_nodes') %}
            {% if affected is not number %}{% set affected = (affected or br.get('nodes') or [])|length %}{% endif %}
            {% if affected %}
            <div class="section">
                <div class="label">Blast Radius</div>
                <div class="value">{{ affected }} downstream assets</div>
            </div>
            {% endif %}
            {% endif %}
            {% if aib_context.audit_findings %}
            <div class="section">
                <div class="label">Pre-existing Audit Findings</div>
                <ul class="mitigation-list">
                    {% for f in aib_context.audit_findings %}
                    <li>{{ f.get('title') or f.get('finding') or f if f is mapping else f }}</li>
                    {% endfor %}
                </ul>
            </div>
            {% endif %}
        </div>
        {% endif %}

        {% if show_mapping and obfuscation_mapping %}
        <h2>🔐 Obfuscation Mapping</h2>
        <div class="card">
            <p style="margin-bottom: 10px; color: #8e8e8e;">
                The following sensitive data was replaced with tokens:
            </p>
            <div class="obfuscation-map">
                <pre>{{ obfuscation_mapping | tojson(indent=2) }}</pre>
            </div>
        </div>
        {% endif %}
        
        {% endif %}
        
        <div class="footer">
            Analyzed by SIB (SIEM in a Box) • {{ timestamp }}
        </div>
    </div>
</body>
</html>
"""

# ==================== Cache Functions ====================

def normalize_output(output: str) -> str:
    """Normalize alert output for consistent cache keys.
    
    Strips timestamps, PIDs, UIDs, and other varying numeric fields
    so that alerts from the same rule with different specifics share a
    cache key. File paths are kept as-is since they carry important context.
    """
    # Normalize whitespace
    normalized = ' '.join(output.split())
    # Remove common timestamp patterns that make each event unique
    # ISO format: 2026-01-09T12:34:56.789Z or with offset +0000
    normalized = re.sub(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{4})?', '[TIME]', normalized)
    # Unix timestamp: 1234567890 or 1234567890.123
    normalized = re.sub(r'\b\d{10,13}(\.\d+)?\b', '[TIMESTAMP]', normalized)
    # Common date formats
    normalized = re.sub(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}', '[TIME]', normalized)
    # Normalize per-event numeric IDs (pid=12345, etc.). Identity fields --
    # user_uid, user_loginuid, container_id, IP addresses and ports -- are
    # kept: they say which user, workload or peer this is, and with
    # obfuscation at "minimal" nothing else in the key would tell them apart.
    normalized = re.sub(r'\b(pid|ppid|gid|tid|res)=\d+', r'\1=[ID]', normalized)
    return normalized


# Bump when the key's inputs change, so entries keyed the old way are never
# served for a request keyed the new way.
CACHE_KEY_VERSION = 2

# Keys this module writes ("v2-" + 32 hex) and older ones (16 hex). Anything
# else in a URL is refused before it gets near the filesystem.
_CACHE_KEY_RE = re.compile(r'^(?:v\d+-)?[a-f0-9]{16,64}$')


def _obfuscation_level() -> str:
    return config.get('analysis', {}).get('obfuscation_level', 'standard')


def get_cache_key(output: str, rule: str, priority: str = 'Unknown',
                  hostname: str = 'Unknown') -> str:
    """Generate a cache key for one alert.

    Alerts that differ only in timestamps, PIDs and the like share a key
    (dedup). Everything a cached page shows that comes from the alert itself
    must match, though: rule, priority, host, and every value the obfuscator
    gives a token to (IPs, users, container IDs, host names...), since the
    page shows that mapping. Hashing the alert's own obfuscation mapping
    puts those values in the key whatever the normalizer strips.
    """
    alert = {
        'output': output,
        '_labels': {'rule': rule, 'priority': priority, 'hostname': hostname},
    }
    level = _obfuscation_level()
    _, mapping = obfuscate_alert(alert, level)
    content = json.dumps(
        [CACHE_KEY_VERSION, level, rule, priority, hostname,
         normalize_output(output), mapping],
        sort_keys=True, separators=(',', ':'), default=str,
    )
    return f"v{CACHE_KEY_VERSION}-" + hashlib.sha256(content.encode()).hexdigest()[:32]


def _is_expired(data: dict) -> bool:
    """True if the entry is older than CACHE_TTL.

    An entry without a readable timestamp counts as expired: it could
    otherwise never age out.
    """
    try:
        cached_dt = datetime.fromisoformat(data.get('timestamp') or '')
        now = datetime.now(cached_dt.tzinfo) if cached_dt.tzinfo else datetime.now()
        return (now - cached_dt).total_seconds() > CACHE_TTL
    except (ValueError, TypeError):
        return True


def _read_cache_file(cache_file: Path) -> dict | None:
    """A fresh, readable cache entry, or None. Never writes."""
    try:
        with open(cache_file) as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        logger.debug("Skipping unreadable cache file %s: %s", cache_file.name, e)
        return None
    if not isinstance(data, dict) or _is_expired(data):
        return None
    return data


def _write_cache_file(cache_file: Path, data: dict) -> None:
    """Write via a temp file, so a reader never sees half an entry."""
    # A unique name per call: threads of one process share a PID.
    fd, tmp_name = tempfile.mkstemp(dir=cache_file.parent,
                                    prefix=f".{cache_file.stem}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, indent=2, default=str)
        os.replace(tmp, cache_file)
    finally:
        tmp.unlink(missing_ok=True)


def read_cached_analysis(cache_key: str) -> dict | None:
    """A fresh cache entry by key, read-only (for history views)."""
    if not _CACHE_KEY_RE.match(cache_key or ''):
        return None
    return _read_cache_file(CACHE_DIR / f"{cache_key}.json")


def get_cached_analysis(cache_key: str, rule: str | None = None,
                        priority: str | None = None,
                        hostname: str | None = None) -> dict | None:
    """Retrieve a fresh cache entry for a new occurrence of an alert.

    Returns None if the entry is missing, expired, or was stored for a
    different rule, priority or host. Increments the dedup hit counter on
    a hit; history views use read_cached_analysis instead.
    """
    data = read_cached_analysis(cache_key)
    if data is None:
        return None
    for field, want in (('rule', rule), ('priority', priority), ('hostname', hostname)):
        if want is not None and data.get(field) != want:
            logger.info("Cache entry %s is for another %s; not serving it", cache_key, field)
            return None
    data['dedup_count'] = data.get('dedup_count', 1) + 1
    data['last_seen'] = datetime.now().isoformat()
    try:
        _write_cache_file(CACHE_DIR / f"{cache_key}.json", data)
    except OSError as e:
        logger.warning(f"Failed to update cache hit counter: {e}")
    return data


# One AIB bridge for the whole process: it keeps a TTL cache of AIB lookups,
# which a bridge built per request would never hit. The analyzer itself stays
# per request (its provider keeps per-call state).
_shared_aib_client = None
_shared_aib_ready = False


def new_analyzer() -> AlertAnalyzer:
    """An AlertAnalyzer for one request, sharing the process-wide AIB bridge."""
    global _shared_aib_client, _shared_aib_ready
    analyzer = AlertAnalyzer(config)
    if _shared_aib_ready:
        analyzer.aib_client = _shared_aib_client
    else:
        _shared_aib_client, _shared_aib_ready = analyzer.aib_client, True
    return analyzer


def save_to_cache(cache_key: str, result: dict, original_output: str, rule: str, priority: str, hostname: str):
    """Save analysis result to cache with dedup tracking."""
    cache_file = CACHE_DIR / f"{cache_key}.json"
    cache_data = {
        'cache_key': cache_key,
        'timestamp': datetime.now().isoformat(),
        'original_output': original_output,
        'rule': rule,
        'priority': priority,
        'hostname': hostname,
        'analysis': result.get('analysis', {}),
        'obfuscated_output': result.get('obfuscated_alert', {}).get('output', '') if isinstance(result.get('obfuscated_alert'), dict) else '',
        'obfuscation_mapping': result.get('obfuscation_mapping', {}),
        'aib_context': result.get('aib_context', {}),
        'dedup_count': 1,
        'last_seen': datetime.now().isoformat(),
    }
    try:
        _write_cache_file(cache_file, cache_data)
        logger.info(f"Cached analysis: {cache_key}")
    except Exception as e:
        logger.warning(f"Failed to save cache: {e}")


def list_cached_analyses(limit: int | None = 50) -> list:
    """List fresh cached analyses, most recent first. Read-only.

    Expired and unreadable entries are dropped before the limit is applied,
    so the list holds exactly what the detail view would serve.
    """
    def mtime(f: Path) -> float:
        try:
            return f.stat().st_mtime
        except OSError:
            return 0.0

    cache_files = sorted(CACHE_DIR.glob("*.json"), key=mtime, reverse=True)
    results = []
    for cache_file in cache_files:
        if limit is not None and len(results) >= limit:
            break
        # The link uses the file name, which is what the detail view reads.
        if not _CACHE_KEY_RE.match(cache_file.stem):
            continue
        data = _read_cache_file(cache_file)
        if data is None:
            continue
        analysis = data.get('analysis') if isinstance(data.get('analysis'), dict) else {}
        risk = analysis.get('risk') if isinstance(analysis.get('risk'), dict) else {}
        results.append({
            'cache_key': cache_file.stem,
            'timestamp': data.get('timestamp'),
            'rule': data.get('rule'),
            'priority': data.get('priority'),
            'hostname': data.get('hostname'),
            'severity': risk.get('severity', 'unknown'),
            'dedup_count': data.get('dedup_count', 1),
            'last_seen': data.get('last_seen'),
        })
    return results


@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint."""
    return jsonify({'status': 'healthy', 'service': 'sib-analysis-api'})


@app.route('/api/health/all', methods=['GET'])
@require_token
def health_all():
    """Aggregate health check for all SIB services.

    Returns structured JSON with the status of every SIB component.
    Uses Docker-internal hostnames (sib-*) by default; override with
    query params if running outside Docker.
    """
    timeout = float(request.args.get('timeout', 3))
    results = {}

    checks = {
        'falcosidekick': {
            'url': os.environ.get('SIDEKICK_HEALTH_URL', 'http://sib-sidekick:2801/healthz'),
        },
        'grafana': {
            'url': os.environ.get('GRAFANA_HEALTH_URL', 'http://sib-grafana:3000/api/health'),
        },
    }

    # Stack-aware storage checks
    stack = os.environ.get('STACK', config.get('storage', {}).get('backend', 'loki'))
    if stack in ('vm', 'victorialogs'):
        checks['victorialogs'] = {
            'url': os.environ.get('VICTORIALOGS_HEALTH_URL', 'http://sib-victorialogs:9428/health'),
        }
        checks['victoriametrics'] = {
            'url': os.environ.get('VICTORIAMETRICS_HEALTH_URL', 'http://sib-victoriametrics:8428/health'),
        }
    else:
        checks['loki'] = {
            'url': os.environ.get('LOKI_HEALTH_URL', 'http://sib-loki:3100/ready'),
        }
        checks['prometheus'] = {
            'url': os.environ.get('PROMETHEUS_HEALTH_URL', 'http://sib-prometheus:9090/-/ready'),
        }

    import requests as http_client
    for name, check in checks.items():
        try:
            r = http_client.get(check['url'], timeout=timeout)
            results[name] = {
                'status': 'healthy' if r.ok else 'unhealthy',
                'code': r.status_code,
            }
        except http_client.ConnectionError:
            results[name] = {'status': 'unreachable'}
        except http_client.Timeout:
            results[name] = {'status': 'timeout'}
        except Exception as e:
            results[name] = {'status': 'error', 'detail': str(e)}

    # Self (analysis API) is healthy if we're serving this request
    results['analysis'] = {'status': 'healthy'}

    # Determine overall status
    statuses = [s['status'] for s in results.values()]
    if all(s == 'healthy' for s in statuses):
        overall = 'healthy'
    elif any(s == 'healthy' for s in statuses):
        overall = 'degraded'
    else:
        overall = 'unhealthy'

    return jsonify({
        'status': overall,
        'stack': stack,
        'services': results,
        'checked_at': datetime.now().isoformat(),
    })


@app.route('/api/analyze', methods=['POST'])
@require_token
def analyze_api():
    """
    API endpoint for analyzing an alert.
    
    Request body:
        {
            "alert": "alert output text",
            "rule": "rule name",
            "priority": "Critical",
            "hostname": "host",
            "store": true/false
        }
    
    Returns JSON analysis result.
    """
    try:
        data = request.get_json()
        if not data or 'alert' not in data:
            return jsonify({'error': 'Missing alert data'}), 400
        
        # Build alert object
        alert = {
            'output': data.get('alert'),
            '_labels': {
                'rule': data.get('rule', 'Unknown'),
                'priority': data.get('priority', 'Unknown'),
                'hostname': data.get('hostname', 'Unknown'),
            },
            '_timestamp': datetime.now()
        }
        
        # Analyze
        analyzer = new_analyzer()
        result = analyzer.analyze_alert(alert, dry_run=False)
        
        # Optionally store in log backend
        if data.get('store', False):
            analyzer.store_analysis(result)
        
        return jsonify({
            'success': True,
            'analysis': result.get('analysis', {}),
            'obfuscation_mapping': result.get('obfuscation_mapping', {}),
            'aib_context': result.get('aib_context', {}),
        })
        
    except Exception as e:
        logger.exception("Analysis failed")
        return jsonify({'error': str(e)}), 500


@app.route('/analyze', methods=['GET'])
@require_token
def analyze_page():
    """
    Web page for analyzing an alert (called from Grafana data link).
    
    Query params:
        - output: URL-encoded alert output
        - rule: rule name
        - priority: alert priority
        - hostname: source hostname
        - store: whether to store result (default: true)
    """
    try:
        output = request.args.get('output', '')
        rule = request.args.get('rule', 'Unknown')
        priority = request.args.get('priority', 'Unknown')
        hostname = request.args.get('hostname', 'Unknown')
        store = request.args.get('store', 'true').lower() == 'true'
        show_mapping = request.args.get('show_mapping', 'false').lower() == 'true'
        
        if not output:
            return render_template_string(ANALYSIS_TEMPLATE,
                error="No alert output provided. Use ?output=... parameter.",
                analysis={},
                original_output='',
                obfuscated_output='',
                severity_class='',
                obfuscation_mapping={},
                aib_context={},
                show_mapping=False,
                timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                cached=False
            )
        
        # Check cache first
        cache_key = get_cache_key(output, rule, priority, hostname)
        cached_result = get_cached_analysis(cache_key, rule, priority, hostname)
        
        if cached_result:
            # Return cached analysis
            analysis = cached_result.get('analysis', {})
            risk = analysis.get('risk', {})
            severity = (risk.get('severity') or 'medium').lower()
            severity_class = severity if severity in ['critical', 'high', 'medium', 'low'] else 'medium'
            
            return render_template_string(ANALYSIS_TEMPLATE,
                error=None,
                analysis=analysis,
                original_output=output,
                obfuscated_output=cached_result.get('obfuscated_output', ''),
                severity_class=severity_class,
                obfuscation_mapping=cached_result.get('obfuscation_mapping', {}),
                aib_context=cached_result.get('aib_context', {}),
                show_mapping=show_mapping,
                timestamp=cached_result.get('timestamp', 'cached'),
                cached=True
            )
        
        # Build alert object
        alert = {
            'output': output,
            '_labels': {
                'rule': rule,
                'priority': priority,
                'hostname': hostname,
            },
            '_timestamp': datetime.now()
        }
        
        # Analyze
        analyzer = new_analyzer()
        result = analyzer.analyze_alert(alert, dry_run=False)
        
        # Store in log backend if requested
        if store and 'error' not in result.get('analysis', {}):
            try:
                analyzer.store_analysis(result)
            except Exception as e:
                logger.warning(f"Failed to store analysis: {e}")
        
        # Save to cache, but not a failure: a rate limit or timeout would
        # otherwise be served for this alert for the whole cache TTL.
        if 'error' not in result.get('analysis', {}):
            save_to_cache(cache_key, result, output, rule, priority, hostname)
        
        # Determine severity class for styling
        analysis = result.get('analysis', {})
        risk = analysis.get('risk', {})
        severity = (risk.get('severity') or 'medium').lower()
        severity_class = severity if severity in ['critical', 'high', 'medium', 'low'] else 'medium'
        
        # Get obfuscated output
        obfuscated_alert = result.get('obfuscated_alert', {})
        obfuscated_output = obfuscated_alert.get('output', '') if isinstance(obfuscated_alert, dict) else str(obfuscated_alert)
        
        return render_template_string(ANALYSIS_TEMPLATE,
            error=None,
            analysis=analysis,
            original_output=output,
            obfuscated_output=obfuscated_output,
            severity_class=severity_class,
            obfuscation_mapping=result.get('obfuscation_mapping', {}),
            aib_context=result.get('aib_context', {}),
            show_mapping=show_mapping,
            timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            cached=False
        )

    except Exception as e:
        logger.exception("Analysis page failed")
        return render_template_string(ANALYSIS_TEMPLATE,
            error=str(e),
            analysis={},
            original_output=request.args.get('output', ''),
            obfuscated_output='',
            severity_class='',
            obfuscation_mapping={},
            aib_context={},
            show_mapping=False,
            timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            cached=False
        )


@app.route('/history', methods=['GET'])
@require_token
def history_page():
    """List all cached analyses."""
    analyses = list_cached_analyses(limit=100)
    tq = token_qs()

    rows = ""
    for a in analyses:
        severity = escape(a.get('severity', 'unknown'))
        severity_color = {'critical': '#f2495c', 'high': '#ff9830', 'medium': '#fade2a', 'low': '#73bf69'}.get(str(severity), '#8e8e8e')
        rows += f"""
        <tr onclick="window.location='/history/{escape(a['cache_key'])}{tq}'" style="cursor: pointer;">
            <td>{escape(a.get('timestamp', '')[:19])}</td>
            <td>{escape(a.get('rule', ''))}</td>
            <td>{escape(a.get('priority', ''))}</td>
            <td style="color: {severity_color}; font-weight: bold;">{severity}</td>
            <td>{escape(a.get('hostname', ''))}</td>
            <td>{a.get('dedup_count', 1)}</td>
        </tr>"""
    
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Analysis History - SIB</title>
        <style>
            body {{ font-family: -apple-system, sans-serif; background: #111217; color: #d8d9da; padding: 40px; }}
            h1 {{ color: #ff9830; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
            th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #2c3235; }}
            th {{ background: #1f2129; color: #73bf69; }}
            tr:hover {{ background: #1f2129; }}
            a {{ color: #3274d9; text-decoration: none; }}
            .back {{ margin-bottom: 20px; }}
        </style>
    </head>
    <body>
        <div class="back"><a href="/{tq}">← Back to API</a></div>
        <h1>📜 Analysis History</h1>
        <p>{len(analyses)} cached analyses</p>
        <table>
            <tr><th>Timestamp</th><th>Rule</th><th>Priority</th><th>AI Severity</th><th>Hostname</th><th>Seen</th></tr>
            {rows}
        </table>
    </body>
    </html>
    """


@app.route('/history/<cache_key>', methods=['GET'])
@require_token
def history_detail(cache_key: str):
    """View a cached analysis (read-only: viewing is not a new occurrence)."""
    cached = read_cached_analysis(cache_key)
    if not cached:
        return "Analysis not found", 404
    
    analysis = cached.get('analysis', {})
    risk = analysis.get('risk', {})
    severity = (risk.get('severity') or 'medium').lower()
    severity_class = severity if severity in ['critical', 'high', 'medium', 'low'] else 'medium'
    
    return render_template_string(ANALYSIS_TEMPLATE,
        error=None,
        analysis=analysis,
        original_output=cached.get('original_output', ''),
        obfuscated_output=cached.get('obfuscated_output', ''),
        severity_class=severity_class,
        obfuscation_mapping=cached.get('obfuscation_mapping', {}),
        aib_context=cached.get('aib_context', {}),
        show_mapping=False,
        timestamp=cached.get('timestamp', 'cached'),
        cached=True
    )


@app.route('/api/history', methods=['GET'])
@require_token
def api_history():
    """API endpoint to list cached analyses."""
    limit = request.args.get('limit', 50, type=int)
    limit = max(1, min(limit if limit is not None else 50, 1000))
    return jsonify(list_cached_analyses(limit=limit))


@app.route('/', methods=['GET'])
@require_token
def index():
    """Home page with API documentation."""
    cached_count = len(list_cached_analyses(limit=None))
    tq = token_qs()
    auth_note = (
        "<p>🔐 All endpoints except <code>/health</code> require a token, passed as "
        "<code>Authorization: Bearer &lt;token&gt;</code> or <code>?token=&lt;token&gt;</code>. "
        "Find it in <code>ANALYSIS_API_TOKEN</code> in your <code>.env</code>.</p>"
        if API_TOKEN else
        "<p>⚠️ <strong>This API is unauthenticated.</strong> Set <code>ANALYSIS_API_TOKEN</code> "
        "in <code>.env</code> and re-run <code>make install-analysis</code>.</p>"
    )
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>SIB Analysis API</title>
        <style>
            body {{ font-family: -apple-system, sans-serif; background: #111217; color: #d8d9da; padding: 40px; }}
            h1 {{ color: #ff9830; }}
            h2 {{ color: #73bf69; margin-top: 30px; }}
            code {{ background: #2a2d35; padding: 2px 8px; border-radius: 4px; }}
            pre {{ background: #1f2129; padding: 20px; border-radius: 8px; overflow-x: auto; }}
            a {{ color: #3274d9; }}
            .stat {{ display: inline-block; background: #1f2129; padding: 15px 25px; border-radius: 8px; margin-right: 15px; }}
            .stat-value {{ font-size: 2em; color: #73bf69; }}
            .stat-label {{ color: #8e8e8e; }}
        </style>
    </head>
    <body>
        <h1>🛡️ SIB Analysis API</h1>
        <p>AI-powered security alert analysis with privacy protection.</p>
        {auth_note}

        <div style="margin: 30px 0;">
            <div class="stat">
                <div class="stat-value">{cached_count}</div>
                <div class="stat-label">Cached Analyses</div>
            </div>
            <a href="/history{tq}" style="background: #3274d9; color: white; padding: 15px 25px; border-radius: 8px; text-decoration: none;">📜 View History</a>
        </div>
        
        <h2>Endpoints</h2>
        
        <h3>GET /analyze</h3>
        <p>Analyze an alert and display results in a web page (for Grafana data links).</p>
        <pre>GET /analyze?output=&lt;alert_text&gt;&amp;rule=&lt;rule_name&gt;&amp;priority=&lt;priority&gt;&amp;hostname=&lt;host&gt;</pre>
        
        <h3>GET /history</h3>
        <p>View all cached analyses.</p>
        
        <h3>POST /api/analyze</h3>
        <p>Analyze an alert and return JSON results.</p>
        <pre>{{
    "alert": "alert output text",
    "rule": "rule name",
    "priority": "Critical",
    "hostname": "host",
    "store": true
}}</pre>
        
        <h3>GET /health</h3>
        <p>Health check endpoint.</p>
        
        <h3>GET /api/health/all</h3>
        <p>Aggregate health check for all SIB services. Returns JSON with status of every component.</p>
        
        <h2>Grafana Integration</h2>
        <p>Add a data link to your log panels:</p>
        <pre>http://{request.host}/analyze?output=${{__value.raw}}&amp;rule=${{__data.fields.rule}}&amp;priority=${{__data.fields.priority}}&amp;hostname=${{__data.fields.hostname}}{escape(tq.replace('?', '&'))}</pre>
    </body>
    </html>
    """


if __name__ == '__main__':
    import argparse
    
    parser = argparse.ArgumentParser(description='SIB Analysis API')
    parser.add_argument('--host', default='0.0.0.0', help='Host to bind to')
    parser.add_argument('--port', '-p', type=int, default=5000, help='Port to bind to')
    parser.add_argument('--debug', '-d', action='store_true', help='Enable debug mode')
    
    args = parser.parse_args()
    
    print(f"🛡️  SIB Analysis API starting on http://{args.host}:{args.port}")
    print(f"📊 Grafana data link URL: http://localhost:{args.port}/analyze?output={{alert}}")
    
    app.run(host=args.host, port=args.port, debug=args.debug)
