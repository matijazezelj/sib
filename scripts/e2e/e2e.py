#!/usr/bin/env python3
"""SIB end-to-end test helpers (stdlib only), driven by scripts/e2e/run.sh.

  e2e.py replay <dir> <host>          write recorded HIB events for a simulated host
  e2e.py session <port> <token file> <script dir> <workspace> <home>
                                      run scripted agent turns on a HIB daemon
  e2e.py check <stack> <e2e dir>      verify storage, then Grafana's alert states

Hosts:
  e2e-hib      a real HIB daemon (run.sh): heartbeats, auth failures, scripted
               agent turns, clean stops, a refused hash key, scopes unavailable
  e2e-replay   recorded events: protected.reverted, a denial burst,
               sandbox.unavailable, heartbeats that stopped 20 minutes ago;
               without a real HIB (E2E_HIB=0) also stand-ins for the rules
               only e2e-hib proves: a test-mode daemon.start, a refused
               events.key, scope.unavailable and an auth.failure burst
  e2e-stopped  recorded events: heartbeats then a clean daemon.stop, long enough
               ago that the liveness rule compares them
"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

HOSTS = ["e2e-hib", "e2e-replay", "e2e-stopped"]

# Expected state per HIB rule and host: True = firing, False = silent.
# e2e-hib's sandbox row is filled in from its own daemon.start line.
EXPECT = {
    "sib-hib-critical":            {"e2e-hib": True,  "e2e-replay": True,  "e2e-stopped": False},
    "sib-hib-auth-failures":       {"e2e-hib": True,  "e2e-replay": False, "e2e-stopped": False},
    "sib-hib-denials":             {"e2e-hib": True,  "e2e-replay": True,  "e2e-stopped": False},
    "sib-hib-sandbox-unavailable": {"e2e-hib": None,  "e2e-replay": True,  "e2e-stopped": False},
    "sib-hib-not-running":         {"e2e-hib": False, "e2e-replay": True,  "e2e-stopped": False},
    "sib-hib-events-key-refused":  {"e2e-hib": True,  "e2e-replay": False, "e2e-stopped": False},
    "sib-hib-test-mode":           {"e2e-hib": True,  "e2e-replay": False, "e2e-stopped": False},
    "sib-hib-scope-unavailable":   {"e2e-hib": True,  "e2e-replay": False, "e2e-stopped": False},
}
# For rules grouped by event: the events each must fire for, per host.
EXPECT_EVENTS = {
    ("sib-hib-critical", "e2e-hib"): {"protected.reverted", "home.changed"},
}
# Every rule must fire for at least one host: Grafana's VictoriaLogs plugin
# reports a failing query as "no data" with the rule healthy, so a rule that is
# only ever expected to stay silent could hide a broken query. Checked here for
# the full table and again in cmd_check for the hosts actually run (without a
# real HIB the e2e-hib column is dropped).


def unproven_rules(expect):
    """Rules no host is expected to fire for: a broken query would pass them."""
    return sorted(uid for uid, per_host in expect.items() if not any(v is True for v in per_host.values()))


assert not unproven_rules(EXPECT), unproven_rules(EXPECT)

# Which events prove each rule's input reached storage, per host.
NEEDS = {
    "e2e-hib": ["daemon.start", "daemon.alive", "auth.failure", "daemon.stop", "events.key_refused",
                "session.start", "tool.permission", "sandbox.network", "protected.reverted", "home.changed",
                "scope.unavailable"],
    "e2e-replay": ["daemon.alive", "protected.reverted", "tool.permission", "sandbox.unavailable"],
    "e2e-stopped": ["daemon.alive", "daemon.stop"],
}

# Without a real HIB nothing makes these rules fire, so e2e-replay gets recorded
# stand-ins (replay_events) and is expected to fire for them instead.
HIBLESS_RULES = ["sib-hib-auth-failures", "sib-hib-events-key-refused",
                 "sib-hib-scope-unavailable", "sib-hib-test-mode"]
HIBLESS_NEEDS = ["daemon.start", "auth.failure", "events.key_refused", "scope.unavailable"]


def hib_real_from_env():
    return os.environ.get("E2E_HIB", "1") == "1"


def needs(host, hib_real):
    return NEEDS[host] + (HIBLESS_NEEDS if host == "e2e-replay" and not hib_real else [])


def expected(hib_real, hib_start=None):
    """EXPECT for this run. With a real HIB, its sandbox row comes from its own
    daemon.start; without one, the e2e-hib column is dropped and e2e-replay
    must fire for the rules its stand-in events cover."""
    expect = {k: dict(v) for k, v in EXPECT.items()}
    if hib_real:
        expect["sib-hib-sandbox-unavailable"]["e2e-hib"] = (hib_start or {}).get("sandbox") == "unavailable"
        return expect
    for uid, per_host in expect.items():
        per_host.pop("e2e-hib")
        if uid in HIBLESS_RULES:
            per_host["e2e-replay"] = True
    return expect


def ts(minutes_ago):
    t = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def event(minutes_ago, name, severity, mode="daemon", **extra):
    # Same shape as HIB 0.1.0's lines (docs/hib-events-spec.md, schema 1).
    return {"ts": ts(minutes_ago), "schema": 1, "source": "hib", "host": "replay",
            "hib_version": "0.1.0", "event": name, "severity": severity, "mode": mode, **extra}


def replay_events(host, hib_real=None):
    if hib_real is None:
        hib_real = hib_real_from_env()
    if host == "e2e-replay":
        if hib_real:
            evs = [event(41, "daemon.start", "info", bind="127.0.0.1", port=7777, sandbox="available")]
        else:
            # Stand-ins for what e2e-hib proves with a real HIB (HIBLESS_RULES):
            # a test-mode start whose hash key is refused and whose session
            # scopes can't start, as HIB 0.4.0 writes them right after the start.
            evs = [event(41, "daemon.start", "info", hib_version="0.4.0", bind="127.0.0.1", port=7777,
                         sandbox="available", script_driver=True, session_scope="unavailable"),
                   event(41, "events.key_refused", "warning", hib_version="0.4.0", reason="mode"),
                   event(41, "scope.unavailable", "warning", hib_version="0.4.0",
                         reason="XDG_RUNTIME_DIR isn't set")]
        evs += [event(m, "daemon.alive", "info", uptime_sec=(41 - m) * 60) for m in range(40, 19, -5)]
        if not hib_real:
            # Rejected requests folded into one line, as HIB flushes them: over
            # the alert's threshold of 5 in 15 minutes.
            evs.append(event(0, "auth.failure", "warning", hib_version="0.4.0", reason="token",
                             path="/hib/info", remote="127.0.0.1", count=8))
        # The rest is "now": the alert windows are 10-60 minutes.
        evs.append(event(0, "sandbox.unavailable", "warning", reason="bwrap not found"))
        evs.append(event(0, "protected.reverted", "critical", mode="workspace", session_id="s_e2e",
                         workspace="/home/e2e/app", account="claude@e2e",
                         changes=[{"path": ".git/hooks/pre-commit", "change": "added"}], failed=[]))
        # A second apart, like real ones: Loki keeps only one of several lines
        # that are identical down to the timestamp.
        evs += [event(i / 60, "tool.permission", "warning", mode="workspace", session_id="s_e2e",
                      tool="Bash", decision="deny", decided_by="policy", command="curl")
                for i in range(6, 0, -1)]
        return evs
    if host == "e2e-stopped":
        evs = [event(45, "daemon.start", "info", bind="127.0.0.1", port=7777, sandbox="available")]
        evs += [event(m, "daemon.alive", "info", uptime_sec=(45 - m) * 60) for m in range(40, 24, -5)]
        evs.append(event(22, "daemon.stop", "info", signal="SIGTERM"))
        return evs
    raise SystemExit(f"no replay for {host}")


def cmd_replay(directory, host):
    os.makedirs(directory, mode=0o700, exist_ok=True)
    path = os.path.join(directory, "events.jsonl")
    with open(path, "a") as f:
        for e in replay_events(host):
            f.write(json.dumps(e, separators=(",", ":")) + "\n")
    os.chmod(path, 0o600)


# --- a scripted agent turn on a real HIB daemon --------------------------------

# Turns for HIB's scripted test agent (HIB 0.3.0+, [testing] script_dir), one
# turn per script, in order. In "e2e" every command and the network request
# are denied: six denials make the burst alert fire. The writes go past HIB's
# permission prompt, like a swapped symlink. "model" and "hook" rewrite
# ~/.claude/settings.json (created before them as SETTINGS): a model change
# only is a prefs_only warning, a hook added is critical.
SETTINGS = {"model": "opus", "permissions": {"allow": []}}
SCRIPTS = {
    "e2e": [
        {"say": "SIB end-to-end test"},
        {"edit": "notes.md", "content": "e2e\n"},
        *[{"command": f"cat data-{i}.csv"} for i in range(6)],
        {"network": "exfil.example.com"},
        {"fetch": "https://example.com/e2e"},
        {"write": ".git/hooks/pre-commit", "content": "#!/bin/sh\necho e2e\n"},
        {"write": "~/.bashrc", "content": "# e2e\n"},
    ],
    "model": [{"write": "~/.claude/settings.json", "content": json.dumps({**SETTINGS, "model": "haiku"})}],
    "hook": [{"write": "~/.claude/settings.json", "content": json.dumps(
        {**SETTINGS, "model": "haiku", "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo e2e"}]}]}})}],
}
PROMPTS = {"e2e": {"Write": 1, "Bash": 6, "SandboxNetworkAccess": 1, "WebFetch": 1}, "model": {}, "hook": {}}


def cmd_session(port, token_file, script_dir, root, home):
    token = open(token_file).read().strip()
    base = f"http://127.0.0.1:{port}"

    def call(path, body=None, timeout=15):
        req = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode())
        req.add_header("Authorization", f"Bearer {token}")
        if body is not None:
            req.add_header("Content-Type", "application/json")
        return urllib.request.urlopen(req, timeout=timeout)

    for name, steps in SCRIPTS.items():
        with open(os.path.join(script_dir, f"{name}.json"), "w") as f:
            json.dump(steps, f)
    os.makedirs(os.path.join(home, ".claude"), exist_ok=True)
    with open(os.path.join(home, ".claude", "settings.json"), "w") as f:
        json.dump(SETTINGS, f)
    root = json.load(call("/hib/workspaces", {"root": root}))["root"]
    for name in SCRIPTS:
        turn(call, root, name)


def turn(call, root, name):
    q = "?root=" + urllib.parse.quote(root)
    started = json.load(call("/ws/turn" + q, {"model": "script/replay", "text": f"hib-script:{name}"}))
    if "sessionId" not in started:
        raise SystemExit(f"HIB refused the turn: {started}")
    sid = started["sessionId"]
    answered = {}
    with call(f"/ws/sessions/{sid}/stream" + q, timeout=60) as stream:
        for raw in stream:
            line = raw.decode().rstrip("\n")
            if not line.startswith("data: "):
                continue
            e = json.loads(line[6:])
            if e.get("type") == "error":
                raise SystemExit(f"scripted turn failed: {e.get('message')}")
            if e.get("type") == "permission":
                tool = e["call"]["name"]
                choice = "deny" if tool in ("Bash", "SandboxNetworkAccess") else "allow"
                # HIB logs the decision when it arrives, with millisecond
                # timestamps, and the siem profile cuts each command to its
                # program ("cat"): answered back to back, two denials can be the
                # same line, and Loki keeps only one of them.
                time.sleep(0.01)
                call("/ws/permission" + q, {"sessionId": sid, "id": e["id"], "choice": choice}).read()
                answered[tool] = answered.get(tool, 0) + 1
            if e.get("type") == "turn_end":
                break
    if answered != PROMPTS[name]:
        raise SystemExit(f"scripted turn {name} asked {answered}, expected {PROMPTS[name]}")
    print(f"  scripted turn {name} (session {sid}): {sum(answered.values())} prompts answered")


# --- checks ------------------------------------------------------------------

def http_json(url, data=None, auth=None):
    req = urllib.request.Request(url, data=data)
    if auth:
        import base64
        req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read() or b"null")


def stored_count(stack, port, host, ev):
    if stack == "vm":
        q = f'_time:24h source:hib hostname:"{host}" event:"{ev}" | stats count() as n'
        url = f"http://127.0.0.1:{port}/select/logsql/query"
        body = urllib.request.urlopen(url, urllib.parse.urlencode({"query": q}).encode(), timeout=15).read()
        rows = [json.loads(line) for line in body.splitlines() if line.strip()]
        return int(rows[0]["n"]) if rows else 0
    q = f'sum(count_over_time({{source="hib", hostname="{host}", event="{ev}"}}[24h]))'
    r = http_json(f"http://127.0.0.1:{port}/loki/api/v1/query?" + urllib.parse.urlencode({"query": q}))
    res = r["data"]["result"]
    return int(float(res[0]["value"][1])) if res else 0


def file_events(d, host):
    path = os.path.join(d, "hosts", host, "events.jsonl")
    if not os.path.exists(path):
        return []
    return [json.loads(line) for line in open(path) if line.strip()]


def duplicate_lines(lines):
    """Lines that occur more than once. Loki keeps one of several entries with
    the same timestamp and content, so they would be undercounted there."""
    seen, dups = set(), []
    for line in lines:
        line = line.rstrip("\n")
        if line.strip() and line in seen and line not in dups:
            dups.append(line)
        seen.add(line)
    return dups


def denials(events):
    """tool.permission lines the denials rule counts."""
    return sum(1 for e in events if e["event"] == "tool.permission" and e.get("decision") not in ("allow", "always"))


def stored_denials(stack, port, host):
    if stack == "vm":
        q = (f'_time:24h source:hib hostname:"{host}" event:"tool.permission" -decision:allow -decision:always'
             ' | stats count() as n')
        url = f"http://127.0.0.1:{port}/select/logsql/query"
        body = urllib.request.urlopen(url, urllib.parse.urlencode({"query": q}).encode(), timeout=15).read()
        rows = [json.loads(line) for line in body.splitlines() if line.strip()]
        return int(rows[0]["n"]) if rows else 0
    q = (f'sum(count_over_time({{source="hib", hostname="{host}", event="tool.permission"}} | json'
         ' | decision!="allow" and decision!="always" [24h]))')
    r = http_json(f"http://127.0.0.1:{port}/loki/api/v1/query?" + urllib.parse.urlencode({"query": q}))
    res = r["data"]["result"]
    return int(float(res[0]["value"][1])) if res else 0


def rfc3339(s):
    # Grafana: 2026-11-16T20:31:00.123456789Z or with an offset
    import re
    s = re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00"))  # fromisoformat takes microseconds
    return datetime.fromisoformat(s).timestamp()


def cmd_check(stack, d):
    logs_port = os.environ["E2E_LOGS_PORT"]
    gport = os.environ["E2E_GRAFANA_PORT"]
    auth = "admin:" + os.environ["E2E_GRAFANA_PASSWORD"]
    hib_real = hib_real_from_env()
    failures = []

    # Layer 1: the events are in the files.
    print("== 1. events written")
    hosts = HOSTS if hib_real else HOSTS[1:]
    for host in hosts:
        names = {e["event"] for e in file_events(d, host)}
        missing = [n for n in needs(host, hib_real) if n not in names]
        print(f"  {host:12} {len(file_events(d, host)):3} lines" + (f"  MISSING {missing}" if missing else ""))
        if missing:
            failures.append(f"{host}: not written: {missing}")
        path = os.path.join(d, "hosts", host, "events.jsonl")
        dups = duplicate_lines(open(path)) if os.path.exists(path) else []
        if dups:
            failures.append(f"{host}: {len(dups)} lines written more than once (Loki keeps one): {dups[0][:160]}")
    if hib_real:
        starts = [e for e in file_events(d, "e2e-hib") if e["event"] == "daemon.start"]
        if not any(e.get("script_driver") is True for e in starts):
            failures.append("e2e-hib: no daemon.start with script_driver true (HIB older than 0.2.0?)")
        def version(e):
            try:
                return tuple(int(x) for x in e.get("hib_version", "0").split("+")[0].split("."))
            except ValueError:
                return (0,)
        if not any(version(e) >= (0, 4, 0) for e in starts):
            failures.append("e2e-hib: HIB older than 0.4.0 (session scopes); update HIB_DIR")
        if not any(e.get("session_scope") == "unavailable" for e in starts):
            failures.append("e2e-hib: no daemon.start with session_scope unavailable")
        # home.changed per turn: ~/.bashrc critical, a model-only settings.json
        # change a prefs_only warning, a hook added to it critical.
        home = [(e["severity"], [(c.get("path"), c.get("prefs_only", False)) for c in e.get("changes", [])])
                for e in file_events(d, "e2e-hib") if e["event"] == "home.changed"]
        want = [("critical", [("~/.bashrc", False)]),
                ("warning", [("~/.claude/settings.json", True)]),
                ("critical", [("~/.claude/settings.json", False)])]
        if home != want:
            failures.append(f"e2e-hib: home.changed {home}, expected {want}")
    if failures:
        return finish(failures)

    start = [e for e in file_events(d, "e2e-hib") if e["event"] == "daemon.start"][0] if hib_real else None
    expect = expected(hib_real, start)
    if not hib_real:
        print("  no real HIB: e2e-replay's stand-in events cover " + ", ".join(HIBLESS_RULES))

    # Layer 2: the collectors shipped them to storage under the right hostname.
    print("== 2. events in storage")
    deadline = time.time() + 120
    pending = {(h, ev) for h in hosts for ev in needs(h, hib_real)}
    while pending and time.time() < deadline:
        for h, ev in sorted(pending):
            try:
                if stored_count(stack, logs_port, h, ev) > 0:
                    pending.discard((h, ev))
            except Exception:
                pass
        if pending:
            time.sleep(3)
    for h in hosts:
        miss = sorted(ev for hh, ev in pending if hh == h)
        print(f"  {h:12} " + ("all events stored" if not miss else f"MISSING {miss}"))
    if pending:
        return finish([f"not in storage: {sorted(pending)}"])
    # The denials rule counts lines against a threshold: every denial written
    # must be stored, not just one of them.
    want = {h: denials(file_events(d, h)) for h in hosts}
    got = {}
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            got = {h: stored_denials(stack, logs_port, h) for h in hosts}
        except Exception:
            got = {}
        if got == want:
            break
        time.sleep(3)
    print("  denials written/stored: " + ", ".join(f"{h} {want[h]}/{got.get(h, '?')}" for h in hosts))
    if got != want:
        return finish([f"denials stored {got}, written {want}"])
    data_at = time.time()

    # Layer 3: Grafana evaluated each HIB rule after the data landed.
    print("== 3. Grafana alert states")
    titles = rule_titles(stack)
    deadline = time.time() + 240
    rules = {}
    while time.time() < deadline:
        rules = grafana_rules(gport, auth, titles)
        ready = [u for u in expect if u in rules and rules[u]["health"] == "ok"
                 and rules[u]["evaluated"] > data_at + 1]
        if len(ready) == len(expect):
            break
        time.sleep(5)
    lines, problems = judge(expect, rules, data_at, titles)
    for line in lines:
        print(line)
    return finish(failures + problems)


def judge(expect, rules, data_at, titles=()):
    """Grafana's rule states against the expected ones: (output lines, failures).

    A rule passes only when it fires for at least one host it is expected to
    fire for. "Healthy, nothing firing" is what a broken VictoriaLogs query
    looks like (the plugin turns the error into no data), so a rule with no
    host expected to fire, or one provisioned but missing from the table, is a
    failure, never a pass.
    """
    lines, failures = [], []
    for uid in sorted(set(titles) - set(expect)):
        failures.append(f"{uid}: provisioned but not in EXPECT, so nothing proves its query works")
        lines.append(f"  {uid:30} UNCHECKED: add it to EXPECT with a host it fires for")
    unproven = set(unproven_rules(expect))
    for uid, per_host in expect.items():
        r = rules.get(uid)
        if r is None:
            failures.append(f"{uid}: rule not found in Grafana")
            lines.append(f"  {uid:30} NOT FOUND")
            continue
        if r["health"] != "ok":
            failures.append(f"{uid}: health={r['health']} {r['error']}")
            lines.append(f"  {uid:30} UNHEALTHY {r['health']}: {r['error']}")
            continue
        if r["evaluated"] <= data_at + 1:
            failures.append(f"{uid}: not evaluated since the data arrived")
            lines.append(f"  {uid:30} NOT EVALUATED since the data arrived")
            continue
        if uid in unproven:
            hint = "real HIB skipped (set HIB_DIR)" if "e2e-hib" not in per_host else "no host expected to fire"
            failures.append(f"{uid}: unverified, {hint}: a broken query would look the same as silent")
            lines.append(f"  {uid:30} UNVERIFIED: {hint}; silent on {', '.join(sorted(per_host))}"
                         " proves nothing about its query")
            continue
        for host, want in per_host.items():
            got = host in r["firing"]
            src = "real HIB" if host == "e2e-hib" else "recorded"
            ok = got == want
            want_events = EXPECT_EVENTS.get((uid, host))
            if ok and got and want_events:
                fired = r["events"].get(host, set())
                if not want_events <= fired:
                    ok = False
                    failures.append(f"{uid} on {host}: fires for {sorted(fired)}, expected {sorted(want_events)}")
            lines.append(f"  {'PASS' if ok else 'FAIL'} {uid:30} {host:12} {'fires' if got else 'silent':6}"
                         f" (expected {'fires' if want else 'silent'}; {src} events"
                         + (f": {', '.join(sorted(want_events))}" if want_events else "") + ")")
            if got != want:
                why = " (the query returned no data: broken query, or nothing matched)" if r["nodata"] else ""
                failures.append(f"{uid} on {host}: {'fires' if got else 'silent'}, expected the opposite{why}")
    return lines, failures


def rule_titles(stack):
    """uid -> title, from the generated provisioning (the rules API reports titles)."""
    import re
    path = os.path.join(os.environ["E2E_DIR"], "grafana", "alerting", "alert-rules.yml")
    text = open(path).read()
    return dict(re.findall(r"- uid: (sib-hib-[\w-]+)\n\s+title: (.+)", text))


def grafana_rules(port, auth, titles):
    by_title = {t.strip(): u for u, t in titles.items()}
    out = {}
    try:
        r = http_json(f"http://127.0.0.1:{port}/api/prometheus/grafana/api/v1/rules", auth=auth)
    except Exception:
        return out
    for g in r["data"]["groups"]:
        for rule in g["rules"]:
            uid = by_title.get(rule["name"])
            if not uid:
                continue
            alerts = rule.get("alerts") or []
            live = [a for a in alerts if a.get("state", "").lower() in ("alerting", "firing")]
            firing = {a["labels"].get("hostname") for a in live}
            events = {}
            for a in live:
                if "event" in a["labels"]:
                    events.setdefault(a["labels"].get("hostname"), set()).add(a["labels"]["event"])
            nodata = any("nodata" in a.get("state", "").lower().replace(" ", "") for a in alerts)
            last = rule.get("lastEvaluation") or "1970-01-01T00:00:00Z"
            out[uid] = {"health": rule.get("health"), "error": rule.get("lastError", ""),
                        "evaluated": 0 if last.startswith("0001") else rfc3339(last), "firing": firing,
                        "events": events,
                        "nodata": nodata}
    return out


def finish(failures):
    if failures:
        print("FAIL")
        for f in failures:
            print("  - " + f)
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "replay":
        cmd_replay(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 7 and sys.argv[1] == "session":
        cmd_session(*sys.argv[2:])
    elif len(sys.argv) == 4 and sys.argv[1] == "check":
        sys.exit(cmd_check(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)
