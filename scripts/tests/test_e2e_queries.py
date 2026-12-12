"""Offline tests for make e2e's alert verdicts (scripts/e2e/e2e.py).

Grafana's VictoriaLogs plugin reports a failing alert query as "no data" with
the rule healthy, and the HIB rules use noDataState OK, so a broken query looks
exactly like a rule that is correctly silent. These tests check that the e2e
verdict never counts such a rule as passed: each rule must fire for a host it
is expected to fire for. No Docker, network or environment needed.
"""

import importlib.util
import json
import re
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TEMPLATES = REPO / "grafana/provisioning/alerting/templates"

_spec = importlib.util.spec_from_file_location("sib_e2e", REPO / "scripts/e2e/e2e.py")
e2e = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(e2e)

# The rules that only the real HIB daemon makes fire.
HIB_ONLY = ["sib-hib-auth-failures", "sib-hib-events-key-refused",
            "sib-hib-scope-unavailable", "sib-hib-test-mode"]
assert e2e.HIBLESS_RULES == HIB_ONLY
DATA_AT = 1000.0


def rule(firing=(), health="ok", evaluated=DATA_AT + 60, nodata=False, events=None):
    return {"health": health, "error": "", "evaluated": evaluated, "firing": set(firing),
            "events": events or {}, "nodata": nodata}


def without_hib(expect):
    """The e2e-hib column dropped and nothing else: what make e2e did before
    the stand-in events, kept to check judge() still refuses it."""
    out = {k: dict(v) for k, v in expect.items()}
    for v in out.values():
        v.pop("e2e-hib")
    return out


def correct_rules(expect):
    """Grafana states matching expect exactly, as a working stack reports them."""
    rules = {}
    for uid, per_host in expect.items():
        events = {h: set(e) for (u, h), e in e2e.EXPECT_EVENTS.items() if u == uid and h in per_host}
        rules[uid] = rule(firing=[h for h, want in per_host.items() if want], events=events)
    return rules


def full_expect(sandbox_unavailable=False):
    expect = {k: dict(v) for k, v in e2e.EXPECT.items()}
    expect["sib-hib-sandbox-unavailable"]["e2e-hib"] = sandbox_unavailable
    return expect


def test_template_rules_match_the_table():
    for stack in ("vm", "grafana"):
        text = (TEMPLATES / f"alert-rules-{stack}.yml").read_text()
        uids = set(re.findall(r"uid: (sib-hib-[\w-]+)", text))
        assert uids == set(e2e.EXPECT), stack


def test_every_rule_fires_somewhere_with_real_hib():
    assert e2e.unproven_rules(e2e.EXPECT) == []
    assert e2e.unproven_rules(full_expect(False)) == []


def test_without_hib_the_hib_only_rules_are_unproven():
    assert e2e.unproven_rules(without_hib(full_expect())) == HIB_ONLY


def test_none_is_not_a_positive_expectation():
    assert e2e.unproven_rules({"r": {"a": None, "b": False}}) == ["r"]


def test_working_stack_passes():
    expect = full_expect()
    lines, failures = e2e.judge(expect, correct_rules(expect), DATA_AT, dict.fromkeys(expect, "t"))
    assert failures == []
    assert all(line.lstrip().startswith("PASS") for line in lines)


def test_broken_query_fails_where_a_host_should_fire():
    # Healthy, evaluated, nothing firing and no data: a failing VictoriaLogs query.
    expect = full_expect()
    rules = correct_rules(expect)
    rules["sib-hib-denials"] = rule(nodata=True)
    _, failures = e2e.judge(expect, rules, DATA_AT)
    assert any(f.startswith("sib-hib-denials on e2e-replay: silent") and "no data" in f for f in failures)


def test_unproven_rules_are_not_counted_healthy():
    # With the e2e-hib column dropped and no stand-ins, every host is expected
    # silent for the HIB-only rules, so "healthy, no data" matches the table:
    # it must still fail.
    expect = without_hib(full_expect())
    rules = correct_rules(expect)
    for uid in HIB_ONLY:
        rules[uid] = rule(nodata=True)
    lines, failures = e2e.judge(expect, rules, DATA_AT)
    for uid in HIB_ONLY:
        assert any(f.startswith(f"{uid}: unverified") for f in failures), uid
        assert not any(uid in line and line.lstrip().startswith("PASS") for line in lines), uid
    assert len(failures) == len(HIB_ONLY)


def test_silent_rule_with_no_positive_host_fails_even_without_nodata_marker():
    # Whether Grafana lists a NoData instance at all is not guaranteed.
    expect = {"sib-hib-x": {"e2e-replay": False, "e2e-stopped": False}}
    _, failures = e2e.judge(expect, {"sib-hib-x": rule()}, DATA_AT)
    assert failures and "unverified" in failures[0]


def test_provisioned_rule_missing_from_table_fails():
    expect = full_expect()
    titles = dict.fromkeys([*expect, "sib-hib-new"], "t")
    _, failures = e2e.judge(expect, correct_rules(expect), DATA_AT, titles)
    assert failures == ["sib-hib-new: provisioned but not in EXPECT, so nothing proves its query works"]


def test_unhealthy_and_stale_rules_fail():
    expect = full_expect()
    rules = correct_rules(expect)
    rules["sib-hib-critical"] = rule(health="error")
    rules["sib-hib-not-running"]["evaluated"] = DATA_AT
    del rules["sib-hib-denials"]
    _, failures = e2e.judge(expect, rules, DATA_AT)
    assert any(f.startswith("sib-hib-critical: health=error") for f in failures)
    assert "sib-hib-not-running: not evaluated since the data arrived" in failures
    assert "sib-hib-denials: rule not found in Grafana" in failures


# --- HIB-less mode: recorded stand-ins on e2e-replay -------------------------

def events_by_name(evs):
    out = {}
    for e in evs:
        out.setdefault(e["event"], []).append(e)
    return out


def minutes_ago(e):
    t = datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))
    return (datetime.now(UTC) - t).total_seconds() / 60


def test_real_hib_expectations_unchanged():
    start = {"sandbox": "unavailable"}
    want = full_expect(sandbox_unavailable=True)
    assert e2e.expected(True, start) == want
    assert e2e.expected(True, {"sandbox": "available"}) == full_expect(False)
    for host in e2e.HOSTS:
        assert e2e.needs(host, True) == e2e.NEEDS[host]


def test_real_hib_replay_has_no_stand_ins():
    names = {e["event"] for e in e2e.replay_events("e2e-replay", hib_real=True)}
    assert not names & {"auth.failure", "events.key_refused", "scope.unavailable"}
    starts = [e for e in e2e.replay_events("e2e-replay", hib_real=True) if e["event"] == "daemon.start"]
    assert not any(e.get("script_driver") for e in starts)


def test_hibless_every_rule_fires_somewhere():
    expect = e2e.expected(False)
    assert e2e.unproven_rules(expect) == []
    for uid, per_host in expect.items():
        assert "e2e-hib" not in per_host
        base = {h: v for h, v in e2e.EXPECT[uid].items() if h != "e2e-hib"}
        if uid in HIB_ONLY:
            assert per_host == {**base, "e2e-replay": True}, uid
        else:
            assert per_host == base, uid


def test_hibless_replay_events_cover_the_stand_in_rules():
    evs = e2e.replay_events("e2e-replay", hib_real=False)
    by = events_by_name(evs)
    assert set(e2e.needs("e2e-replay", False)) <= set(by)
    # sib-hib-test-mode: daemon.start script_driver true within 24h
    assert any(e.get("script_driver") is True and minutes_ago(e) < 24 * 60 for e in by["daemon.start"])
    # sib-hib-events-key-refused, sib-hib-scope-unavailable: within 24h
    for name in ("events.key_refused", "scope.unavailable"):
        assert all(minutes_ago(e) < 24 * 60 for e in by[name]), name
    # sib-hib-auth-failures: sum(count) over 15 minutes > 5
    assert sum(e["count"] for e in by["auth.failure"] if minutes_ago(e) < 15) > 5


def test_hibless_stand_ins_leave_the_other_rules_alone():
    real = e2e.replay_events("e2e-replay", hib_real=True)
    hibless = e2e.replay_events("e2e-replay", hib_real=False)
    added = [e for e in hibless if e["event"] in ("auth.failure", "events.key_refused", "scope.unavailable")]
    assert added and all(e["severity"] in ("info", "warning") for e in added)  # not sib-hib-critical
    # Same critical, denial, sandbox and heartbeat lines as with real HIB.
    keep = ("protected.reverted", "tool.permission", "sandbox.unavailable", "daemon.alive", "daemon.stop")
    def shape(evs):
        return sorted((e["event"], e["severity"], round(minutes_ago(e))) for e in evs if e["event"] in keep)
    assert shape(hibless) == shape(real)
    # sib-hib-not-running still fires: no start or heartbeat in the last 15 minutes.
    live = [e for e in hibless if e["event"] in ("daemon.start", "daemon.alive")]
    assert min(minutes_ago(e) for e in live) > 15
    assert e2e.replay_events("e2e-stopped", hib_real=False) and \
        shape(e2e.replay_events("e2e-stopped", hib_real=False)) == shape(e2e.replay_events("e2e-stopped", hib_real=True))


def test_replay_mode_follows_e2e_hib_env(monkeypatch):
    monkeypatch.setenv("E2E_HIB", "0")
    assert any(e["event"] == "auth.failure" for e in e2e.replay_events("e2e-replay"))
    monkeypatch.setenv("E2E_HIB", "1")
    assert not any(e["event"] == "auth.failure" for e in e2e.replay_events("e2e-replay"))


def test_hibless_working_stack_passes():
    expect = e2e.expected(False)
    lines, failures = e2e.judge(expect, correct_rules(expect), DATA_AT, dict.fromkeys(expect, "t"))
    assert failures == []
    assert all(line.lstrip().startswith("PASS") for line in lines)


def test_hibless_broken_query_fails():
    expect = e2e.expected(False)
    rules = correct_rules(expect)
    for uid in HIB_ONLY:
        rules[uid] = rule(nodata=True)
    _, failures = e2e.judge(expect, rules, DATA_AT)
    for uid in HIB_ONLY:
        assert any(f.startswith(f"{uid} on e2e-replay: silent") for f in failures), uid


# --- duplicate lines: Loki keeps one of identical (timestamp, line) entries --

def deny(ts, command="cat"):
    return json.dumps({"ts": ts, "schema": 1, "source": "hib", "event": "tool.permission", "severity": "warning",
                       "mode": "workspace", "session_id": "s", "tool": "Bash", "command": command,
                       "decision": "deny", "decided_by": "user"}, separators=(",", ":"))


def test_siem_denials_in_the_same_millisecond_are_duplicates():
    # Six Bash denials cut to "cat" by the siem profile, answered back to back:
    # three timestamps repeat, so Loki would store three lines, below the
    # denials threshold of 5.
    lines = [deny(f"2026-12-12T10:00:00.00{i // 2}Z") + "\n" for i in range(6)]
    assert len(e2e.duplicate_lines(lines)) == 3
    assert e2e.denials([json.loads(x) for x in lines]) == 6
    assert len(set(lines)) == 3


def test_distinct_timestamps_are_not_duplicates():
    lines = [deny(f"2026-12-12T10:00:00.0{i}0Z") for i in range(6)] + ["", "\n"]
    assert e2e.duplicate_lines(lines) == []


def test_denials_counts_what_the_rule_counts():
    evs = [json.loads(deny("t")),
        {"event": "tool.permission", "decision": "allow"}, {"event": "tool.permission", "decision": "always"},
        {"event": "sandbox.network", "decision": "deny"}]
    assert e2e.denials(evs) == 1


def test_replayed_files_have_no_duplicate_lines():
    for host in ("e2e-replay", "e2e-stopped"):
        for real in (True, False):
            lines = [json.dumps(e, separators=(",", ":")) for e in e2e.replay_events(host, hib_real=real)]
            assert e2e.duplicate_lines(lines) == [], (host, real)


def test_replayed_denials_reach_the_threshold():
    for real in (True, False):
        assert e2e.denials(e2e.replay_events("e2e-replay", hib_real=real)) > 5


def test_permission_answers_are_spaced():
    # HIB stamps a decision when it arrives, to the millisecond.
    import inspect
    src = inspect.getsource(e2e.turn)
    assert src.index("time.sleep(0.01)") < src.index('call("/ws/permission"')
