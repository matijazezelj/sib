"""Tests for threatintel/update-feeds.sh, offline with fixture feeds."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]

# Fixture feeds, in the formats the real ones use. Some end without a newline.
FEEDS = {
    "feodotracker": "# Feodo\r\n203.0.114.1\r\n198.51.99.7\r\n# END 2 entries",  # CRLF, like the real one
    "et_compromised": "45.1.1.1\n45.1.1.2\n203.0.114.1\n",
    "ci_army": "1.2.3.4\n",
    "spamhaus_drop": "; Spamhaus DROP\n1.10.16.0/20 ; SBL256894\n2.56.192.0/22 ; SBL459831\n",
    "blocklist_ssh": "9.9.9.1\n9.9.9.2",
    "blocklist_all": "\n".join([
        "8.8.4.4",
        # Not addresses, or not public: all dropped.
        "10.0.0.1", "192.168.1.1", "127.0.0.1", "172.16.5.5", "100.64.1.1", "169.254.169.254",
        "0.0.0.0", "224.0.0.1", "192.0.2.10", "999.1.1.1", "1.2.3", "1.2.3.4.5",
        '5.5.5.5"]', "6.6.6.6/0", "2001:db8::1", "<html>",
    ]),
}


@pytest.fixture
def ti(tmp_path):
    (tmp_path / "feeds").mkdir()
    for name, text in FEEDS.items():
        (tmp_path / "feeds" / f"{name}.txt").write_text(text)
    return tmp_path


def run(d, **env):
    r = subprocess.run(
        ["bash", str(REPO / "threatintel/update-feeds.sh")],
        env={"PATH": os.environ["PATH"], "THREATINTEL_OFFLINE": "1", "THREATINTEL_DIR": str(d), **env},
        capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    return r


def rules(d):
    doc = yaml.safe_load((d / "falco_threatintel_rules.yaml").read_text())
    lists = {e["list"]: e["items"] for e in doc if "list" in e}
    names = [e["rule"] for e in doc if "rule" in e]
    return lists, names


def test_lists_in_feed_priority_order(ti):
    run(ti)
    lists, names = rules(ti)
    # C2 feed first, then the others in FEEDS order; duplicates keep their first place.
    assert lists["threatintel_ips"] == [
        "203.0.114.1", "198.51.99.7", "45.1.1.1", "45.1.1.2", "1.2.3.4", "9.9.9.1", "9.9.9.2", "8.8.4.4"]
    assert lists["threatintel_c2_ips"] == ["203.0.114.1", "198.51.99.7"]
    assert lists["threatintel_nets"] == ["1.10.16.0/20", "2.56.192.0/22"]
    assert names == ["Connection to Known C2 Server", "Connection to Threat Intel IP (Outbound)",
                     "Connection from Threat Intel IP (Inbound)", "Connection to Crypto Mining Pool"]


def test_cap_keeps_the_highest_priority_feeds(ti):
    run(ti, MAX_THREATINTEL_IPS="3", MAX_THREATINTEL_NETS="1")
    lists, _ = rules(ti)
    assert lists["threatintel_ips"] == ["203.0.114.1", "198.51.99.7", "45.1.1.1"]
    assert lists["threatintel_nets"] == ["1.10.16.0/20"]


def test_feeds_without_final_newline_are_not_glued(ti):
    run(ti)
    combined = (ti / "feeds/combined_blocklist.txt").read_text().split()
    assert "9.9.9.2" in combined and "8.8.4.4" in combined  # blocklist_ssh ends without a newline
    assert all(c.count(".") == 3 for c in combined)


def test_an_address_no_feed_lists_any_more_drops_out(ti):
    run(ti)
    assert "1.2.3.4" in (ti / "feeds/combined_blocklist.txt").read_text().split()
    (ti / "feeds/ci_army.txt").write_text("4.3.2.1\n")
    run(ti)
    combined = (ti / "feeds/combined_blocklist.txt").read_text().split()
    assert "1.2.3.4" not in combined and "4.3.2.1" in combined


def test_empty_feeds_still_give_loadable_lists(tmp_path):
    (tmp_path / "feeds").mkdir()
    run(tmp_path)
    lists, _ = rules(tmp_path)
    assert lists == {"threatintel_ips": ["192.0.2.1"], "threatintel_nets": ["192.0.2.0/32"],
                     "threatintel_c2_ips": ["192.0.2.2"]}


def test_lookup(ti):
    run(ti)
    r = subprocess.run(["bash", str(ti / "lookup-ip.sh"), "9.9.9.2"], capture_output=True, text=True)
    assert "FOUND in blocklist_ssh" in r.stdout and "in combined blocklist" in r.stdout
    r = subprocess.run(["bash", str(ti / "lookup-ip.sh"), "9.9.9.29"], capture_output=True, text=True)
    assert "FOUND" not in r.stdout and "not found" in r.stdout


@pytest.mark.skipif(not shutil.which("docker") or os.environ.get("SIB_TEST_FALCO") != "1",
                    reason="set SIB_TEST_FALCO=1 to load the rules into Falco (needs Docker)")
def test_rules_load_in_falco(ti):
    run(ti)
    ver = os.environ.get("FALCO_VERSION", "0.45.2")
    r = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{ti}/falco_threatintel_rules.yaml:/sib/ti.yaml:ro",
         f"falcosecurity/falco:{ver}", "falco", "-V", "/etc/falco/falco_rules.yaml", "-V", "/sib/ti.yaml"],
        capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]


# --- Downloads, with a fake curl on PATH (never the network) ------------------

FAKE_CURL = r"""#!/bin/bash
# Serves $FAKE_FEEDS/<feed name>.txt for a feed URL, or fails like curl -f on an
# HTTP error when there is none. Logs each URL to $FAKE_FEEDS/calls.
out="" url=""
while [ $# -gt 0 ]; do
    case $1 in
        -o) out=$2; shift ;;
        --max-time) shift ;;
        -*) ;;
        *) url=$1 ;;
    esac
    shift
done
echo "$url" >> "$FAKE_FEEDS/calls"
name=$(awk -F'|' -v u="$url" '$2 == u {print $1}' "$FAKE_FEEDS/feeds.map")
[ -n "$name" ] || { echo "unexpected URL: $url" >&2; exit 3; }
src="$FAKE_FEEDS/$name.txt"
[ -f "$src" ] || exit 22
# Like curl, an empty body leaves no output file.
[ -s "$src" ] && cp "$src" "$out"
exit 0
"""


def feed_urls():
    text = (REPO / "threatintel/update-feeds.sh").read_text()
    return dict(re.findall(r'^\s*"(\w+)\|(https://[^|"]+)\|\w+"$', text, re.M))


@pytest.fixture
def served(tmp_path):
    """Directory of responses: write <feed>.txt to have the fake curl serve it."""
    d = tmp_path / "served"
    (d / "bin").mkdir(parents=True)
    curl = d / "bin" / "curl"
    curl.write_text(FAKE_CURL)
    curl.chmod(0o755)
    urls = feed_urls()
    assert len(urls) == 8
    (d / "feeds.map").write_text("".join(f"{n}|{u}\n" for n, u in urls.items()))
    return d


def download(d, served, **env):
    r = run(d, THREATINTEL_OFFLINE="0", FAKE_FEEDS=str(served),
            PATH=f"{served / 'bin'}{os.pathsep}{os.environ['PATH']}", **env)
    calls = (served / "calls").read_text().split()
    assert len(calls) == 8, calls  # every feed went through the fake curl
    return r


def feed(d, name):
    p = d / "feeds" / f"{name}.txt"
    return p.read_bytes().decode() if p.exists() else None


@pytest.mark.parametrize("body", [
    "<!DOCTYPE html>\n<html><body>Rate limited</body></html>\n",
    "\n\n  <html>\n1.1.1.1\n</html>\n",       # an IP inside a page doesn't make it a feed
    "1.1.1.1\n<html>oops</html>\n",           # a page glued after entries
    "",                                        # zero bytes
    "\n \n\r\n",                               # blank
    '{"error": "quota exceeded"}\n',          # not a list
    "Service temporarily unavailable\n",
    "999.999.999.999\n1.2.3.4/500\n",         # out of range
    "# list\n1.2.3.4/0\n01234.1.1.1\n",       # range too wide, octet too long
    "10.0.0.1\n192.168.1.0/24\n127.0.0.1\n",  # private and loopback only, all filtered
    "192.0.2.10\n224.0.0.1\n0.0.0.0\n",       # TEST-NET, multicast, reserved only
])
def test_malformed_success_keeps_the_previous_copy(ti, served, body):
    (served / "ci_army.txt").write_text(body)
    r = download(ti, served)
    assert feed(ti, "ci_army") == FEEDS["ci_army"]
    assert "keeping the previous copy" in r.stdout
    assert "1.2.3.4" in rules(ti)[0]["threatintel_ips"]
    assert not (ti / "feeds/ci_army.txt.tmp").exists()


def test_failed_download_keeps_the_previous_copy(ti, served):
    r = download(ti, served)  # nothing served: every request fails
    for name, text in FEEDS.items():
        assert feed(ti, name) == text
    assert "keeping the previous copy" in r.stdout
    lists, _ = rules(ti)
    assert lists["threatintel_c2_ips"] == ["203.0.114.1", "198.51.99.7"]


def test_good_download_replaces_the_copy(ti, served):
    (served / "ci_army.txt").write_text("4.3.2.1\n4.3.2.2 # note\n2001:db8::5\n")
    r = download(ti, served)
    assert feed(ti, "ci_army") == "4.3.2.1\n4.3.2.2 # note\n2001:db8::5\n"
    assert "(2 entries)" in r.stdout
    ips = rules(ti)[0]["threatintel_ips"]
    assert "4.3.2.1" in ips and "1.2.3.4" not in ips


def test_valid_empty_feed_replaces_the_copy(ti, served):
    # Feodo with no C2 servers listed: only comments, CRLF line ends.
    (served / "feodotracker.txt").write_text("# Feodo Tracker\r\n# END 0 entries\r\n")
    r = download(ti, served)
    assert feed(ti, "feodotracker") == "# Feodo Tracker\r\n# END 0 entries\r\n"
    assert "no entries" in r.stdout
    lists, _ = rules(ti)
    assert lists["threatintel_c2_ips"] == ["192.0.2.2"]  # placeholder: no C2 feed entries left
    assert "198.51.99.7" not in lists["threatintel_ips"]


def test_ranges_only_feed_is_accepted(ti, served):
    (served / "spamhaus_drop.txt").write_text("; Spamhaus DROP\r\n5.188.10.0/23 ; SBL402741\r\n")
    r = download(ti, served)
    assert "5.188.10.0/23" in feed(ti, "spamhaus_drop")
    assert "(1 entries)" in r.stdout
    assert rules(ti)[0]["threatintel_nets"] == ["5.188.10.0/23"]


def test_malformed_without_previous_copy_writes_nothing(tmp_path, served):
    (tmp_path / "feeds").mkdir()
    (served / "sslbl.txt").write_text("<html>error</html>")
    (served / "ci_army.txt").write_text("")
    r = download(tmp_path, served)
    assert feed(tmp_path, "sslbl") is None and feed(tmp_path, "ci_army") is None
    assert "keeping the previous copy" not in r.stdout
    assert rules(tmp_path)[0] == {"threatintel_ips": ["192.0.2.1"], "threatintel_nets": ["192.0.2.0/32"],
                                  "threatintel_c2_ips": ["192.0.2.2"]}


def test_only_valid_public_entries_count(ti, served):
    # One usable range among filtered lines is enough, and only it is counted.
    (served / "spamhaus_drop.txt").write_text("; DROP\n10.0.0.0/8\n1.2.3.4/500\n5.188.10.0/23 ; SBL1\n")
    r = download(ti, served)
    assert "5.188.10.0/23" in feed(ti, "spamhaus_drop")
    assert "spamhaus_drop... ✓ (1 entries)" in re.sub(r"\x1b\[[0-9;]*m", "", r.stdout)
    assert rules(ti)[0]["threatintel_nets"] == ["5.188.10.0/23"]
