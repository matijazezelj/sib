"""Regression tests for the Sigma to Falco converter."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

SIGMA = Path(__file__).resolve().parents[2] / "sigma"
sys.path.insert(0, str(SIGMA))
import sigma2sib as converter  # noqa: E402


def condition(expression, **selections):
    return converter.convert_detection_to_falco_condition(dict(selections, condition=expression))


class SigmaConditions(unittest.TestCase):
    def test_precedence_and_grouping(self):
        names = dict(a={"User": "a"}, b={"User": "b"}, f={"User": "f"})
        self.assertEqual(condition("a or b and not f", **names),
                         '(user.name = "a" or (user.name = "b" and not (user.name = "f")))')
        self.assertEqual(condition("(a or b) and not f", **names),
                         '((user.name = "a" or user.name = "b") and not (user.name = "f"))')

    def test_quantifiers_preserve_selection_boundaries(self):
        names = dict(sel_a={"User": "a", "ProcessName": "p"}, sel_b={"User": "b"},
                     filter_a={"User": "x"}, filter_b={"User": "y"}, unused={"User": "z"})
        self.assertEqual(condition("1 of sel_* and not all of filter_*", **names),
                         '(((user.name = "a" and proc.name = "p") or user.name = "b")'
                         ' and not ((user.name = "x" and user.name = "y")))')
        self.assertEqual(condition("any of them", **names), condition("1 of *", **names))

    def test_alternatives_and_all_values(self):
        self.assertEqual(condition("s", s=[{"CommandLine|contains|all": ["x", "y"]},
                                           {"Image": "*/tool"}]),
                         '((proc.cmdline contains "x" and proc.cmdline contains "y")'
                         ' or proc.exe endswith "/tool")')

    def test_invalid_conditions(self):
        for expr in (None, "", "s and", "s or missing", "not", "s)", "(s", "s s",
                     "2 of them", "1 of absent*", "s | count() > 5"):
            with self.subTest(expr=expr), self.assertRaises(ValueError):
                condition(expr, s={"User": "ok"})

    def test_unsupported_selections_never_drop_a_filter(self):
        for bad in ([], {}, ["keyword"], {"User": None}, {"User": []}, {"Image": "*"},
                    {"Image": "a*b"}, {"Unknown": "x"}, {"User|re": ".*"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                condition("s and not f", s={"User": "ok"}, f=bad)

    def test_log_sources(self):
        rule = {"detection": {"condition": "s", "s": {"DestinationPort": 443}}}
        for source in ({}, {"category": "unknown"}, {"product": "windows", "category": "process_creation"}):
            with self.subTest(source=source), self.assertRaises(ValueError):
                converter.sigma_to_falco(dict(rule, logsource=source))
        output = converter.sigma_to_falco(dict(rule, logsource={"category": "network_connection"}))
        self.assertIn('outbound and fd.sport = "443"', yaml.safe_load(output)[0]["condition"])

    def test_bundled_samples_twice(self):
        with tempfile.TemporaryDirectory() as tmp:
            for path in (SIGMA / "rules").glob("*.yml"):
                shutil.copy(path, tmp)
            for _ in range(2):
                run = subprocess.run([sys.executable, SIGMA / "sigma2sib.py", tmp],
                                     capture_output=True, text=True, check=True)
                self.assertIn("Found 5 Sigma rules", run.stdout)
                rules = yaml.safe_load((Path(tmp) / "converted_falco_rules.yaml").read_text())
                self.assertEqual(len(rules), 5)
                conditions = {r["rule"]: r["condition"] for r in rules}
                reverse = conditions["Reverse Shell Detection"]
                self.assertTrue(reverse.startswith("spawned_process and ("))
                self.assertEqual(reverse.count(" or "), 11)
                self.assertEqual(reverse.count(" and "), 1)
                self.assertIn('spawned_process and (proc.exe endswith "/xmrig"',
                              conditions["Crypto Mining Process Detection"])
                self.assertIn('open_write and (fd.name endswith "authorized_keys"',
                              conditions["SSH Authorized Keys Modification"])
                shadow = conditions["Suspicious Shadow File Access"]
                self.assertIn("open_read", shadow)
                self.assertIn('fd.name endswith "/etc/shadow"', shadow)
                socket = conditions["Container Escape Attempt via Docker Socket"]
                self.assertIn("evt.type = connect", socket)
                self.assertIn('fd.name contains "/var/run/docker.sock"', socket)
                self.assertEqual(sum("spawned_process" in c for c in conditions.values()), 2)

    def test_directory_reports_errors_and_keeps_valid_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(SIGMA / "rules/ssh_keys.yml", tmp)
            (Path(tmp) / "bad.yaml").write_text("logsource: {category: file_access}\ndetection: {}")
            run = subprocess.run([sys.executable, SIGMA / "sigma2sib.py", tmp, "-o", "falco"],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertIn("bad.yaml", run.stderr)
            rules = yaml.safe_load((Path(tmp) / "converted_falco_rules.yaml").read_text())
            self.assertEqual([r["rule"] for r in rules], ["SSH Authorized Keys Modification"])
