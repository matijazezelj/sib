"""Run SIB's provisioned VictoriaLogs stats expressions outside the Grafana plugin."""

import argparse
import http.client
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

DEFAULT_RULES = Path(__file__).resolve().parents[1] / "grafana/provisioning/alerting/alert-rules.yml"


def expressions(document):
    for group in document["groups"]:
        for rule in group["rules"]:
            if rule.get("isPaused"):
                continue
            for item in rule["data"]:
                model = item["model"]
                name = f'{rule["uid"]}/{item["refId"]}'
                kind = model.get("datasource", {}).get("type")
                if not kind and item.get("datasourceUid") != "__expr__":
                    raise ValueError(f"{name} has no datasource type")
                if kind != "victoriametrics-logs-datasource":
                    continue
                window = item["relativeTimeRange"]
                seconds = window["from"]
                if (model.get("queryType") != "stats" or window["to"] != 0
                        or not isinstance(seconds, int) or seconds <= 0 or not model["expr"].strip()):
                    raise ValueError(f"{name} has an unsupported query or time window")
                yield name, f'_time:{seconds}s {model["expr"]}'


def check(url, queries):
    failures = 0
    for name, expr in queries:
        body = urllib.parse.urlencode({"query": expr}).encode()
        try:
            with urllib.request.urlopen(url.rstrip("/") + "/select/logsql/stats_query", body, timeout=15) as response:
                result = json.load(response)
            if (not isinstance(result, dict) or result.get("status") != "success"
                    or not isinstance(result.get("data"), dict)
                    or result["data"].get("resultType") != "vector"
                    or not isinstance(result["data"].get("result"), list)):
                raise ValueError("unexpected stats response")
        except urllib.error.HTTPError as error:
            try:
                detail = error.read(300).decode(errors="replace").strip()
            except (OSError, http.client.HTTPException):
                detail = ""
            print(f"FAIL {name} ({error}) {detail}", file=sys.stderr)
            failures += 1
        except (OSError, ValueError, http.client.HTTPException) as error:
            print(f"FAIL {name} ({error})", file=sys.stderr)
            failures += 1
    print(f"VictoriaLogs checked {len(queries)} expressions, {failures} failed")
    return int(bool(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--url", default="http://127.0.0.1:9428")
    args = parser.parse_args()
    try:
        queries = list(expressions(yaml.safe_load(args.rules.read_text())))
        if not queries:
            raise ValueError("no active VictoriaLogs expressions found, check STACK and provisioning")
    except (OSError, yaml.YAMLError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.error(f"{args.rules} ({error})")
    return check(args.url, queries)


if __name__ == "__main__":
    sys.exit(main())
