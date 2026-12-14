"""Run only inside a disposable Ubuntu VM with stock Falco and no other sensors."""

import json
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def check_stack(stack, sources, work, dummy):
    args = ["falco"]
    for source in sources:
        rules = source.read_text().replace("/etc/shadow", str(dummy))
        if source.name == "custom_rules.yaml":
            # Use a real PID namespace and substitute only the container marker.
            before, notice = rules.split("- rule: Container Running as Root")
            assert "container and" in notice
            rules = before + "- rule: Container Running as Root" + notice.replace(
                "container and", "(container or proc.pname = unshare) and", 1
            )
        copy = work / source.name
        copy.write_text(rules)
        args.extend(["-r", str(copy)])

    events = work / f"{stack}.json"
    for setting in ("json_output=true", "stdout_output.enabled=false", "syslog_output.enabled=false",
                    "http_output.enabled=false", "program_output.enabled=false",
                    "file_output.enabled=true", f"file_output.filename={events}"):
        args.extend(["-o", setting])

    log = work / f"{stack}.log"
    with log.open("w") as stream, subprocess.Popen(args, stdout=stream, stderr=stream) as sensor:
        try:
            for _ in range(60):
                if sensor.poll() is not None:
                    raise RuntimeError(log.read_text())
                if "Opening 'syscall' source" in log.read_text():
                    break
                time.sleep(1)
            else:
                raise TimeoutError(log.read_text())
            time.sleep(5)
            pid1 = ["unshare", "--pid", "--fork"]
            user = ["setpriv", "--reuid=1001", "--regid=1001", "--clear-groups"]
            for prefix, command in [(user, "cat"), ([], "cat"), (pid1, "cat"), (pid1, "echo")]:
                subprocess.run([*prefix, f"/usr/bin/{command}", dummy], check=True,
                               stdout=subprocess.DEVNULL)
                time.sleep(1)
            time.sleep(2)
        finally:
            sensor.send_signal(signal.SIGINT)
            if sensor.wait(timeout=15):
                raise RuntimeError(log.read_text())

    actual = [(event["priority"], event["rule"]) for line in events.read_text().splitlines()
              if (event := json.loads(line)) and str(dummy) in json.dumps(event["output_fields"])]
    read = ("Critical", "Critical Shadow File Read")
    # PID 1 cat generates two distinct syscalls, exec and open.
    expected = [read, read, ("Notice", "Container Running as Root"), read,
                ("Critical", "Password File Modified")]
    if actual != expected:
        raise AssertionError((stack, actual, expected))
    print(stack, actual)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--disposable-vm":
        sys.exit("Usage inside a disposable VM: rule_order_vm.py --disposable-vm RULES_DIR")
    subprocess.run(["systemd-detect-virt", "--vm"], check=True)
    directory = Path(sys.argv[2])
    custom = directory / "custom_rules.yaml"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        dummy = root / "fixture"
        dummy.write_text("dummy\n")
        dummy.chmod(0o644)
        root.chmod(0o711)
        check_stack("server", [directory / name for name in (
            "falco_rules.yaml", "falco-incubating_rules.yaml", "falco-sandbox_rules.yaml"
        )] + [custom], root, dummy)
        check_stack("fleet", [Path("/etc/falco/falco_rules.yaml"), custom], root, dummy)
