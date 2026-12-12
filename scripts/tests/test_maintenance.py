"""Exercise the actual Make recipes in a temporary project with no Docker daemon."""

import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

DOCKER = r"""#!/bin/bash
set -eu
echo "$PWD $*" >> "$ROOT/calls"
case "$1 $2" in
    "volume inspect") [[ $3 != "$FAIL" ]] ;;
    "volume create") echo staging ;;
    "volume rm") [[ $3 == staging ]] ;;
    "compose "*)
        [[ " $* " != *" $FAIL "* ]]
        ;;
    "run "*)
        if [[ "$*" == *":/data:ro"* ]]; then
            [[ $FAIL != backup ]] || exit 1
            tar czf - -C "$ROOT/sample" .
        elif [[ "$*" == *"staging:/stage:ro"* ]]; then
            echo "apply ${!#}" >> "$ROOT/calls"
            [[ $FAIL != apply ]]
        elif [[ "$*" == *"staging:/stage"* ]]; then
            echo "extract ${!#}" >> "$ROOT/calls"
            tar tzf - >/dev/null
            [[ $FAIL != extract || ${!#} != grafana_grafana-data ]]
        else
            exit 2
        fi ;;
    *) exit 2 ;;
esac
"""


@pytest.fixture(params=["vm", "grafana"])
def project(tmp_path, request):
    for name in ("scripts", "grafana/provisioning/dashboards", "detection/config/rules",
                 "alerting/config", "storage", "sample"):
        (tmp_path / name).mkdir(parents=True)
    for name in ("Makefile", "scripts/backup-restore.sh"):
        shutil.copy(REPO / name, tmp_path / name)
    (tmp_path / "docker").write_text(DOCKER)
    (tmp_path / "docker").chmod(0o755)
    (tmp_path / ".env").write_text(f"STACK={request.param}\n")
    (tmp_path / "sample/.hidden").write_text("data")
    (tmp_path / "detection/config/rules/custom_rules.yaml").write_text("[]")
    return tmp_path


def run(project, *args, fail="none", success=True):
    env = dict(PATH=f"{project}:" + os.environ["PATH"], ROOT=str(project), FAIL=fail)
    log = project / "calls"
    log.write_text("")
    result = subprocess.run(["make", *args], cwd=project, input="y\n", env=env,
                            capture_output=True, text=True)
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == success, output
    if not success:
        for banner in ("Backup complete", "Restore complete", "Core stacks updated"):
            assert banner not in output
    return log.read_text()


def backup(project):
    run(project, "backup")
    path, = (project / "backups").iterdir()
    assert len(list(path.glob("*.tar.gz"))) == 3
    assert not (path / ".incomplete").exists()
    return path


@pytest.mark.parametrize("fail", ["grafana_grafana-data", "backup"])
def test_failed_backup_is_incomplete(project, fail):
    calls = run(project, "backup", fail=fail, success=False)
    assert calls.count("volume inspect") == 3
    if fail != "backup":
        assert f"{fail}:/data" not in calls
    path, = (project / "backups").iterdir()
    assert (path / ".incomplete").exists()
    assert not run(project, "restore", f"BACKUP={path}", success=False)


@pytest.mark.parametrize("failure", ["corrupt", "missing", "empty", "stop", "extract", "apply", "none"])
def test_restore_order_and_failure_handling(project, failure):
    path = backup(project)
    archive = path / "grafana-data.tar.gz"
    if failure == "corrupt":
        archive.write_text("invalid")
    if failure == "empty":
        with tarfile.open(archive, "w:gz"):
            pass
    if failure == "missing":
        archive.unlink()
    calls = run(project, "restore", f"BACKUP={path}", fail=failure, success=failure == "none")
    if failure in ("corrupt", "missing", "empty"):
        assert not calls
        return
    assert "volume rm staging" in calls
    assert calls.count("extract ") == 3
    if failure == "extract":
        assert " stop" not in calls
    else:
        assert calls.rindex("extract ") < calls.index(" stop")
    if failure in ("extract", "stop"):
        assert "apply " not in calls
    else:
        assert calls.rindex(" stop") < calls.index("apply ")
        assert calls.count("apply ") == (1 if failure == "apply" else 3)


def test_update_recreates_after_pulls(project):
    lines = run(project, "update").splitlines()
    stack = (project / ".env").read_text().strip().split("=")[1]
    assert len(lines) == 8
    for i, component in enumerate(("storage", "grafana", "alerting", "detection")):
        assert lines[i].startswith(f"{project}/{component} compose ")
        assert lines[i].endswith(" pull")
        assert lines[i+4] == lines[i].removesuffix("pull") + "up -d"
    assert f"compose-{stack}.yaml" in lines[0]
    assert "up -d" not in run(project, "update", fail="pull", success=False)
    run(project, "update", fail="up", success=False)


def test_restore_into_empty_config_directories(project):
    dashboard = project / "grafana/provisioning/dashboards/vm/example.json"
    rules = project / "detection/config/rules/custom_rules.yaml"
    sidekick = project / "alerting/config/config.yaml"
    with (project / ".env").open("a") as env:
        env.write(f"SIDECAR_CONFIG_GID={os.getgid()}\n")
    dashboard.parent.mkdir()
    dashboard.parent.chmod(0o755)
    dashboard.write_text("{}")
    dashboard.chmod(0o644)
    rules.chmod(0o644)
    sidekick.write_text("test: true")
    sidekick.chmod(0o640)
    path = backup(project)
    assert path.stat().st_mode & 0o077 == 0
    assert (path / "dot-env").stat().st_mode & 0o077 == 0
    shutil.rmtree(project / "grafana/provisioning/dashboards")
    rules.unlink()
    sidekick.unlink()
    run(project, "restore", f"BACKUP={path}")
    assert dashboard.parent.stat().st_mode & 0o777 == 0o755
    assert dashboard.stat().st_mode & 0o777 == 0o644
    assert rules.stat().st_mode & 0o777 == 0o644
    assert sidekick.stat().st_mode & 0o777 == 0o640
    assert sidekick.stat().st_gid == os.getgid()


def test_sidekick_group_failure_precedes_shutdown(project):
    sidekick = project / "alerting/config/config.yaml"
    sidekick.write_text("test: backup")
    path = backup(project)
    sidekick.write_text("test: live")
    (project / "chgrp").write_text("#!/bin/sh\nexit 1\n")
    (project / "chgrp").chmod(0o755)
    assert not run(project, "restore", f"BACKUP={path}", success=False)
    assert sidekick.read_text() == "test: live"
    assert not list(sidekick.parent.glob(".restore.*"))
