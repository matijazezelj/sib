"""Real backup and restore against local Docker, in a disposable project.

Opt-in: SIB_TEST_BACKUP_DOCKER=1. Every volume the script names is remapped
to a unique per-test prefix by a default-deny `docker` wrapper, so the run
can never reach a real SIB volume or any other volume on the host. Compose
is stubbed: `make stop` is logged, never executed.
"""

import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
IMAGE = "alpine"
LABEL = "sib-backup-test"
STACK_VOLUMES = {
    "vm": ["storage_victorialogs-data", "storage_victoriametrics-data", "grafana_grafana-data"],
    "grafana": ["storage_loki-data", "storage_prometheus-data", "grafana_grafana-data"],
}
KNOWN = sorted({v for vols in STACK_VOLUMES.values() for v in vols})

# Default deny. Only the exact shapes used by backup-restore.sh and
# `make stop` are allowed; volume operands are remapped to the prefix and
# anything not under the prefix is refused before real docker runs.
WRAPPER = r"""#!/bin/bash
set -u
deny() { echo "DENIED: $*" >> "$SIB_T_LOG"; echo "test docker wrapper refused: $*" >&2; exit 97; }
[[ -n ${SIB_T_PREFIX:-} && ${#SIB_T_PREFIX} -ge 12 ]] || deny "no prefix"
[[ -x ${SIB_T_REAL:-} ]] || deny "no real docker"
known=" __KNOWN__ "
map() {  # print the prefixed volume name or refuse
    local name=$1
    if [[ $name == "$SIB_T_PREFIX"* ]]; then
        [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || deny "bad name $name"
        printf '%s' "$name"
    elif [[ $known == *" $name "* ]]; then
        printf '%s' "$SIB_T_PREFIX$name"
    else
        deny "volume not allowed: $name"
    fi
}
real() { printf '%q ' "$@" >> "$SIB_T_REAL_LOG"; echo >> "$SIB_T_REAL_LOG"; exec "$SIB_T_REAL" "$@"; }

case "${1:-} ${2:-}" in
    "volume inspect")
        (( $# == 3 )) || deny "$*"
        v=$(map "$3") || exit 97
        real volume inspect "$v" ;;
    "volume create")
        (( $# == 2 )) || deny "$*"
        v="${SIB_T_PREFIX}stage-$RANDOM$RANDOM"
        printf '%q ' volume create --label "__LABEL__=$SIB_T_PREFIX" "$v" >> "$SIB_T_REAL_LOG"
        echo >> "$SIB_T_REAL_LOG"
        "$SIB_T_REAL" volume create --label "__LABEL__=$SIB_T_PREFIX" "$v" ;;
    "volume rm")
        (( $# == 3 )) || deny "$*"
        [[ $3 == "${SIB_T_PREFIX}stage-"* ]] || deny "rm not allowed: $3"
        v=$(map "$3") || exit 97
        real volume rm "$v" ;;
    "compose "*)
        echo "COMPOSE $PWD $*" >> "$SIB_T_LOG"
        [[ ${!#} == stop ]] || deny "compose: $*"
        exit 0 ;;
    run\ *)
        shift
        out=(run --label "__LABEL__=$SIB_T_PREFIX")
        while (( $# )); do
            case $1 in
                --rm|-i) out+=("$1"); shift ;;
                -v)
                    (( $# >= 2 )) || deny "dangling -v"
                    spec=$2 src=${2%%:*} rest=${2#*:}
                    [[ $spec == *:* && $src != */* && $src != .* ]] || deny "mount not allowed: $spec"
                    [[ $rest =~ ^/[a-z]+(:ro)?$ ]] || deny "mount target not allowed: $spec"
                    v=$(map "$src") || exit 97
                    out+=(-v "$v:$rest"); shift 2 ;;
                __IMAGE__) out+=("$@"); break ;;
                *) deny "run option not allowed: $1" ;;
            esac
        done
        [[ $# -gt 0 ]] || deny "run without image"
        real "${out[@]}" ;;
    *) deny "$*" ;;
esac
""".replace("__KNOWN__", " ".join(KNOWN)).replace("__LABEL__", LABEL).replace("__IMAGE__", IMAGE)

# Seed: hidden file, hidden directory, nested file, non-root owner, odd mode,
# an empty file and a symlink. Distinct per volume via $1.
SEED = r"""
set -e
cd /data
echo "visible $1" > visible.txt
echo "hidden $1" > .hidden
mkdir -p .hidden-dir/nested sub/deeper
echo "deep hidden $1" > .hidden-dir/nested/.secret
echo "deep $1" > sub/deeper/file.bin
: > empty
ln -s visible.txt link
chown -R 472:472 sub
chmod 0600 .hidden
chmod 0750 .hidden-dir
"""

MUTATE = r"""
set -e
cd /data
echo changed > visible.txt
rm -rf .hidden-dir
echo stray > stray.txt
echo stray > .stray-hidden
mkdir .stray-dir
"""

LIST = r"""
cd /data
find . -mindepth 1 | sort | while read -r p; do
    if [ -L "$p" ]; then t="-> $(readlink "$p")"
    elif [ -f "$p" ]; then t=$(md5sum < "$p" | cut -d' ' -f1)
    else t=dir; fi
    echo "$p $(stat -c '%a %u:%g' "$p") $t"
done
"""


@pytest.fixture(scope="module")
def real_docker():
    if os.environ.get("SIB_TEST_BACKUP_DOCKER") != "1":
        pytest.skip("set SIB_TEST_BACKUP_DOCKER=1 to run the real Docker backup test")
    path = shutil.which("docker")
    if not path:
        pytest.skip("docker not installed")
    path = os.path.realpath(path)
    if subprocess.run([path, "info"], capture_output=True).returncode:
        pytest.skip("docker daemon not reachable")
    if subprocess.run([path, "image", "inspect", IMAGE], capture_output=True).returncode:
        # Left in place afterwards: images are a shared cache.
        subprocess.run([path, "pull", IMAGE], check=True, capture_output=True)
    return path


def docker(real, *args, **kw):
    return subprocess.run([real, *args], capture_output=True, text=True, check=True, **kw).stdout


def snapshot(real):
    return (set(docker(real, "volume", "ls", "-q").split()),
            set(docker(real, "ps", "-aq", "--no-trunc").split()))


def own_volumes(real, prefix):
    names = docker(real, "volume", "ls", "-q", "--filter", f"label={LABEL}={prefix}").split()
    return [n for n in names if n.startswith(prefix)]


def make_wrapper(root, prefix, real):
    bindir = root / "bin"
    bindir.mkdir()
    (bindir / "docker").write_text(WRAPPER)
    (bindir / "docker").chmod(0o755)
    env = dict(os.environ)
    env.update(
        PATH=f"{bindir}:{env['PATH']}",
        SIB_T_PREFIX=prefix,
        SIB_T_REAL=real,
        SIB_T_LOG=str(root / "wrapper.log"),
        SIB_T_REAL_LOG=str(root / "real.log"),
    )
    for log in ("wrapper.log", "real.log"):
        (root / log).write_text("")
    return env


def test_wrapper_refuses_everything_outside_prefix(tmp_path):
    """No daemon needed: the real binary here is a tripwire."""
    tripwire = tmp_path / "tripwire"
    tripwire.write_text(f"#!/bin/sh\necho \"$@\" >> {tmp_path}/tripped\n")
    tripwire.chmod(0o755)
    root = tmp_path / "root"
    root.mkdir()
    env = make_wrapper(root, f"sibbt-{uuid.uuid4().hex[:10]}-", str(tripwire))
    refused = [
        ["volume", "inspect", "oibtest-dind-cache"],
        ["volume", "inspect", "storage_victorialogs-data-x"],
        ["volume", "rm", "storage_victorialogs-data"],
        ["volume", "rm", "oibtest-dind-cache"],
        ["volume", "create", "named"],
        ["volume", "ls"],
        ["volume", "prune", "-f"],
        ["run", "--rm", "-v", "oibtest-dind-cache:/data", IMAGE, "true"],
        ["run", "--rm", "-v", "/:/data", IMAGE, "true"],
        ["run", "--rm", "-v", "./x:/data", IMAGE, "true"],
        ["run", "--rm", "-v", "grafana_grafana-data:/data:rw,z", IMAGE, "true"],
        ["run", "--rm", "--volumes-from", "x", IMAGE, "true"],
        ["run", "--rm", "--mount", "src=x,dst=/d", IMAGE, "true"],
        ["run", "--rm", "--privileged", IMAGE, "true"],
        ["run", "--rm", "busybox", "true"],
        ["compose", "down"],
        ["rm", "-f", "x"],
        ["system", "prune", "-af"],
    ]
    for args in refused:
        result = subprocess.run(["docker", *args], env=env, capture_output=True, text=True)
        assert result.returncode == 97, (args, result.stderr)
    assert not (tmp_path / "tripped").exists()
    assert (root / "real.log").read_text() == ""
    # Without a prefix nothing runs at all.
    env["SIB_T_PREFIX"] = ""
    assert subprocess.run(["docker", "volume", "inspect", "x"], env=env).returncode == 97
    assert not (tmp_path / "tripped").exists()

    # Allowed shapes reach the tripwire with prefixed names only.
    env["SIB_T_PREFIX"] = prefix = f"sibbt-{uuid.uuid4().hex[:10]}-"
    subprocess.run(["docker", "run", "--rm", "-i", "-v", "grafana_grafana-data:/data:ro",
                    IMAGE, "sh", "-c", "x", "sh", "grafana_grafana-data"], env=env, check=True)
    tripped = (tmp_path / "tripped").read_text()
    assert f"-v {prefix}grafana_grafana-data:/data:ro" in tripped
    assert tripped.rstrip().endswith("sh grafana_grafana-data")  # in-stage dir name untouched


@pytest.fixture(params=["vm", "grafana"])
def project(tmp_path, request, real_docker):
    stack = request.param
    prefix = f"sibbt-{uuid.uuid4().hex[:12]}-"
    before = snapshot(real_docker)
    assert not any(v.startswith(prefix) for v in before[0])

    root = tmp_path / "project"
    for name in ("scripts", "grafana/provisioning/dashboards/vm", "detection/config/rules",
                 "alerting/config", "storage"):
        (root / name).mkdir(parents=True)
    for name in ("Makefile", "scripts/backup-restore.sh"):
        shutil.copy(REPO / name, root / name)
    (root / ".env").write_text(f"STACK={stack}\nSIDECAR_CONFIG_GID={os.getgid()}\n")
    (root / "grafana/provisioning/dashboards/vm/example.json").write_text('{"v": 1}')
    (root / "grafana/provisioning/dashboards/.hidden.json").write_text('{"h": 1}')
    (root / "detection/config/rules/custom_rules.yaml").write_text("- rule: original\n")
    (root / "alerting/config/config.yaml").write_text("original: true\n")
    env = make_wrapper(tmp_path, prefix, real_docker)

    volumes = STACK_VOLUMES[stack]
    try:
        for v in volumes:
            docker(real_docker, "volume", "create", "--label", f"{LABEL}={prefix}", prefix + v)
        yield dict(root=root, env=env, prefix=prefix, stack=stack, volumes=volumes,
                   real=real_docker, logs=tmp_path, before=before)
    finally:
        # Clean only what carries both our label and our prefix.
        for c in docker(real_docker, "ps", "-aq", "--filter", f"label={LABEL}={prefix}").split():
            subprocess.run([real_docker, "rm", "-f", c], capture_output=True)
        for v in own_volumes(real_docker, prefix):
            subprocess.run([real_docker, "volume", "rm", "-f", v], capture_output=True)
        assert not own_volumes(real_docker, prefix)
        after = snapshot(real_docker)
        assert not [v for v in after[0] if v.startswith(prefix)]
        # The host is shared: other work may remove its own resources while
        # this runs. Whatever vanished must never have been named by us.
        real_log = (tmp_path / "real.log").read_text()
        operands = {word.split(":", 1)[0] for word in real_log.split()}
        assert (before[0] - after[0]).isdisjoint(operands)
        for gone in before[1] - after[1]:
            assert gone not in operands and gone[:12] not in operands, gone
        leaked = {v for v in KNOWN if v in after[0] and v not in before[0]}
        assert not leaked, f"unprefixed volumes created: {leaked}"


def in_volume(p, volume, script, *args, ro=False):
    mount = f"{p['prefix']}{volume}:/data" + (":ro" if ro else "")
    return docker(p["real"], "run", "--rm", "--label", f"{LABEL}={p['prefix']}",
                  "-v", mount, IMAGE, "sh", "-c", script, "sh", *args)


def make(p, *args, stdin=""):
    result = subprocess.run(["make", *args], cwd=p["root"], env=p["env"], input=stdin,
                            capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def test_real_backup_and_restore(project):
    p = project
    for v in p["volumes"]:
        in_volume(p, v, SEED, v)
    seeded = {v: in_volume(p, v, LIST, ro=True) for v in p["volumes"]}
    for v, listing in seeded.items():
        assert "./.hidden " in listing and "./.hidden-dir/nested/.secret " in listing, listing
        assert "./sub/deeper/file.bin 644 472:472" in listing, listing
        assert "./link 777 0:0 -> visible.txt" in listing, listing

    code, out = make(p, "backup")
    assert code == 0, out
    path, = (p["root"] / "backups").iterdir()
    assert not (path / ".incomplete").exists()
    archives = sorted(a.name for a in path.glob("*.tar.gz"))
    assert archives == sorted(f"{v.split('_', 1)[1]}.tar.gz" for v in p["volumes"])
    for v in p["volumes"]:
        names = subprocess.run(["tar", "-tzf", path / f"{v.split('_', 1)[1]}.tar.gz"],
                               capture_output=True, text=True, check=True).stdout.split()
        assert "./.hidden" in names and "./.hidden-dir/nested/.secret" in names, names
    assert (path / "dashboards/.hidden.json").exists()

    for v in p["volumes"]:
        in_volume(p, v, MUTATE)
        assert in_volume(p, v, LIST, ro=True) != seeded[v]
    (p["root"] / "grafana/provisioning/dashboards/vm/example.json").write_text('{"v": 2}')
    (p["root"] / "detection/config/rules/custom_rules.yaml").write_text("- rule: live\n")
    (p["root"] / "alerting/config/config.yaml").write_text("live: true\n")

    code, out = make(p, "restore", f"BACKUP={path}", stdin="y\n")
    assert code == 0, out
    assert "Restore complete" in out
    for v in p["volumes"]:
        assert in_volume(p, v, LIST, ro=True) == seeded[v], v
    assert (p["root"] / "grafana/provisioning/dashboards/vm/example.json").read_text() == '{"v": 1}'
    assert (p["root"] / "detection/config/rules/custom_rules.yaml").read_text() == "- rule: original\n"
    assert (p["root"] / "alerting/config/config.yaml").read_text() == "original: true\n"
    assert not list((p["root"] / "alerting/config").glob(".restore.*"))

    wrapper_log = (p["logs"] / "wrapper.log").read_text()
    assert "DENIED" not in wrapper_log, wrapper_log
    compose = [line.split(" ", 2) for line in wrapper_log.splitlines() if line.startswith("COMPOSE ")]
    dirs = sorted(Path(d).name for _, d, _ in compose)
    assert dirs == ["alerting", "detection", "grafana", "storage"], compose
    storage_cmd, = [c for _, d, c in compose if d.endswith("/storage")]
    assert f"compose-{p['stack']}.yaml" in storage_cmd and storage_cmd.endswith(" stop")

    # Every volume operand that reached real docker was under the prefix,
    # and the staging volume was removed again.
    real_log = (p["logs"] / "real.log").read_text()
    assert real_log
    for line in real_log.splitlines():
        words = line.split()
        if words[0] == "volume":
            assert words[-1].startswith(p["prefix"]), line
        for i, w in enumerate(words):
            if w == "-v":
                assert words[i + 1].startswith(p["prefix"]), line
    assert set(own_volumes(p["real"], p["prefix"])) == {p["prefix"] + v for v in p["volumes"]}


def test_cancelled_restore_touches_nothing(project):
    p = project
    for v in p["volumes"]:
        in_volume(p, v, SEED, v)
    code, out = make(p, "backup")
    assert code == 0, out
    path, = (p["root"] / "backups").iterdir()
    for v in p["volumes"]:
        in_volume(p, v, MUTATE)
    mutated = {v: in_volume(p, v, LIST, ro=True) for v in p["volumes"]}
    code, out = make(p, "restore", f"BACKUP={path}", stdin="n\n")
    assert code != 0 and "Cancelled" in out, out
    for v in p["volumes"]:
        assert in_volume(p, v, LIST, ro=True) == mutated[v]
    assert "COMPOSE" not in (p["logs"] / "wrapper.log").read_text()
