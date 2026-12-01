"""The launcher's address switch (templates/launcher-address.md): ``./nexamart up [address]``.

Every case runs the real launcher in a scratch copy of the repository files it reads, with ``NEXAMART_DRY_RUN=1``
(validate, read .env, resolve the Compose config, then stop before building or starting anything) and a ``docker``
wrapper that logs every call. Needs bash and the docker CLI, so it runs in a repository checkout and is skipped
inside the test image.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "nexamart"

pytestmark = [
    pytest.mark.host,  # `./nexamart test` runs this module on the host, where the launcher and Docker exist
    pytest.mark.skipif(
        not LAUNCHER.exists() or shutil.which("bash") is None or shutil.which("docker") is None,
        reason="needs the repository's launcher, bash and the docker CLI (not available inside the test image)"),
]


def local_ipv4s() -> list[str]:
    out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True).stdout
    return [line.split()[3].split("/")[0] for line in out.splitlines() if len(line.split()) > 3]


def lan_address() -> str | None:
    return next((a for a in local_ipv4s() if not a.startswith("127.")), None)


@pytest.fixture
def sandbox(tmp_path):
    for name in ("nexamart", "docker-compose.yml", ".env.example"):
        shutil.copy2(ROOT / name, tmp_path / name)
    shutil.copy2(ROOT / ".env.example", tmp_path / ".env")  # an existing .env that must never change
    for folder in ("services/nexamart", "services/postgres", "services/mysql/init", "services/gateway"):
        (tmp_path / folder).mkdir(parents=True, exist_ok=True)  # build contexts and mounts `compose config` resolves
    (tmp_path / "services/gateway/nginx.conf").touch()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "docker-calls.log"
    shim = bindir / "docker"
    # Safety net: the wrapper logs every call and lets only read-only commands reach Docker. Anything that could
    # build, start, stop or change containers is refused, so a broken launcher can never touch a running range.
    shim.write_text(
        "#!/bin/sh\n"
        f'echo "$* | BIND_ADDRESS=${{BIND_ADDRESS:-}}" >> "{log}"\n'
        'case "$*" in\n'
        '  "compose version"*|"compose config"*|"volume inspect"*|"ps "*) ;;\n'
        f'  *) echo "BLOCKED: docker $*" >> "{log}"; exit 97 ;;\n'
        "esac\n"
        f'exec "{shutil.which("docker")}" "$@"\n')
    shim.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("BIND_ADDRESS", "COMPOSE_PROFILES")}
    # a different Compose project: even an unexpected command could not reach the real range's containers
    env.update(PATH=f"{bindir}:{env['PATH']}", NEXAMART_DRY_RUN="1", COMPOSE_PROJECT_NAME="nexamart-launcher-test")
    return tmp_path, env, log


def launch(sandbox, *args, env_extra=None):
    folder, env, log = sandbox
    r = subprocess.run([str(folder / "nexamart"), *args], cwd=folder, env={**env, **(env_extra or {})},
                       capture_output=True, text=True, timeout=120)
    assert not (log.exists() and "BLOCKED" in log.read_text()), log.read_text()
    return r


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def published(stdout: str) -> set[str]:
    return {line.split(":", 1)[1].strip() for line in stdout.splitlines() if line.startswith("publish:")}


@pytest.mark.parametrize("args", [(), ("127.0.0.1",), ("localhost",)])
def test_no_address_binds_loopback(sandbox, args):
    before = digest(sandbox[0] / ".env")
    r = launch(sandbox, "up", *args)
    assert r.returncode == 0, r.stderr
    assert "BIND_ADDRESS=127.0.0.1" in r.stdout
    assert published(r.stdout) == {"127.0.0.1"}
    assert "shop-url: http://127.0.0.1:8380" in r.stdout
    assert "WARNING" not in r.stderr
    assert digest(sandbox[0] / ".env") == before


def test_no_address_ignores_bind_address_from_the_environment(sandbox):
    r = launch(sandbox, "up", env_extra={"BIND_ADDRESS": "192.0.2.10"})
    assert r.returncode == 0, r.stderr
    assert published(r.stdout) == {"127.0.0.1"}


def test_lan_address_binds_only_there_for_this_run(sandbox):
    address = lan_address()
    if address is None:
        pytest.skip("this computer has no non-loopback IPv4 address")
    files = (".env", ".env.example", "docker-compose.yml")
    before = {name: digest(sandbox[0] / name) for name in files}
    r = launch(sandbox, "up", address)
    assert r.returncode == 0, r.stderr
    assert published(r.stdout) == {address}
    assert f"shop-url: http://{address}:8380" in r.stdout  # the academy's links and launch redirects follow
    assert "WARNING" in r.stderr and "trusted" in r.stderr and "./nexamart up" in r.stderr
    assert {name: digest(sandbox[0] / name) for name in files} == before, "the address must not be written to a file"
    assert f"BIND_ADDRESS={address}" not in (sandbox[0] / ".env").read_text()


@pytest.mark.parametrize("address", ["0.0.0.0", "999.1.1.1", "example.com", "203.0.113.77", "192.168.1", "10.0.0.1/24"])
def test_bad_address_is_refused_before_anything_starts(sandbox, address):
    if address in local_ipv4s():
        pytest.skip(f"{address} happens to be on this computer")
    before = digest(sandbox[0] / ".env")
    r = launch(sandbox, "up", address)
    assert r.returncode == 2
    assert len(r.stderr.strip().splitlines()) == 1, r.stderr
    assert not sandbox[2].exists(), "docker was called for a refused address"
    assert digest(sandbox[0] / ".env") == before


def test_test_command_stays_on_loopback(sandbox):
    r = launch(sandbox, "test", env_extra={"BIND_ADDRESS": "192.0.2.10"})
    assert r.returncode == 0, r.stderr
    assert "BIND_ADDRESS=127.0.0.1" in r.stdout and published(r.stdout) == {"127.0.0.1"}


def test_help_shows_the_address_switch(sandbox):
    r = launch(sandbox, "help")
    assert r.returncode == 0 and "./nexamart up [address]" in r.stdout
