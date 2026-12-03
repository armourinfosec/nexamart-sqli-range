"""Very Hard and Insane labs: each shipped solution script solves its lab through the test copy's gateway (Suite 2).

The script runs as a learner would run it: a separate ``python3 labs/<lab-id>/solve.py`` process, given only the shop's
URL, the session cookie of the tab the academy's Launch button opened, and (out-of-band labs) the collaborator domain
shown on the lab page. It must finish within the five minutes templates/hard-labs.md allows, with no internet.
"""
from __future__ import annotations

import re
import subprocess
import sys
import time
import urllib.request

import pytest
import yaml
from conftest import ROOT

from test_solve_gateway import ACADEMY, SHOP, Browser, get_json, launch
from test_solve_gateway import pytestmark  # noqa: F401  host-only, skipped without the copy's gateway


def _hard_labs() -> list[tuple[str, bool]]:
    labs = []
    for path in sorted((ROOT / "labs").glob("*/lab-manifest.yaml")):
        m = yaml.safe_load(path.read_text(encoding="utf-8"))
        if m["difficulty"] in ("Very Hard", "Insane"):
            labs.append((m["order"], m["id"], m.get("technique") == "oob"))
    return [(lab_id, oob) for _, lab_id, oob in sorted(labs)]


def _session_cookie(browser: Browser) -> str:
    jar = next(h.cookiejar for h in browser.opener.handlers if isinstance(h, urllib.request.HTTPCookieProcessor))
    return next(c.value for c in jar if c.name == "nexamart_session")


@pytest.mark.parametrize("lab_id,oob", _hard_labs())
def test_solution_script_solves_the_lab_through_the_gateway(lab_id, oob):
    shop, _ = launch(lab_id)
    assert not get_json(f"{ACADEMY}/labs/{lab_id}/status.json")["solved"]
    cmd = [sys.executable, str(ROOT / "labs" / lab_id / "solve.py"), "--shop", SHOP, "--cookie", _session_cookie(shop)]
    if oob:
        page = Browser().get(f"{ACADEMY}/labs/{lab_id}")[2].decode()
        cmd += ["--collab", re.search(r"<code>([a-z0-9]+\.oast\.nexamart\.internal)</code>", page).group(1)]
    started = time.monotonic()
    run = subprocess.run(cmd, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
    assert run.returncode == 0, f"{lab_id}: {run.stdout}\n{run.stderr[-3000:]}"
    assert run.stdout.startswith("Done in ") and time.monotonic() - started < 300
    deadline = time.monotonic() + (30 if oob else 5)
    while not get_json(f"{ACADEMY}/labs/{lab_id}/status.json")["solved"]:
        assert time.monotonic() < deadline, f"{lab_id}: the script finished but the lab is not solved"
        time.sleep(1.5)
