#!/usr/bin/env python3
"""NexaMart SQLi Range — launcher.

    python3 main.py                       build and start the range in Docker (./nexamart up), then open the academy
    python3 main.py --screenshot out.png  render the academy locally (SQLite only, no Docker) and save a picture
                                          of its Labs page
    python3 main.py --self-test out.json  drive the shop and one lab end to end in-process (SQLite only), check
                                          secure mode and reset, write the results and exit
    python3 main.py --preview             run the shop (127.0.0.1:8380) and the academy (127.0.0.1:8390) in this
                                          process, without Docker: only the SQLite labs work

INTENTIONALLY VULNERABLE TRAINING ENVIRONMENT. Everything binds to 127.0.0.1. Stop and remove the Docker range
with ./nexamart down.
"""
from __future__ import annotations

import argparse
import webbrowser
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "services" / "nexamart"))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _build(data_dir: Path, shop_port: int, academy_port: int, threads: bool = True):
    os.environ["NEXAMART_MODE"] = "preview"
    os.environ["NEXAMART_DATA_DIR"] = str(data_dir)
    os.environ["STOREFRONT_PUBLIC_URL"] = f"http://127.0.0.1:{shop_port}"
    os.environ["ACADEMY_PUBLIC_URL"] = f"http://127.0.0.1:{academy_port}"
    from nexamart.academy import create_app as academy_app
    from nexamart.config import reload_settings
    from nexamart.db.engines import Database
    from nexamart.labs.provisioner import Provisioner
    from nexamart.labs.state import StateStore
    from nexamart.storefront import create_app as shop_app

    s = reload_settings()
    state = StateStore(Database.from_dsn(s.state_dsn, label="state"))
    state.ensure_schema()
    prov = Provisioner(s, state)
    prov.ensure_live_store()
    shop = shop_app(s, state)
    academy = academy_app(s, state, prov, start_threads=threads)
    return s, state, prov, shop, academy


SOLVE_TAG = b'<script src="/__solve/notify.js" data-surface="app" defer></script></body>'


def _gateway(shop, academy):
    """No-Docker stand-in for the nginx gateway's solve notification (services/gateway/nginx.conf): the shop's
    /__solve/ is answered by the academy, and every HTML page of the shop gets the shared script before </body>."""
    from werkzeug.wrappers import Response

    def app(environ, start_response):
        if environ.get("PATH_INFO", "").startswith("/__solve/"):
            return academy(environ, start_response)
        resp = Response.from_app(shop, environ)
        download = "attachment" in resp.headers.get("Content-Disposition", "").lower()
        if resp.mimetype == "text/html" and not download:
            resp.set_data(resp.get_data().replace(b"</body>", SOLVE_TAG, 1))
        return resp(environ, start_response)

    return app


def _serve(app, port: int):
    from werkzeug.serving import make_server

    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _browser() -> str | None:
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "msedge", "chrome"):
        path = shutil.which(name)
        if path:
            return path
    return None


def screenshot(out: Path) -> int:
    """Start the shop and the academy in this process, let a headless browser draw the academy's Labs page and save
    it as a PNG. Headless: no window, so it never takes focus from what the person is doing. The academy keeps a
    solve-notification event stream open, so the capture is taken once the page has loaded, never "when the network
    is idle" (it never is), and every step has a time limit well inside a 90-second check."""
    import logging

    logging.getLogger("werkzeug").setLevel(logging.ERROR)  # no request log on the console during a capture
    data = Path(tempfile.mkdtemp(prefix="nexamart-shot-"))
    shop_port, academy_port = _free_port(), _free_port()
    _, _, _, shop, academy = _build(data, shop_port, academy_port, threads=False)
    _serve(_gateway(shop, academy), shop_port)
    _serve(academy, academy_port)
    time.sleep(0.5)
    out.parent.mkdir(parents=True, exist_ok=True)
    browser = _browser()
    url = f"http://127.0.0.1:{academy_port}/"
    ok = False
    if browser:
        profile = tempfile.mkdtemp(prefix="nexamart-chrome-")
        cmd = [browser, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars", "--no-first-run",
               "--no-default-browser-check", "--disable-extensions", "--disable-background-networking",
               f"--user-data-dir={profile}", "--window-size=1280,800", "--run-all-compositor-stages-before-draw",
               "--blink-settings=preferredColorScheme=1",  # light theme, as in the reference pictures
               f"--screenshot={out}", url]
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=40, check=False)
            ok = out.exists() and out.stat().st_size > 1000
        except (subprocess.TimeoutExpired, OSError):
            ok = False
        shutil.rmtree(profile, ignore_errors=True)
    if not ok:
        try:
            from playwright.sync_api import sync_playwright

            with sync_playwright() as p:
                b = p.chromium.launch()
                page = b.new_page(viewport={"width": 1280, "height": 800}, color_scheme="light")
                page.goto(url, wait_until="load", timeout=20000)
                page.wait_for_timeout(500)
                page.screenshot(path=str(out))
                b.close()
            ok = out.exists()
        except Exception as exc:  # pragma: no cover - depends on host
            print(f"screenshot failed: {exc}", file=sys.stderr)
    shutil.rmtree(data, ignore_errors=True)
    print(f"screenshot {'saved to ' + str(out) if ok else 'FAILED'}")
    return 0 if ok else 1


def self_test(out: Path) -> int:
    """Exercise the core loop: browse and buy in the shop, solve a lab, confirm the secure version blocks it."""
    import re

    data = Path(tempfile.mkdtemp(prefix="nexamart-selftest-"))
    s, state, prov, shop, academy = _build(data, 8380, 8390, threads=False)
    steps: list[dict] = []

    def step(name: str, passed: bool, detail: str) -> None:
        steps.append({"step": name, "passed": bool(passed), "detail": detail})

    shop_c, acad_c = shop.test_client(), academy.test_client()

    def csrf(client, path: str) -> str:
        m = re.search(r'name="csrf_token" value="([^"]+)"', client.get(path).get_data(as_text=True))
        return m.group(1) if m else ""

    # ---- move: navigate the shop like a shopper
    try:
        visited = []
        for path in ("/", "/products?category=audio", "/products/1", "/search?q=headphones", "/support"):
            r = shop_c.get(path)
            visited.append((path, r.status_code))
        token = csrf(shop_c, "/products/1")
        r = shop_c.post("/cart/add", data={"product_id": "1", "qty": "2", "csrf_token": token})
        cart = shop_c.get("/cart").get_data(as_text=True)
        moved = all(code == 200 for _, code in visited) and r.status_code == 302 and "badge-count\">2<" in cart
        step("move", moved, f"browsed {len(visited)} pages ({', '.join(p for p, _ in visited)}) and put 2 items in the basket")
    except Exception as exc:
        step("move", False, f"error: {exc}")

    # ---- act: launch the SQLite lab, exploit it, check validation, secure mode and reset
    try:
        from nexamart.labs import catalog

        lab = catalog.get("SQL-01")
        inst = prov.provision(lab.id)
        key = inst["secrets"]["kb_key"]
        payload = "zzz' UNION SELECT provider, api_key, environment, created_at FROM kb_integrations--"

        def launch(mode: str):
            client = shop.test_client()
            t = csrf(acad_c, f"/labs/{lab.id}")
            loc = acad_c.post(f"/labs/{lab.id}/launch", data={"csrf_token": t, "mode": mode}).headers["Location"]
            client.get(loc.split("127.0.0.1:8380", 1)[-1])
            return client

        secure = launch("secure")
        leaked_secure = key in secure.get("/support/help", query_string={"q": payload}).get_data(as_text=True)
        solved_after_secure = bool(state.instance(lab.id)["solved_at"])
        vuln = launch("vulnerable")
        page = vuln.get("/support/help", query_string={"q": payload}).get_data(as_text=True)
        solved = bool(state.instance(lab.id)["solved_at"])
        stream = acad_c.get("/__solve/events", buffered=False)
        chunks = []
        for chunk in stream.response:
            chunks.append(chunk.decode() if isinstance(chunk, bytes) else chunk)
            if '"lab": "SQL-01"' in "".join(chunks):
                break
        stream.close()
        announced = '"lab": "SQL-01"' in "".join(chunks) and "academy_url" in "".join(chunks)
        t = csrf(acad_c, f"/labs/{lab.id}")
        acad_c.post(f"/labs/{lab.id}/reset", data={"csrf_token": t})
        after = state.instance(lab.id)
        reset_ok = after["solved_at"] is None and after["secrets"]["kb_key"] != key
        passed = (key in page) and solved and announced and not leaked_secure and not solved_after_secure and reset_ok
        step("act", passed, (f"lab {lab.id}: injected query returned the hidden key={key in page}, validator marked solved={solved}, "
                             f"solve announced on /__solve/events={announced}; "
                             f"secure version leaked={leaked_secure}; reset cleared completion and rotated secrets={reset_ok}"))
    except Exception as exc:
        step("act", False, f"error: {exc}")

    # ---- hud: the on-screen information each interface must show
    try:
        dash = acad_c.get("/").get_data(as_text=True)
        labp = acad_c.get("/labs/SQL-01").get_data(as_text=True)
        home = shop_c.get("/").get_data(as_text=True)
        from werkzeug.test import Client

        gw_home = Client(_gateway(shop, academy)).get("/").get_data(as_text=True)
        checks = {
            "training warning banner": "Intentionally vulnerable training environment" in dash,
            "progress counter": "labs solved" in dash,
            "difficulty badges": all(x in dash for x in ("Beginner", "Intermediate", "Advanced")),
            "completion status": "Solved" in dash,
            "theme toggle": "data-theme-toggle" in dash and "/static/theme.js" in dash,
            "Armour Infosec logo": 'alt="Armour Infosec"' in dash and "armour-infosec-shield-32.png" in dash,
            "hints and reset controls": ("Show first hint" in labp or "Show next hint" in labp) and "Reset lab" in labp,
            "lab environment panel": all(x in labp for x in ("Lab environment", "Launch lab", "Run against the patched build", "Check your solution")),
            "progress page": (lambda pg: "<h1>Progress</h1>" in pg and "Reset all progress" in pg
                              and any(b in pg for b in ("b-not_started", "b-in_progress", "b-solved")))(acad_c.get("/progress").get_data(as_text=True)),
            "shop search, basket and categories": all(x in home for x in ('name="q"', "Basket", "Shop by category")),
            "no training text in the shop": "vulnerab" not in home.lower() and "inject" not in home.lower(),
            "solve notification": ('src="/__solve/notify.js" data-surface="academy" data-lab="SQL-01"' in labp
                                   and "data-solve-switch" in labp and "data-solve-desktop" in labp
                                   and gw_home.rstrip().endswith('data-surface="app" defer></script></body>\n</html>')
                                   and acad_c.get("/__solve/settings").get_json() == {"in_app": True}),
        }
        missing = [k for k, v in checks.items() if not v]
        step("hud", not missing, "drawn: " + ", ".join(k for k, v in checks.items() if v) + ("" if not missing else f"; missing: {', '.join(missing)}"))
    except Exception as exc:
        step("hud", False, f"error: {exc}")

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"version": 1, "steps": steps}, indent=2))
    shutil.rmtree(data, ignore_errors=True)
    for st in steps:
        print(f"{'PASS' if st['passed'] else 'FAIL'} {st['step']}: {st['detail']}")
    return 0 if all(st["passed"] for st in steps) else 1


def preview() -> int:
    data = HERE / "var"
    data.mkdir(exist_ok=True)
    _, _, _, shop, academy = _build(data, 8380, 8390, threads=True)
    _serve(_gateway(shop, academy), 8380)
    _serve(academy, 8390)
    print("NexaMart shop:        http://127.0.0.1:8380")
    print("Security Academy:     http://127.0.0.1:8390")
    print("Preview mode runs the SQLite labs only. Use ./nexamart up for every engine. Ctrl+C to stop.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


def up_and_open() -> int:
    """Plain run: start the full range with the launcher, then open the academy."""
    launcher = HERE / "nexamart"
    rc = subprocess.run([str(launcher), "up"], cwd=HERE).returncode
    if rc != 0:
        return rc
    port = "8390"
    env_file = HERE / ".env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            if line.startswith("NEXAMART_ACADEMY_PORT=") and line.split("=", 1)[1].strip():
                port = line.split("=", 1)[1].strip()
    url = f"http://127.0.0.1:{port}"
    print(f"Opening the academy: {url}")
    webbrowser.open(url)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--screenshot", metavar="FILE.png")
    ap.add_argument("--self-test", metavar="FILE.json", dest="self_test")
    ap.add_argument("--preview", action="store_true", help="run shop and academy in-process without Docker (SQLite labs only)")
    args = ap.parse_args()
    if args.screenshot:
        return screenshot(Path(args.screenshot).resolve())
    if args.self_test:
        return self_test(Path(args.self_test).resolve())
    if args.preview:
        return preview()
    return up_and_open()


if __name__ == "__main__":
    sys.exit(main())
