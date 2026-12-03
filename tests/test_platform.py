"""Platform tests that do not need any external database engine."""
from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from conftest import csrf, login

ROOT = Path(__file__).resolve().parent.parent
PKG_ROOT = ROOT / "services" / "nexamart" if (ROOT / "services" / "nexamart" / "nexamart").is_dir() else ROOT


def test_every_lab_has_a_documented_vulnerability_and_secure_counterpart():
    import yaml

    from nexamart.labs import catalog
    from nexamart.storefront import vulnerable

    # The catalogue is loaded from labs/<lab-id>/lab-manifest.yaml: one folder per lab, id = folder name.
    folders = sorted(p.parent.name for p in catalog.labs_dir().glob("*/lab-manifest.yaml"))
    assert folders == sorted(lab.id for lab in catalog.LABS) and len(folders) == 72
    assert [lab.order for lab in catalog.LABS] == list(range(1, len(catalog.LABS) + 1))
    for lab in catalog.LABS:
        m = yaml.safe_load((catalog.labs_dir() / lab.id / "lab-manifest.yaml").read_text(encoding="utf-8"))
        assert m["id"] == lab.id and m["title"] == lab.title and m["completion"]["validator"] == lab.validator
        assert lab.feature_name and lab.evidence and lab.source_to_sink and lab.root_cause and lab.remediation
        assert lab.reset_procedure and m["code"]["vulnerability"] == lab.vuln_id
    assert not hasattr(catalog, "TAKEOVER"), "lab data must live in the manifests, not in catalog.py"

    specs = {s.lab: s for s in vulnerable.all_specs()}
    assert set(specs) == {lab.id for lab in catalog.LABS}
    ids = [s.id for s in specs.values()]
    assert len(ids) == len(set(ids)), "vulnerability ids must be unique"
    for lab in catalog.LABS:
        spec = specs[lab.id]
        assert spec.id == lab.vuln_id and spec.engine == lab.engine and spec.feature == lab.feature
        assert "CWE-89" in spec.cwe and spec.route and spec.parameter and spec.context
        module, func = spec.secure.rsplit(".", 1)
        assert callable(getattr(importlib.import_module(module), func)), spec.secure
        assert lab.hints and lab.walkthrough and lab.objective and lab.success and lab.prerequisites and lab.learning


def test_shop_pages_render_without_training_text(env):
    c = env.shop.test_client()
    for path in ("/", "/products", "/products?category=audio&sort=price_asc", "/products/1", "/products/1/reviews?rating=5",
                 "/products/1/availability?region=1", "/products/compare?ids=1,2", "/search?q=headphones",
                 "/catalog/price-list?category=audio", "/orders/track?order_number=x&email=y", "/support",
                 "/support/help?q=password", "/account/login", "/account/register", "/cart", "/developers",
                 "/api/docs/", "/suppliers", "/soap/", "/soap/InventoryService", "/soap/ReplenishmentService",
                 "/next", "/next/explorer", "/partners", "/soap/PriceFeedService", "/soap/ReturnsService"):
        r = c.get(path)
        assert r.status_code == 200, path
        text = r.get_data(as_text=True).lower()
        for word in ("sql injection", "vulnerab", "training", "payload", "lab "):
            assert word not in text, f"{word!r} leaked into {path}"


def test_live_store_uses_secure_code(env):
    c = env.shop.test_client()
    body = c.get("/support/help", query_string={"q": "x' UNION SELECT name, sql, type, tbl_name FROM sqlite_master--"}).get_data(as_text=True)
    assert "CREATE TABLE" not in body
    assert c.get("/products/1'").status_code == 404


def test_login_and_checkout_flow(env):
    c = env.shop.test_client()
    assert login(c, "casey.morgan", "NexaShop!24").status_code == 302
    token = csrf(c, "/products/2")
    c.post("/cart/add", data={"product_id": "2", "qty": "1", "csrf_token": token})
    c.post("/cart/coupon", data={"code": "WELCOME10", "csrf_token": token})
    page = c.get("/cart").get_data(as_text=True)
    assert "WELCOME10" in page
    r = c.post("/checkout", data={"csrf_token": token, "recipient": "Casey Morgan", "line1": "1 Test Street", "city": "Austin",
                                  "region": "TX", "postal_code": "78701", "shipping": "standard", "payment": "nexapay"})
    assert r.status_code == 302 and "/checkout/complete/NX-" in r.headers["Location"]


def test_csrf_is_enforced(env):
    c = env.shop.test_client()
    r = c.post("/account/login", data={"username": "casey.morgan", "password": "NexaShop!24"})
    assert r.status_code == 400


def test_launch_tickets_are_signed_and_expire():
    from nexamart.labs import tickets

    t = tickets.issue("secret", "SQL-01", "vulnerable", 1, ttl=60)
    assert tickets.verify("secret", t)["lab"] == "SQL-01"
    assert tickets.verify("other", t) is None
    assert tickets.verify("secret", tickets.issue("secret", "SQL-01", "vulnerable", 1, ttl=-1)) is None
    assert tickets.verify("secret", t[:-2] + "AA") is None


def test_raw_statements_are_bounded():
    import tempfile

    from nexamart.db.engines import Database

    db = Database("sqlite", label="bound-test", path=str(Path(tempfile.mkdtemp()) / "x.db"))
    heavy = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT COUNT(*) FROM c"
    res = db.raw(heavy, max_seconds=1.0)
    assert res.cancelled and res.error is not None and res.elapsed < 5


def test_oast_dns_parser_and_correlation(monkeypatch):
    import struct

    from nexamart.oast import server

    monkeypatch.setattr(server, "DOMAIN", "oast.nexamart.internal")
    monkeypatch.setattr(server, "MY_IP", "172.29.153.53")
    assert server.correlate("abc.def.k3j9x2m1q8.oast.nexamart.internal") == ("k3j9x2m1q8", "abc.def")
    assert server.correlate("example.com") == ("", "")
    name = b"".join(bytes([len(p)]) + p for p in b"tok.k3j9x2m1q8.oast.nexamart.internal".split(b".")) + b"\x00"
    query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name + struct.pack(">HH", 1, 1)
    resp = server.dns_answer(query, "10.0.0.2", "udp")
    assert resp[:2] == b"\x12\x34" and resp.endswith(bytes([172, 29, 153, 53]))
    assert any(i["collab_id"] == "k3j9x2m1q8" and i["extracted"] == "tok" for i in server.LOG)
    other = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    assert server.dns_answer(other, "10.0.0.2", "udp")[3] & 0x0F == 3  # NXDOMAIN, nothing forwarded


def test_compose_isolation():
    yaml = pytest.importorskip("yaml")
    cfg = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    services = cfg["services"]
    published = {name for name, s in services.items() if s.get("ports")}
    assert published == {"gateway"}
    for port in services["gateway"]["ports"]:  # BIND_ADDRESS from .env, defaulting to 127.0.0.1
        assert str(port).startswith(("127.0.0.1:", "${BIND_ADDRESS:-127.0.0.1}:")), port
    example = ROOT / ".env.example"
    if example.exists():  # repository checkout (the image does not carry it)
        assert "\nBIND_ADDRESS=127.0.0.1\n" in example.read_text()
    assert cfg["networks"]["labnet"]["internal"] is True
    assert cfg["networks"]["edge"]["driver_opts"]["com.docker.network.bridge.enable_ip_masquerade"] == "false"
    for name, s in services.items():
        nets = s.get("networks") or []
        if name != "gateway":
            assert list(nets if isinstance(nets, list) else nets.keys()) == ["labnet"], name
        for vol in s.get("volumes") or []:
            src = str(vol).split(":")[0]
            if src.startswith((".", "/")):
                assert str(vol).endswith(":ro"), f"host mount must be read-only: {vol}"


def test_academy_uses_the_shared_layout(env):
    """Labs, lab, Progress and extra pages render the shared academy markup (templates/academy-layout.md)."""
    import re

    from nexamart.labs import catalog

    env.fresh("SQL-01")  # a ready, unsolved, unlaunched instance, whatever ran before this test
    a = env.academy.test_client()
    for path, active in (("/", "Labs"), ("/labs/SQL-01", "Labs"), ("/progress", "Progress"),
                         ("/collaborator", "Collaborator"), ("/environment", "Environment")):
        page = a.get(path).get_data(as_text=True)
        assert 'class="warning-bar" role="note"' in page and "Intentionally vulnerable training environment." in page, path
        assert '<header class="topbar">' in page and 'class="brand"' in page and '<nav class="top-links">' in page, path
        assert re.search(rf'class="active">{active}</a>', page), f"{path}: {active} link not active"
        assert 'class="env"' in page and 'class="pill"' in page and "Open NexaMart ↗" in page, path
        assert '<main class="container">' in page and '<footer class="footer container">' in page, path
        assert "SQLi Range" in page, path

    labs = a.get("/").get_data(as_text=True)
    assert '<section class="hero">' in labs and 'class="ring"' in labs and "labs solved" in labs
    assert labs.count('class="bar-line"') == len(catalog.CATEGORIES) + len(catalog.DIFFICULTY_ORDER)
    assert 'class="chip on"' in labs and "All categories" in labs and 'placeholder="Search labs, routes, CWE…"' in labs
    cards = re.findall(r'<a class="card lab-card" href="/labs/([A-Z]+(?:-[A-Z]+)?-\d+)"', labs)
    assert cards == [lab.id for lab in catalog.LABS], "one flat grid in lab order"
    for badge in ("b-cat", "b-cwe", "b-beginner", "b-intermediate", "b-advanced", "b-very-hard", "b-insane"):
        assert badge in labs
    assert re.search(r'class="badge b-(not_started|in_progress|solved)"', labs)  # status badge on available labs
    # Every card's status badge matches its engine: "Unavailable" exactly when that engine is not running here.
    for lab in catalog.LABS:
        card = re.search(rf'<a class="card lab-card" href="/labs/{lab.id}".*?</a>', labs, re.S).group(0)
        if env.engines.get(lab.engine):
            assert "b-unavailable" not in card, f"{lab.id}: {lab.engine} is running but the card says Unavailable"
            assert re.search(r'class="badge b-(not_started|in_progress|solved)"', card), lab.id
        else:
            assert 'class="badge b-unavailable"' in card and ">Unavailable<" in card, f"{lab.id}: {lab.engine} is down"
    assert "Clear progress" not in labs  # moved to the Progress page

    lab = a.get("/labs/SQL-01").get_data(as_text=True)
    assert '<div class="lab-head">' in lab and "Labs</a> / Engine-specific / SQL-01" in lab
    order = ["Scenario", "Lab details", "Learning objectives", "Prerequisites", "Accounts", "Hints (", "Solution walkthrough",
             "Source-to-sink data flow", "Root cause and remediation", "Vulnerable and secure implementation (source)",
             "Reset procedure and manifest", "Lab environment", "Check your solution"]
    positions = [lab.index(x) for x in order]
    assert positions[:11] == sorted(positions[:11])
    assert 'class="card card-pad stack sticky"' in lab and 'class="dl' not in lab and '<dl class="facts">' in lab
    for button in ("btn btn-primary btn-block", "Run against the patched build", "btn btn-danger btn-block", "Show first hint"):
        assert button in lab
    assert 'class="code-block"' in lab and "nexamart/storefront/vulnerable/catalog.py:" in lab
    assert "nexamart/storefront/repositories/catalog.py:" in lab and 'class="result fail"' in lab
    assert "Next lab →" in lab and "← Previous lab" in lab

    progress = a.get("/progress").get_data(as_text=True)
    assert "<h1>Progress</h1>" in progress and "Reset all progress" in progress and 'class="tbl"' in progress
    assert progress.count('href="/labs/') >= len(catalog.LABS)


def test_academy_features_still_work(env):
    """Launch, patched build, hints, solution, reset, live status and progress reset after the restyle."""
    import re

    from conftest import csrf

    env.fresh("SQL-01")
    a = env.academy.test_client()
    tok = csrf(a, "/labs/SQL-01")
    assert a.post("/progress/reset", data={"csrf_token": tok}).status_code == 302  # start from a clean record
    assert 'class="badge b-not_started">Not started' in a.get("/labs/SQL-01").get_data(as_text=True)
    r = a.post("/labs/SQL-01/launch", data={"csrf_token": tok})
    assert r.status_code == 302 and "/session/handoff?ticket=" in r.headers["Location"]
    r = a.post("/labs/SQL-01/launch", data={"csrf_token": tok, "mode": "secure"})
    assert r.status_code == 302 and "/session/handoff?ticket=" in r.headers["Location"]
    page = a.get("/labs/SQL-01").get_data(as_text=True)
    assert "Running: patched (secure) build" in page and "NexaMart: SQL-01 running (patched)" in page
    assert a.post("/labs/SQL-01/hint", data={"csrf_token": tok}).status_code == 302
    page = a.get("/labs/SQL-01").get_data(as_text=True)
    assert '<div class="hint"><strong>Hint 1.</strong>' in page and "Show next hint" in page
    assert a.post("/labs/SQL-01/solution", data={"csrf_token": tok}).status_code == 302
    page = a.get("/labs/SQL-01").get_data(as_text=True)
    assert '<ol class="walkthrough">' in page and "sqlite_master" in page
    assert a.get("/labs/SQL-01/status.json").get_json()["lab"] == "SQL-01"
    gen = env.state.instance("SQL-01")["generation"]
    r = a.post("/labs/SQL-01/reset", data={"csrf_token": tok})
    assert r.status_code == 302 and env.state.instance("SQL-01")["generation"] == gen + 1
    assert 'class="result ok"' in a.get("/labs/SQL-01").get_data(as_text=True)  # flash rendered as div.result
    assert re.search(r'b-in_progress', a.get("/progress").get_data(as_text=True))
    r = a.post("/progress/reset", data={"csrf_token": tok})
    assert r.status_code == 302 and r.headers["Location"].endswith("/progress")
    assert "b-in_progress" not in a.get("/progress").get_data(as_text=True)
    assert a.post("/progress/reset", data={}).status_code == 400  # CSRF still enforced


ACADEMY_PAGES = ("/", "/labs/SQL-01", "/labs/OOB-01", "/progress", "/collaborator", "/environment")


def test_every_academy_page_has_theme_script_and_toggle(env):
    """theme.js loads in <head> before the stylesheet as a plain same-origin script; the toggle is last in div.env."""
    import re

    a = env.academy.test_client()
    for path in ACADEMY_PAGES:
        r = a.get(path)
        page = r.get_data(as_text=True)
        head = page[:page.index("</head>")]
        m = re.search(r'<script src="/static/theme\.js"([^>]*)></script>', head)
        assert m, f"{path}: theme.js not loaded in <head>"
        assert "defer" not in m.group(1) and "async" not in m.group(1), f"{path}: theme.js must not be defer/async"
        assert head.index("/static/theme.js") < head.index("/static/academy.css"), f"{path}: theme.js must precede the stylesheet"
        env_div = page[page.index('<div class="env"'):page.index("</header>")]
        toggle = env_div.index('<button type="button" class="theme-toggle" data-theme-toggle aria-pressed="false" '
                               'aria-label="Dark theme" title="Dark theme">')
        assert 'class="i-moon"' in env_div and 'class="i-sun"' in env_div, path
        after_toggle = env_div[env_div.index("</button>", toggle) + len("</button>"):]
        assert after_toggle.strip() == "</div>", f"{path}: toggle must be the last item in div.env"
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", page), f"{path}: inline <script>"
        assert not re.search(r"\son[a-z]+=", page), f"{path}: inline event handler"
        csp = r.headers.get("Content-Security-Policy", "")
        assert "script-src 'self'" in csp and "unsafe-inline" not in csp.split("script-src", 1)[1].split(";")[0], path
    assert a.get("/static/theme.js").status_code == 200


def test_academy_has_no_hard_coded_colours():
    """Colours come from the stylesheet's tokens only: templates, inline SVG, academy.js and lab-specific CSS."""
    import re

    base = PKG_ROOT / "nexamart" / "academy"
    colour = re.compile(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(|\b(fill|stroke)=\"(?!none|currentColor)")
    for f in [*(base / "templates").glob("*.html"), base / "static" / "academy.js"]:
        text = re.sub(r'href="#[^"]*"', "", f.read_text())
        assert not colour.search(text), f"raw colour in {f.name}: {colour.search(text).group(0)}"
    css = (base / "static" / "academy.css").read_text()
    lab_specific = css.split("/* lab-specific */", 1)[1]
    assert not colour.search(lab_specific), "lab-specific CSS must use tokens only"
    assert ".ring .ring-track" in css and ":root[data-theme=\"dark\"]" in css
    dash = (base / "templates" / "dashboard.html").read_text()
    assert 'class="ring-track"' in dash and 'class="ring-fill"' in dash and not re.search(r"<text[^>]*\bfill=", dash)
    shared = Path("/e-data/Pentest-lab/templates/academy-layout")
    if shared.exists():  # outside the lab repo; only checked where the shared templates are present
        assert css.startswith(shared.joinpath("academy.css").read_text().rstrip("\n")), "shared CSS must be copied unchanged"
        assert (base / "static" / "theme.js").read_text() == shared.joinpath("theme.js").read_text()


SHOP_PAGES = ("/", "/products", "/products?category=audio", "/products/1", "/products/1/reviews", "/search?q=desk",
              "/catalog/price-list?category=audio", "/orders/track", "/support", "/support/help?q=order", "/cart",
              "/account/login", "/account/register", "/account/forgot-password", "/no-such-page", "/products/999999")


def test_academy_pages_show_armour_infosec_logo_and_shield_favicon(env):
    """Every academy page: the logo (alt "Armour Infosec", 24 px high) + divider in a.brand, and the shield favicons."""
    import re

    a = env.academy.test_client()
    for path in ACADEMY_PAGES:
        page = a.get(path).get_data(as_text=True)
        brand = page[page.index('<a class="brand"'):page.index("</a>", page.index('<a class="brand"'))]
        assert re.search(r'<img class="brand-logo" src="/static/brand/armour-infosec-on-dark-320\.png" '
                         r'alt="Armour Infosec" width="157" height="24">', brand), f"{path}: logo missing"
        assert '<span class="brand-sep" aria-hidden="true"></span>' in brand, f"{path}: divider missing"
        assert brand.index("brand-logo") < brand.index("brand-sep") < brand.index("SQLi Range<small>"), path
        head = page[:page.index("</head>")]
        assert '<link rel="icon" type="image/png" sizes="32x32" href="/static/brand/armour-infosec-shield-32.png">' in head, path
        assert '<link rel="icon" type="image/png" sizes="192x192" href="/static/brand/armour-infosec-shield-192.png">' in head, path
        assert head.count('rel="icon"') == 2 and "brand.svg" not in page, f"{path}: old icon still referenced"
    for f in ("armour-infosec-on-dark-320.png", "armour-infosec-shield-32.png", "armour-infosec-shield-192.png"):
        r = a.get(f"/static/brand/{f}")
        assert r.status_code == 200 and r.data[:8] == b"\x89PNG\r\n\x1a\n", f
    shared = Path("/e-data/Pentest-lab/templates/brand")
    if shared.exists():  # files must be the unchanged originals
        for f in ("armour-infosec-on-dark-320.png", "armour-infosec-shield-32.png", "armour-infosec-shield-192.png"):
            assert (PKG_ROOT / "nexamart/academy/static/brand" / f).read_bytes() == (shared / f).read_bytes(), f


def test_shop_shows_no_training_branding(env):
    """NexaMart plays a fictional company: no Armour Infosec logo, name, favicon or header on any page."""
    c = env.shop.test_client()
    for path in SHOP_PAGES:
        r = c.get(path)
        text = r.get_data(as_text=True).lower()
        assert "armour" not in text and "infosec" not in text and "armour-infosec" not in text, path
        assert "/static/brand/" not in text and "sqli range" not in text, path
        assert not any("armour" in f"{k}: {v}".lower() for k, v in r.headers.items()), path
    assert c.get("/static/brand/armour-infosec-shield-32.png").status_code == 404
    shop_static = PKG_ROOT / "nexamart" / "storefront"
    assert not any("armour" in p.name.lower() for p in shop_static.rglob("*")), "brand file inside the shop"


@pytest.mark.host  # README.md and .github/ are in the repository, not in the test image
def test_readme_image_paths_exist():
    """Every image the README references is in the repository."""
    import re

    if not (ROOT / "README.md").exists():  # the Docker test image holds only the application, not the repo's docs
        pytest.skip("README.md is not part of this checkout (Docker test image); runs in the repository")
    readme = (ROOT / "README.md").read_text()
    paths = re.findall(r'(?:src|srcset)="([^"]+)"', readme)
    assert ".github/brand/armour-infosec-on-dark-1200.png" in paths and ".github/brand/armour-infosec-on-light-1200.png" in paths
    assert readme.lstrip().startswith('<p align="center">\n  <picture>'), "logo block must be first in the README"
    for p in paths:
        if not p.startswith(("http://", "https://")):
            assert (ROOT / p).is_file(), f"README image missing: {p}"
