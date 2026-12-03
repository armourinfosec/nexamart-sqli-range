"""View-model helpers for the academy pages (shared academy layout).

Everything here is presentation only: it reads the lab catalogue (labs/<id>/lab-manifest.yaml), the vulnerability
register, the training state and the source files, and turns them into what the templates show. It never changes lab
logic, validators or state. Per-lab text lives in the manifests, not here.
"""
from __future__ import annotations

import importlib
import inspect
import re
from pathlib import Path

from ..db.engines import ENGINE_LABELS
from ..labs import catalog
from ..labs.provisioner import TEMPLATE_VERSION

PKG_ROOT = Path(__file__).resolve().parents[2]  # services/nexamart in the repository, /srv in the image

CATEGORY_SHORT = {
    "where": "WHERE clause",
    "union": "UNION-based",
    "error": "Error-based",
    "blind": "Boolean blind",
    "time": "Time-based blind",
    "oob": "Out-of-band",
    "second": "Second-order",
    "engine": "Engine-specific",
    "rest-api": "REST API",
    "soap-api": "SOAP API",
    "graphql-api": "GraphQL API",
}
STATUS_LABEL = {"not_started": "Not started", "in_progress": "In progress", "solved": "Solved"}
DIFF_CLASS = {"Beginner": "b-beginner", "Intermediate": "b-intermediate", "Advanced": "b-advanced",
              "Very Hard": "b-very-hard", "Insane": "b-insane"}
NOT_DISCLOSED = "Not disclosed at this level: finding it is part of the lab."
HELD_BACK = ("Very Hard and Insane labs show this once you have solved the lab or opened the solution walkthrough: "
             "it names the way in.")
ENGINE_SHORT = {"mysql": "MySQL", "postgres": "PostgreSQL", "sqlite": "SQLite", "mssql": "SQL Server"}

# ---------------------------------------------------------------------- status and progress
def lab_status(lab_id: str, prog: dict) -> str:
    p = prog.get(lab_id) or {}
    if p.get("first_solved_at"):
        return "solved"
    if p.get("launched_at") or int(p.get("hints_revealed") or 0) or int(p.get("solution_viewed") or 0):
        return "in_progress"
    return "not_started"


def last_launch(state) -> dict | None:
    """The most recent launch that still applies (its lab was not reset since)."""
    insts = None
    for e in state.events(None, 60):
        if e["kind"] != "launch":
            continue
        if insts is None:
            insts = state.instances()
        inst = insts.get(e["lab_id"])
        if inst and inst.get("status") == "ready" and int(inst.get("generation") or 0) == int(e["generation"]):
            mode = "secure" if "secure" in e["message"] else "vulnerable"
            return {"lab_id": e["lab_id"], "mode": mode, "at": e["created_at"]}
        return None
    return None


def catalog_rows(state, availability: dict) -> list[dict]:
    prog = state.progress()
    insts = state.instances()
    running = last_launch(state)
    rows = []
    for order, lab in enumerate(catalog.LABS, start=1):
        inst = insts.get(lab.id) or {}
        rows.append({
            "lab": lab, "order": order, "status": lab_status(lab.id, prog),
            "category_name": CATEGORY_SHORT[lab.category], "engine_name": ENGINE_SHORT[lab.engine],
            "technique_name": CATEGORY_SHORT.get(lab.technique, ""),
            "technique_names": [CATEGORY_SHORT[t] for t in (lab.techniques or ([lab.technique] if lab.technique else []))],
            "available": bool(availability.get(lab.engine)),
            "ready": inst.get("status") == "ready",
            "running": bool(running and running["lab_id"] == lab.id),
            "search": " ".join([lab.id, lab.title, lab.summary, lab.route, "" if lab.hard else lab.parameter,
                                " ".join(lab.cwe), CATEGORY_SHORT[lab.category], lab.difficulty,
                                " ".join(CATEGORY_SHORT[t] for t in (lab.techniques or ([lab.technique] if lab.technique else []))),
                                catalog.API_NAMES.get(lab.api, ""), lab.entry_point, ENGINE_SHORT[lab.engine]]).lower(),
        })
    return rows


def summary(rows: list[dict]) -> dict:
    cats = []
    for key in catalog.CATEGORIES:
        members = [r for r in rows if r["lab"].category == key]
        cats.append({"id": key, "name": CATEGORY_SHORT[key], "total": len(members),
                     "solved": sum(1 for r in members if r["status"] == "solved")})
    diffs = []
    for level in catalog.DIFFICULTY_ORDER:
        members = [r for r in rows if r["lab"].difficulty == level]
        diffs.append({"id": level, "total": len(members), "solved": sum(1 for r in members if r["status"] == "solved")})
    solved = sum(1 for r in rows if r["status"] == "solved")
    return {"categories": cats, "difficulties": diffs, "solved": solved, "total": len(rows),
            "in_progress": sum(1 for r in rows if r["status"] == "in_progress"),
            "pct": round(solved * 100 / len(rows)) if rows else 0,
            "pct_exact": (solved * 100 / len(rows)) if rows else 0}


# ---------------------------------------------------------------------- lab page content
def evidence(lab: catalog.Lab, settings) -> str:
    return (lab.evidence or lab.success).replace("{threshold}", f"{settings.time_threshold_s:g}").replace(
        "{cap}", f"{settings.max_query_s:g}")


def data_flow(lab: catalog.Lab, spec) -> list[str]:
    return list(lab.source_to_sink)


def root_cause(lab: catalog.Lab) -> str:
    return lab.root_cause


def remediation(lab: catalog.Lab, spec) -> str:
    return lab.remediation


def _source(func) -> dict | None:
    try:
        lines, start = inspect.getsourcelines(func)
        path = Path(inspect.getsourcefile(func)).resolve()
        try:
            rel = f"services/nexamart/{path.relative_to(PKG_ROOT).as_posix()}"
        except ValueError:
            rel = path.name
        return {"file": rel, "start": start, "end": start + len(lines) - 1, "code": "".join(lines).rstrip()}
    except (OSError, TypeError):
        return None


def code_blocks(spec) -> list[dict]:
    """Vulnerable function (plus the private helper it delegates to, if any), then its secure counterpart."""
    if spec is None:
        return []
    blocks = []
    vuln = _source(spec.func)
    if vuln:
        vuln["label"] = f"Vulnerable · {spec.id}"
        blocks.append(vuln)
        module = inspect.getmodule(spec.func)
        for name in re.findall(r"\b(_[a-z][a-z0-9_]+)\(", vuln["code"]):
            helper = getattr(module, name, None)
            if name != "_run" and callable(helper):
                extra = _source(helper)
                if extra:
                    extra["label"] = f"Vulnerable · {spec.id} (helper)"
                    blocks.append(extra)
                break
    mod_name, func_name = spec.secure.rsplit(".", 1)
    try:
        secure = _source(getattr(importlib.import_module(mod_name), func_name))
    except (ImportError, AttributeError):
        secure = None
    if secure:
        secure["label"] = "Secure (parameterised)"
        blocks.append(secure)
    return blocks


def reset_manifest(lab: catalog.Lab, inst: dict | None) -> list[tuple[str, str]]:
    inst = inst or {}
    rows = [
        ("Engine", ENGINE_LABELS[lab.engine]),
        ("Lab database", inst.get("db_name") or "not provisioned yet"),
        ("Generation", str(inst.get("generation") or 0)),
        ("Provisioned", str(inst.get("provisioned_at") or "—")),
        ("Resets so far", str(inst.get("reset_count") or 0)),
        ("Template version", TEMPLATE_VERSION),
        ("Rotated on reset", "administrator password, password-reset token, internal coupon code, target customer "
                             "contact details, Helpdesk Sync API key, marker string, collaborator domain, database "
                             "account and its password"),
    ]
    return rows


def accounts(lab: catalog.Lab) -> list[dict]:
    """Rows for the lab page's Accounts table, from the manifest's ``accounts`` list."""
    return [{"username": a["username"], "password": a["password"],
             "role": f"You ({a['role'].lower()})" if a.get("you") else a["role"]} for a in lab.accounts]


def neighbours(lab: catalog.Lab) -> tuple[str | None, str | None]:
    ids = [l.id for l in catalog.LABS]
    i = ids.index(lab.id)
    return (ids[i - 1] if i > 0 else None), (ids[i + 1] if i + 1 < len(ids) else None)
