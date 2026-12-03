"""The lab catalogue, loaded from ``labs/<lab-id>/lab-manifest.yaml``.

Each lab's data (story, objective, route, completion condition, hints, walkthrough, accounts, notes) lives in its
manifest; the lab id is the folder name. What must be code stays in this package: the validators
(``nexamart.labs.runtime``), the vulnerable and secure implementations (``nexamart.storefront``) and the exploit
tests (``tests/test_labs.py``).

Walkthrough and objective text may contain these placeholders, filled per lab instance by the academy:
``{collab}`` (collaborator domain), ``{marker}`` (random marker), ``{threshold}`` and ``{cap}`` (time limits).

The ``labs/`` folder is found next to the package (``/srv/labs`` in the image) or at the repository root
(``app/labs``); ``NEXAMART_LABS_DIR`` overrides both.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

BEGINNER, INTERMEDIATE, ADVANCED = "Beginner", "Intermediate", "Advanced"
VERY_HARD, INSANE = "Very Hard", "Insane"  # templates/hard-labs.md: API labs only, above Advanced

CATEGORIES = {
    "where": ("SQL injection in WHERE clauses", "Change what a filter selects: hidden rows, other users' data, authentication."),
    "union": ("UNION-based SQL injection", "Append your own SELECT to a query whose results the page displays."),
    "error": ("Error-based SQL injection", "Make the database put the data you want into an error message."),
    "blind": ("Blind SQL injection", "Infer data one true/false question at a time from differences in behaviour."),
    "time": ("Time-based blind SQL injection", "When nothing visible changes, measure how long the database takes."),
    "oob": ("Out-of-band SQL injection", "Make the database contact a collaborator you control (locally simulated)."),
    "second": ("Second-order SQL injection", "Store a payload safely now; watch a later feature execute it."),
    "engine": ("Database-specific techniques", "SQLite and SQL Server syntax, catalogues and functions."),
    # API labs (templates/api-labs.md): the same SQL injection, delivered through one of the shop's APIs. Each one
    # also names the technique it uses (one of the categories above) in its manifest's ``technique``.
    "rest-api": ("SQL injection through the REST API", "The NexaMart mobile API: JSON bodies, headers, versions, "
                 "cursors, batches and method overrides."),
    "soap-api": ("SQL injection through the SOAP service", "The supplier inventory sync service: WSDL, SOAPAction, "
                 "SOAP 1.2, complex types, character references, WS-Security, namespaces and faults."),
    "graphql-api": ("SQL injection through GraphQL", "The NexaMart Next web client's GraphQL backend: introspection, "
                    "GET queries, aliases, nested arguments, mutations, custom scalars, suggestions and JSON variables."),
}
API_CATEGORIES = {"rest-api": "rest", "soap-api": "soap", "graphql-api": "graphql"}
API_NAMES = {"rest": "REST", "soap": "SOAP", "graphql": "GraphQL"}

DIFFICULTY_ORDER = {BEGINNER: 0, INTERMEDIATE: 1, ADVANCED: 2, VERY_HARD: 3, INSANE: 4}
HARD_LEVELS = (VERY_HARD, INSANE)
ENGINES = ("mysql", "postgres", "sqlite", "mssql")


@dataclass
class Step:
    text: str
    code: str = ""


@dataclass
class Lab:
    id: str
    title: str
    category: str
    difficulty: str
    engine: str
    feature: str
    route: str
    parameter: str
    query_context: str
    validator: str
    summary: str
    scenario: str
    objective: str
    success: str
    prerequisites: list[str]
    learning: list[str]
    hints: list[str]
    walkthrough: list[Step]
    cwe: list[str] = field(default_factory=lambda: ["CWE-89"])
    credentials: list[tuple[str, str, str]] = field(default_factory=list)
    verbose_errors: bool = False
    engine_notes: str = ""
    optional: bool = False
    order: int = 0
    feature_name: str = ""
    evidence: str = ""
    source_to_sink: list[str] = field(default_factory=list)
    root_cause: str = ""
    remediation: str = ""
    accounts: list[dict] = field(default_factory=list)
    reset_procedure: str = ""
    technique: str = ""     # API labs: the existing category whose technique the lab uses
    api: str = ""           # API labs: rest | soap | graphql
    entry_point: str = ""   # API labs: base URL, WSDL or GraphQL endpoint, as a path on the shop
    techniques: list[str] = field(default_factory=list)  # every technique the lab uses (Insane chains: two or more)
    solution_script: str = ""  # Very Hard and Insane: labs/<id>/solve.py, shown at the end of the walkthrough

    @property
    def is_oob(self) -> bool:
        """Out-of-band: judged by the collaborator (the oob category, or an API lab using that technique)."""
        return self.category == "oob" or self.technique == "oob"

    @property
    def hard(self) -> bool:
        """Very Hard and Insane: the lab page does not name the vulnerable parameter (templates/hard-labs.md)."""
        return self.difficulty in HARD_LEVELS

    @property
    def vuln_id(self) -> str:
        return f"NXV-{self.id}"

    @property
    def slug(self) -> str:
        return self.id.lower().replace("-", "")


class ManifestError(ValueError):
    pass


def labs_dir() -> Path:
    env = os.environ.get("NEXAMART_LABS_DIR")
    if env:
        return Path(env)
    pkg_root = Path(__file__).resolve().parents[2]  # services/nexamart in the repository, /srv in the image
    for candidate in (pkg_root / "labs", pkg_root.parent.parent / "labs"):
        if candidate.is_dir():
            return candidate
    raise ManifestError(f"no labs/ folder found next to {pkg_root} (set NEXAMART_LABS_DIR)")


REQUIRED = ("id", "order", "title", "category", "difficulty", "engine", "cwe", "summary", "scenario", "objective",
            "application", "completion", "prerequisites", "learning_objectives", "hints", "solution")


def _lab(path: Path) -> Lab:
    m = yaml.safe_load(path.read_text(encoding="utf-8"))
    missing = [k for k in REQUIRED if k not in (m or {})]
    if missing:
        raise ManifestError(f"{path}: missing {', '.join(missing)}")
    if m["id"] != path.parent.name:
        raise ManifestError(f"{path}: id {m['id']!r} does not match its folder")
    if m["category"] not in CATEGORIES or m["difficulty"] not in DIFFICULTY_ORDER or m["engine"] not in ENGINES:
        raise ManifestError(f"{path}: unknown category, difficulty or engine")
    if m["category"] in API_CATEGORIES:
        if m.get("api") != API_CATEGORIES[m["category"]] or m.get("technique") not in CATEGORIES \
                or m.get("technique") in API_CATEGORIES or not (m.get("application") or {}).get("entry_point"):
            raise ManifestError(f"{path}: an API lab needs api, an existing technique and application.entry_point")
    elif m.get("technique") or m.get("api"):
        raise ManifestError(f"{path}: technique and api are for API labs only")
    techniques = list(m.get("techniques") or ([m["technique"]] if m.get("technique") else []))
    if any(t not in CATEGORIES or t in API_CATEGORIES for t in techniques) or \
            (m.get("technique") and techniques[0] != m["technique"]):
        raise ManifestError(f"{path}: techniques must start with technique and name existing categories")
    if m["difficulty"] in HARD_LEVELS:
        if m["category"] not in API_CATEGORIES:
            raise ManifestError(f"{path}: Very Hard and Insane labs are API labs")
        if m["difficulty"] == INSANE and len(set(techniques)) < 2:
            raise ManifestError(f"{path}: an Insane lab's chain uses at least two techniques")
        if not (path.parent / "solve.py").is_file():
            raise ManifestError(f"{path}: Very Hard and Insane labs ship labs/<id>/solve.py")
    script = path.parent / "solve.py"
    app, done = m["application"], m["completion"]
    accounts = list(m.get("accounts") or [])
    return Lab(
        id=m["id"], title=m["title"], category=m["category"], difficulty=m["difficulty"], engine=m["engine"],
        feature=app["feature"], route=app["route"], parameter=app["parameter"], query_context=app["query_context"],
        validator=done["validator"], summary=m["summary"], scenario=m["scenario"], objective=m["objective"],
        success=done["condition"], prerequisites=list(m["prerequisites"]), learning=list(m["learning_objectives"]),
        hints=list(m["hints"]),
        walkthrough=[Step(s["text"], s.get("code", "")) for s in m["solution"]["walkthrough"]],
        cwe=list(m["cwe"]),
        credentials=[(a["role"], a["username"], a["password"]) for a in accounts if a.get("you")],
        verbose_errors=bool(app.get("verbose_errors", False)), engine_notes=m.get("engine_notes", "") or "",
        optional=bool(m.get("optional", False)), order=int(m["order"]),
        feature_name=app.get("feature_name", app["feature"]), evidence=done.get("evidence", done["condition"]),
        source_to_sink=list(m.get("source_to_sink") or []), root_cause=m.get("root_cause", ""),
        remediation=m.get("remediation", ""), accounts=accounts,
        reset_procedure=(m.get("reset") or {}).get("procedure", ""),
        technique=m.get("technique", "") or "", api=m.get("api", "") or "", entry_point=app.get("entry_point", "") or "",
        techniques=techniques, solution_script=script.read_text(encoding="utf-8") if script.is_file() else "",
    )


def load(directory: Path | None = None) -> list[Lab]:
    directory = directory or labs_dir()
    labs = [_lab(p) for p in sorted(directory.glob("*/lab-manifest.yaml"))]
    if not labs:
        raise ManifestError(f"no lab manifests in {directory}")
    orders = [lab.order for lab in labs]
    if len(set(orders)) != len(orders):
        raise ManifestError("two labs share the same order")
    return sorted(labs, key=lambda lab: lab.order)


LABS: list[Lab] = load()
BY_ID: dict[str, Lab] = {lab.id: lab for lab in LABS}


def get(lab_id: str) -> Lab | None:
    return BY_ID.get(lab_id.upper()) if lab_id else None


def by_feature(lab_id: str, feature: str) -> bool:
    lab = get(lab_id)
    return bool(lab and lab.feature == feature)
