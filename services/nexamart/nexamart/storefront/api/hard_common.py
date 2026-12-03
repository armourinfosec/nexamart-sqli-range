"""Shared pieces of the Very Hard and Insane API labs: edge rule sets, background jobs and problem answers.

The rule sets are the kind of defence a team puts in front of an API (a WAF-style signature list). They are real
defences of the shop, in the vulnerable and the secure build alike; the labs teach why they are not enough.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from typing import Callable

from flask import jsonify

from ...db.engines import Database
from ..context import ShopContext, lab_database

log = logging.getLogger("nexamart.api.jobs")

# ---------------------------------------------------------------------- edge rule sets (CRS-style signatures)
BODY_RULES = [  # applied to the raw request body, as received
    ("942100", "SQL quote", re.compile(r"'")),
    ("942110", "SQL comment sequence", re.compile(r"--|#|/\*")),
    ("942120", "Statement separator", re.compile(r";")),
    ("942130", "SQL keyword", re.compile(
        r"\b(union|select|insert|update|delete|sleep|benchmark|waitfor|or|and|from|where|substring|ascii)\b", re.I)),
]
HEADER_RULES = [  # applied to custom header values (time-based attack signatures)
    ("943110", "SQL comment sequence", re.compile(r"--|#|/\*")),
    ("943120", "Statement separator", re.compile(r";")),
    ("943130", "Delay function", re.compile(r"\b(waitfor|sleep|benchmark|pg_sleep|dbms_lock)\b", re.I)),
    ("943140", "Extended procedure", re.compile(r"\bxp_\w+", re.I)),
    ("943150", "UNION query", re.compile(r"\bunion\b", re.I)),
]
QUERY_TEXT_RULES = [  # applied to a GraphQL document's text (not to its variables)
    ("944100", "SQL quote", re.compile(r"'")),
    ("944110", "SQL comment sequence", re.compile(r"--|/\*")),
    ("944120", "Statement separator", re.compile(r";")),
    ("944130", "SQL keyword", re.compile(r"\b(union|select|sleep|waitfor|pg_sleep)\b", re.I)),
]


def matched_rule(text: str, rules) -> tuple[str, str] | None:
    for rule_id, name, pattern in rules:
        if pattern.search(text or ""):
            return rule_id, name
    return None


# ---------------------------------------------------------------------- answers
def problem(status: int, title: str, detail: str | None = None, **extra):
    """RFC 9457 problem details (the v3 preview's error format)."""
    body = {"type": "about:blank", "title": title, "status": status, **extra}
    if detail:
        body["detail"] = detail
    resp = jsonify(body)
    resp.status_code = status
    resp.headers["Content-Type"] = "application/problem+json"
    return resp


# ---------------------------------------------------------------------- background jobs
def run_later(ctx, name: str, work: Callable[[ShopContext, Database], None]) -> None:
    """Run ``work`` after the response is sent, on its own connection to the same lab database (as the order export
    and the carrier-tracking jobs do). Errors are logged and never reach the client."""
    run, settings = ctx.run, ctx.settings
    inst = run.instance if run else None

    def job():
        time.sleep(settings.export_job_delay_s)
        db = lab_database(settings, inst) if inst else Database.from_dsn(settings.live_dsn, label="live")
        try:
            if run is not None:
                run.db = db
            work(ShopContext(db=db, settings=settings, run=run), db)
        except Exception:
            log.info("background job %s finished with an error (suppressed)", name)
        finally:
            db.close()

    threading.Thread(target=job, name=name, daemon=True).start()
