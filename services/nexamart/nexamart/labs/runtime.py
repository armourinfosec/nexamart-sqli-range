"""Lab validation runtime.

Validators look at *behaviour*, never at the payload text:

* rows the database actually returned to the vulnerable feature (``observe``),
* database error text that reached the browser (``observe``),
* measured statement time (``observe``),
* sessions created and orders placed (``on_session`` / ``on_order``),
* interactions received by the local collaborator (``check_oast``, polled by the academy).

Values that merely echo the attacker's own input are ignored where that would otherwise count (for example a
version string typed into the request). Secrets are random per lab instance, so they cannot be known in advance.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from ..db import seed
from ..db.engines import Database, RawResult
from . import catalog
from .state import StateStore

log = logging.getLogger("nexamart.runtime")


@dataclass
class LabRun:
    """The lab a shop request is bound to."""

    lab: catalog.Lab
    instance: dict
    mode: str  # "vulnerable" | "secure"
    state: StateStore
    settings: Any
    db: Database
    notes: list[str] = field(default_factory=list)

    @property
    def secrets(self) -> dict:
        return self.instance.get("secrets") or {}

    @property
    def generation(self) -> int:
        return int(self.instance.get("generation") or 0)

    @property
    def vulnerable(self) -> bool:
        return self.mode == "vulnerable"

    def solved(self, how: str) -> bool:
        if not self.vulnerable:
            return False
        newly = self.state.mark_solved(self.lab.id, self.generation, how)
        if newly:
            log.info("lab %s solved: %s", self.lab.id, how)
        return newly

    def event(self, kind: str, message: str) -> None:
        try:
            self.state.event(self.lab.id, self.generation, kind, message)
        except Exception:
            log.exception("could not record event")


def _cells(result: RawResult) -> list[str]:
    return [str(c) for c in result.cells() if c is not None]


def _echoed(value: str, inputs: Iterable[str]) -> bool:
    v = value.lower()
    return any(v in (i or "").lower() for i in inputs)


# ---------------------------------------------------------------------- row / error validators
def _unreleased_rows(run: LabRun, result: RawResult, inputs) -> str | None:
    if not result.ok or "id" not in result.columns:
        return None
    hidden = {int(r["id"]) for r in run.db.query("SELECT id FROM products WHERE is_released = 0")}
    ids = set()
    for row in result.rows:
        try:
            ids.add(int(row.get("id")))
        except (TypeError, ValueError):
            continue
    found = ids & hidden
    if found:
        return f"Category listing returned {len(found)} unreleased product(s) (ids {sorted(found)[:5]})"
    return None


def _internal_store_rows(run: LabRun, result: RawResult, inputs) -> str | None:
    if not result.ok:
        return None
    internal = {r["name"] for r in run.db.query("SELECT name FROM stores WHERE is_public = 0")}
    hit = sorted(internal & set(_cells(result)))
    return f"Availability lookup returned non-public locations: {', '.join(hit)}" if hit else None


def _multi_customer_rows(run: LabRun, result: RawResult, inputs) -> str | None:
    if not result.ok or "order_number" not in result.columns:
        return None
    numbers = [str(r["order_number"]) for r in result.rows if r.get("order_number")]
    if len(numbers) < 5:
        return None
    owners = set()
    for i in range(0, len(numbers), 200):
        chunk = numbers[i:i + 200]
        ph = ", ".join(["%s"] * len(chunk))
        for r in run.db.query(f"SELECT user_id, contact_email FROM orders WHERE order_number IN ({ph})", chunk):
            if r["user_id"] != seed.LEARNER_ID:
                owners.add(r["user_id"] or r["contact_email"])
    if len(owners) >= 5:
        return f"Order tracking returned orders belonging to {len(owners)} other customers"
    return None


def _null_row(run: LabRun, result: RawResult, inputs) -> str | None:
    if result.ok and any(all(v is None for v in t) for t in result.tuples):
        return f"Search returned an all-NULL row ({len(result.columns)} columns)"
    return None


def _marker_row(run: LabRun, result: RawResult, inputs) -> str | None:
    marker = run.secrets.get("marker", "")
    if result.ok and marker and any(marker in c for c in _cells(result)):
        return f"Price list returned the marker string {marker!r} from the database"
    return None


def _version_row(run: LabRun, result: RawResult, inputs) -> str | None:
    if not result.ok:
        return None
    version = str(run.db.scalar("SELECT VERSION() AS v") or "")
    if version and any(version in c for c in _cells(result)) and not _echoed(version, inputs):
        return f"Comparison query returned the server version {version!r}"
    return None


def _customer_record_rows(run: LabRun, result: RawResult, inputs) -> str | None:
    email, phone = run.secrets.get("target_email", ""), run.secrets.get("target_phone", "")
    blob = "\n".join(_cells(result)) if result.ok else ""
    if email and phone and email in blob and phone in blob:
        return "Price list returned Dana Whitfield's e-mail address and phone number"
    return None


def _kb_key_rows(run: LabRun, result: RawResult, inputs) -> str | None:
    key = run.secrets.get("kb_key", "")
    if result.ok and key and any(key in c for c in _cells(result)):
        return "Help search returned the Helpdesk Sync production API key"
    return None


def _error_discloses_db_user(run: LabRun, result: RawResult, inputs) -> str | None:
    account = run.secrets.get("db_account", "")
    if result.error and account and account in result.error.engine_message and not _echoed(account, inputs):
        return f"A database error disclosed the service account {account!r}"
    return None


def _slow_statement(run: LabRun, result: RawResult, inputs) -> str | None:
    threshold = float(run.settings.time_threshold_s)
    if result.elapsed >= threshold:
        return f"Injected statement ran for {result.elapsed:.1f}s (threshold {threshold:.0f}s)"
    return None


# ---------------------------------------------------------------------- Very Hard and Insane: a secret came back
def _returned(run: LabRun, result: RawResult, inputs, *values: str) -> bool:
    """Every value is in what the vulnerable query returned (its rows or its error text), and none was typed in."""
    values = tuple(v for v in values if v)
    if not values or any(_echoed(v, inputs) for v in values):
        return False
    blob = "\n".join(_cells(result)) if result.ok else ""
    if result.error:
        blob += "\n" + str(result.error.engine_message)
    return all(v in blob for v in values)


def _reset_token_disclosed(run: LabRun, result: RawResult, inputs) -> str | None:
    if _returned(run, result, inputs, run.secrets.get("reset_token", "")):
        return "The query returned the administrator's password-reset token"
    return None


def _kb_key_disclosed(run: LabRun, result: RawResult, inputs) -> str | None:
    if _returned(run, result, inputs, run.secrets.get("kb_key", "")):
        return "The query returned the Helpdesk Sync production API key"
    return None


def _customer_record_disclosed(run: LabRun, result: RawResult, inputs) -> str | None:
    if _returned(run, result, inputs, run.secrets.get("target_email", ""), run.secrets.get("target_phone", "")):
        return "The query returned Dana Whitfield's e-mail address and phone number"
    return None


def _staff_coupon_disclosed(run: LabRun, result: RawResult, inputs) -> str | None:
    if _returned(run, result, inputs, run.secrets.get("internal_coupon", "")):
        return "The query returned the staff-only coupon code"
    return None


ROW_VALIDATORS: dict[str, Callable[[LabRun, RawResult, list], str | None]] = {
    "unreleased_rows": _unreleased_rows,
    "internal_store_rows": _internal_store_rows,
    "multi_customer_rows": _multi_customer_rows,
    "null_row": _null_row,
    "marker_row": _marker_row,
    "version_row": _version_row,
    "customer_record_rows": _customer_record_rows,
    "kb_key_rows": _kb_key_rows,
    "error_discloses_db_user": _error_discloses_db_user,
    "slow_statement": _slow_statement,
    "reset_token_disclosed": _reset_token_disclosed,
    "kb_key_disclosed": _kb_key_disclosed,
    "customer_record_disclosed": _customer_record_disclosed,
    "staff_coupon_disclosed": _staff_coupon_disclosed,
}


def observe(run: LabRun | None, result: RawResult, inputs: list[str]) -> None:
    """Called by every vulnerable query after it runs."""
    if run is None or not run.vulnerable:
        return
    fn = ROW_VALIDATORS.get(run.lab.validator)
    if fn is None:
        return
    try:
        how = fn(run, result, inputs)
    except Exception:
        log.exception("validator %s failed", run.lab.validator)
        return
    if how:
        run.solved(how)


# ---------------------------------------------------------------------- state validators
def on_session(run: LabRun | None, user: dict, method: str) -> None:
    if run is None or not run.vulnerable or run.lab.validator != "admin_session":
        return
    if int(user.get("id") or 0) == seed.ADMIN_ID or user.get("role") == "admin":
        run.solved(f"Signed in as {user.get('username')} via {method}")


def on_order(run: LabRun | None, order_number: str, coupon: dict | None) -> None:
    if run is None or not run.vulnerable or run.lab.validator != "internal_coupon_order":
        return
    if coupon and int(coupon.get("is_internal") or 0) == 1:
        run.solved(f"Order {order_number} placed with internal coupon {coupon.get('code')}")


def check_oast(lab: catalog.Lab, inst: dict, interactions: list[dict]) -> str | None:
    """Evaluate collaborator interactions for an out-of-band lab (called by the academy)."""
    sec = inst.get("secrets") or {}
    collab = sec.get("collab_id", "")
    mine = [i for i in interactions if i.get("collab_id") == collab]
    if not mine:
        return None
    if lab.validator == "oast_lookup":
        first = mine[-1]
        return f"Collaborator received a {first.get('type', 'DNS').upper()} interaction for {sec.get('collab_domain')}"
    if lab.validator in ("oast_secret", "oast_kb_key"):
        token = sec.get("reset_token" if lab.validator == "oast_secret" else "kb_key", "")
        for i in mine:
            hay = " ".join(str(i.get(k, "")) for k in ("extracted", "qname", "path", "query", "host", "detail")).lower()
            if token and token.lower() in hay:
                what = "reset token" if lab.validator == "oast_secret" else "Helpdesk Sync production API key"
                return f"Collaborator received the {what} via {i.get('type', 'dns').upper()}"
    return None
