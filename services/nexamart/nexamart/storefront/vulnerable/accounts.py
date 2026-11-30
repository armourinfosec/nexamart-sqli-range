"""Vulnerable account queries (WHR-02, BLD-02, SEC-01, SEC-02).

INTENTIONALLY VULNERABLE. See the package docstring.
"""
from __future__ import annotations

from dataclasses import dataclass

from ...db import seed
from ...labs import runtime
from ..repositories import accounts as secure_accounts
from ..repositories.accounts import USER_COLS, now
from . import q, vulnerability


@dataclass
class AuthResult:
    user: dict | None
    message: str = ""


def _run(ctx, sql: str, inputs: list):
    result = ctx.db.raw(sql, max_seconds=ctx.settings.max_query_s, concurrency=ctx.settings.max_concurrent_queries)
    runtime.observe(ctx.run, result, [q(i) for i in inputs])
    return result


GENERIC = "Incorrect username or password."


@vulnerability(
    id="NXV-WHR-02", lab="WHR-02", feature="auth.login", engine="mysql", cwe=("CWE-89", "CWE-287"),
    route="POST /account/login", parameter="username",
    context="string literal in WHERE username = '…' AND password_hash = SHA2(CONCAT(password_salt, '…'), 256)",
    secure="nexamart.storefront.repositories.accounts.authenticate")
def login_single_statement(ctx, username: str, password: str) -> AuthResult:
    # VULNERABLE: username and password are both concatenated into one credential-checking statement.
    sql = (f"SELECT {USER_COLS} FROM users u JOIN roles r ON r.id = u.role_id "
           f"WHERE u.username = '{q(username)}' AND u.password_hash = SHA2(CONCAT(u.password_salt, '{q(password)}'), 256) "
           "AND u.status = 'active'")
    result = _run(ctx, sql, [username, password])
    if result.error:
        return AuthResult(None, "We couldn't sign you in right now. Please try again.")
    rows = result.rows
    return AuthResult(rows[0] if rows else None, "" if rows else GENERIC)


@vulnerability(
    id="NXV-BLD-02", lab="BLD-02", feature="auth.login", engine="mysql", cwe=("CWE-89", "CWE-204"),
    route="POST /account/login", parameter="username",
    context="string literal in WHERE username = '…'; password verified in code; distinct error messages",
    secure="nexamart.storefront.repositories.accounts.authenticate")
def login_lookup_then_verify(ctx, username: str, password: str) -> AuthResult:
    # VULNERABLE: the account lookup concatenates the username. The password check itself is done in code.
    sql = (f"SELECT {USER_COLS}, u.password_hash, u.password_salt FROM users u JOIN roles r ON r.id = u.role_id "
           f"WHERE u.username = '{q(username)}' AND u.status = 'active'")
    result = _run(ctx, sql, [username])
    if result.error:
        return AuthResult(None, "Sign-in is temporarily unavailable. Please try again.")
    rows = result.rows
    if not rows:
        return AuthResult(None, "We couldn't find an account with that username.")
    if not secure_accounts.verify(rows[0], password):
        return AuthResult(None, "The password you entered is incorrect.")
    return AuthResult(rows[0])


@vulnerability(
    id="NXV-SEC-01", lab="SEC-01", feature="account.change_password", engine="mysql", cwe=("CWE-89",),
    route="POST /account/register → POST /account/password", parameter="username (stored at registration)",
    context="stored value in UPDATE … WHERE username = '…'",
    secure="nexamart.storefront.repositories.accounts.change_password")
def change_password(ctx, user_id: int, new_password: str) -> int:
    # The username is read back from the database (it was stored safely at registration) ...
    row = ctx.db.one("SELECT username FROM users WHERE id = %s", (int(user_id),))
    stored_username = row["username"] if row else ""
    salt = seed.new_salt()
    new_hash = seed.hash_password(new_password, salt)
    # VULNERABLE (second order): ... and then trusted inside a string-built UPDATE.
    sql = (f"UPDATE users SET password_hash = '{new_hash}', password_salt = '{salt}', "
           f"updated_at = '{now():%Y-%m-%d %H:%M:%S}' WHERE username = '{q(stored_username)}'")
    result = _run(ctx, sql, [])
    if result.error:
        raise result.error
    if ctx.run is not None:
        admin = ctx.db.one("SELECT password_hash FROM users WHERE id = %s", (seed.ADMIN_ID,))
        if admin and admin["password_hash"] == new_hash and int(user_id) != seed.ADMIN_ID:
            ctx.run.event("second-order", "Password change for a customer account updated the administrator's password")
    return result.rowcount


@vulnerability(
    id="NXV-SEC-02", lab="SEC-02", feature="account.saved_search_matches", engine="mysql", cwe=("CWE-89",),
    route="POST /search/save → GET /account", parameter="saved search text",
    context="stored value inside LIKE '%…%' in the dashboard widget (3 columns)",
    secure="nexamart.storefront.repositories.engagement.search_matches")
def saved_search_matches(ctx, query_text: str) -> list[dict]:
    # VULNERABLE (second order): stored search text is concatenated when the dashboard re-runs it.
    sql = ("SELECT p.id, p.name, p.price FROM products p "
           f"WHERE p.is_released = 1 AND p.name LIKE '%{q(query_text)}%' ORDER BY p.created_at DESC LIMIT 4")
    result = _run(ctx, sql, [])
    if result.error:
        return []  # the widget fails quietly, as dashboard widgets usually do
    return result.rows
