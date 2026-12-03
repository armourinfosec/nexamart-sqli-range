"""INTENTIONALLY VULNERABLE data access — for the training labs only.

Every function in this package builds SQL by string concatenation on purpose. Each one is registered with
``@vulnerability`` and documents:

  id         unique vulnerability identifier (NXV-<lab id>)
  lab        the lab that activates it
  feature    the business feature it replaces
  engine     the database engine it is written for
  cwe        CWE mapping
  route      affected route
  parameter  affected parameter
  context    where the input lands in the statement
  secure     the parameterised comparison implementation

A function only ever runs when the shopper's session is bound to that lab instance in *vulnerable* mode
(see ``ShopContext.vuln``). Its connection uses the lab's own least-privilege database account, its statement
is bounded by the watchdog in ``Database.raw`` and its outcome is reported to the lab validator via
``nexamart.labs.runtime.observe``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class VulnSpec:
    id: str
    lab: str
    feature: str
    engine: str
    cwe: tuple[str, ...]
    route: str
    parameter: str
    context: str
    secure: str
    func: Callable


REGISTRY: dict[str, VulnSpec] = {}


def vulnerability(*, id: str, lab: str, feature: str, engine: str, cwe: tuple[str, ...], route: str, parameter: str,
                  context: str, secure: str):
    def wrap(func: Callable) -> Callable:
        if lab in REGISTRY:
            raise RuntimeError(f"duplicate vulnerability for {lab}")
        REGISTRY[lab] = VulnSpec(id, lab, feature, engine, cwe, route, parameter, context, secure, func)
        func.vuln_id = id  # type: ignore[attr-defined]
        return func

    return wrap


def for_lab(lab_id: str) -> VulnSpec | None:
    _load()
    return REGISTRY.get(lab_id)


def all_specs() -> list[VulnSpec]:
    _load()
    return sorted(REGISTRY.values(), key=lambda s: s.id)


_loaded = False


def _load() -> None:
    global _loaded
    if _loaded:
        return
    from . import (accounts, api_graphql, api_graphql_hard, api_rest, api_rest_hard,  # noqa: F401
                   api_soap, api_soap_hard, catalog, engagement, orders)

    _loaded = True


def q(value) -> str:
    """Return the raw value as text. Deliberately *no* escaping — this is the bug being taught."""
    return "" if value is None else str(value)
