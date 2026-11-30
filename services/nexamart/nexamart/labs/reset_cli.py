"""Reset lab instances from the command line (used by `./nexamart reset`).

    python -m nexamart.labs.reset_cli all       rebuild every lab whose engine is running
    python -m nexamart.labs.reset_cli WHR-01    rebuild one lab

Runs inside the academy container, which holds the engines' admin credentials. It does exactly what the academy's
"Reset lab" button does: rebuild the lab's database from its template with fresh secrets, bump the instance
generation (signing out shop sessions bound to the old instance) and clear the lab's collaborator interactions.
Academy progress (solved before, hints, solutions viewed) is kept.
"""
from __future__ import annotations

import sys

from ..academy import OastClient
from ..config import settings
from ..db.engines import Database
from . import catalog
from .provisioner import Provisioner
from .state import StateStore


def main(argv: list[str]) -> int:
    target = (argv[0] if argv else "all").strip()
    if target.lower() == "all":
        labs = list(catalog.LABS)
    else:
        lab = catalog.get(target)
        if lab is None:
            print(f"Unknown lab {target!r}. Lab ids: {', '.join(l.id for l in catalog.LABS)}", file=sys.stderr)
            return 2
        labs = [lab]
    s = settings()
    state = StateStore(Database.from_dsn(s.state_dsn, label="state"))
    prov = Provisioner(s, state)
    oast = OastClient(s.oast_api_url)
    engines = prov.refresh_availability()
    failed = 0
    for lab in labs:
        if not engines.get(lab.engine):
            print(f"{lab.id}: skipped ({lab.engine} is not running)")
            continue
        old = state.instance(lab.id)
        inst = prov.provision(lab.id, reason="reset")
        if old:
            oast.clear((old.get("secrets") or {}).get("collab_id", ""))
        if inst.get("status") == "ready":
            print(f"{lab.id}: reset (generation {inst.get('generation')})")
        else:
            failed += 1
            print(f"{lab.id}: FAILED — {inst.get('status_detail')}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
