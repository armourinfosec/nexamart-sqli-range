"""Solve notification feed (templates/solve-notification.md): the range-wide in-app switch and the stream of solves.

This only announces solves; it never decides them. Solves are the ``solved`` events the training state already
records (``StateStore.mark_solved``), whether the shop wrote them (row, timing, session and order validators) or the
academy did (the out-of-band check). Every ``/__solve/events`` stream reads them, and the switch, straight from that
shared store once a second, so it does not matter which process recorded a solve or changed the switch.

The out-of-band labs are judged by the academy polling the local collaborator. That same check (``check_oob``) runs
here on a 3-second timer, so an out-of-band solve is recorded, and reaches the streams, with no academy page open.
Only one process runs the timer: it holds an exclusive lock on a file in the data directory, and another process
takes over if the holder goes away. The check and its completion conditions are unchanged; only the trigger is new.
"""
from __future__ import annotations

import fcntl
import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator

from ..labs import catalog
from ..labs.state import StateStore

log = logging.getLogger("nexamart.solve_feed")

REPLAY_SECONDS = 600      # a page opened up to 10 minutes after a solve still hears about it
KEEPALIVE_SECONDS = 15    # a comment line this often keeps proxies from closing the stream
POLL_SECONDS = 1.0        # how often each stream reads the shared store for new solves and switch changes
OOB_CHECK_SECONDS = 3.0   # how often the out-of-band labs' collaborator check runs
SETTING_KEY = "solve:in_app"
_SOLVED = "SELECT e.id, e.lab_id, e.generation, e.created_at FROM lab_events e"


def _iso(value) -> str:
    if isinstance(value, str):
        value = datetime.strptime(value[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S")
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


class SolveFeed:
    def __init__(self, state: StateStore, check_oob: Callable[[catalog.Lab, dict | None], None] | None = None,
                 lock_path: Path | None = None):
        self.state = state
        self.check_oob = check_oob
        self.lock_path = lock_path
        self.keepalive = KEEPALIVE_SECONDS
        self.poll = POLL_SECONDS
        self.interval = OOB_CHECK_SECONDS
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock_file = None

    # ------------------------------------------------------------------ the switch
    def in_app(self) -> bool:
        return self.state.setting(SETTING_KEY) != "0"   # starts On: no stored value means On

    def set_in_app(self, value: bool) -> None:
        self.state.set_setting(SETTING_KEY, "1" if value else "0")

    # ------------------------------------------------------------------ solves, from the shared store
    def _solve(self, row: dict) -> dict | None:
        lab = catalog.get(row["lab_id"])
        if lab is None:
            return None
        return {"lab": lab.id, "title": lab.title, "generation": int(row["generation"]),
                "solved_at": _iso(row["created_at"])}

    def _last_id(self) -> int:
        return int(self.state.db.scalar("SELECT MAX(id) AS m FROM lab_events") or 0)

    def recent(self, up_to: int) -> list[dict]:
        """The replay: each lab's latest solve of the last 10 minutes, oldest first, and only while it is still that
        lab's current generation (a reset drops it). ``solved_at`` comes from the stored event, so every replay of
        one solve carries the same value."""
        rows = self.state.db.query(
            _SOLVED + " JOIN lab_instances i ON i.lab_id = e.lab_id AND i.generation = e.generation"
            " WHERE e.kind = %s AND e.created_at >= %s AND e.id <= %s ORDER BY e.id",
            ("solved", _utcnow() - timedelta(seconds=REPLAY_SECONDS), up_to))
        latest = {r["lab_id"]: r for r in rows}  # ordered by id, so the last one per lab wins
        ordered = sorted(latest.values(), key=lambda r: int(r["id"]))
        return [s for s in (self._solve(r) for r in ordered) if s]

    def since(self, last_id: int) -> list[tuple[int, dict]]:
        rows = self.state.db.query(_SOLVED + " WHERE e.kind = %s AND e.id > %s ORDER BY e.id", ("solved", last_id))
        return [(int(r["id"]), s) for r in rows if (s := self._solve(r))]

    def events(self) -> Iterator[tuple[str, dict | None]]:
        """One stream: ("settings", …), the replay, then new solves and switch changes as they reach the store, and
        ("keepalive", None) after every quiet ``keepalive`` seconds. Runs until the client goes away."""
        last = self._last_id()
        in_app = self.in_app()
        yield "settings", {"in_app": in_app}
        for solve in self.recent(last):
            yield "solved", solve
        quiet = 0.0
        while not self._stop.is_set():
            time.sleep(self.poll)
            sent = False
            for row_id, solve in self.since(last):
                last = row_id
                sent = True
                yield "solved", solve
            now = self.in_app()
            if now != in_app:
                in_app = now
                sent = True
                yield "settings", {"in_app": now}
            quiet = 0.0 if sent else quiet + self.poll
            if quiet >= self.keepalive:
                quiet = 0.0
                yield "keepalive", None

    # ------------------------------------------------------------------ the out-of-band timer (one process)
    def check_out_of_band(self) -> None:
        if self.check_oob is None:
            return
        insts = self.state.instances()
        for lab in catalog.LABS:
            if lab.category == "oob":
                self.check_oob(lab, insts.get(lab.id))

    def _hold_timer_lock(self) -> bool:
        if self.lock_path is None or self._lock_file is not None:
            return True
        handle = open(self.lock_path, "a+")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            return False
        self._lock_file = handle
        return True

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                if self._hold_timer_lock():
                    self.check_out_of_band()
            except Exception:
                log.debug("out-of-band check failed", exc_info=True)
            self._stop.wait(self.interval)
        if self._lock_file is not None:
            self._lock_file.close()  # releases the lock for another process
            self._lock_file = None

    def start(self) -> "SolveFeed":
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, daemon=True, name="solve-timer")
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
