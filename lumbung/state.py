"""Local job journal and host-level operation lock."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
from pathlib import Path

from .backends import now_utc


class LockBusy(Exception):
    pass


class State:
    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.file = self.dir / "state.json"
        self.journal = self.dir / "journal.jsonl"

    def load(self) -> dict:
        if not self.file.exists():
            return {"targets": {}}
        return json.loads(self.file.read_text())

    def record(self, target: str, kind: str, data: dict) -> None:
        state = self.load()
        entry = {"time": now_utc().isoformat(), **data}
        state.setdefault("targets", {}).setdefault(target, {})[kind] = entry
        tmp = self.file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2))
        os.replace(tmp, self.file)
        with self.journal.open("a") as fh:
            fh.write(json.dumps({"target": target, "kind": kind, **entry}) + "\n")

    def target(self, name: str) -> dict:
        return self.load().get("targets", {}).get(name, {})

    def lock_cache(self, target: str) -> dict:
        path = self.dir / f"locks-{target}.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def save_lock_cache(self, target: str, cache: dict) -> None:
        (self.dir / f"locks-{target}.json").write_text(json.dumps(cache))

    @contextlib.contextmanager
    def exclusive(self):
        """Serialise backup, prune and restore-test runs on this host."""
        fh = (self.dir / "lumbung.lock").open("w")
        try:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise LockBusy("another Lumbung job is running") from exc
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)
            fh.close()
