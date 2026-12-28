"""Backup, verification, restore and pruning."""

from __future__ import annotations

import contextlib
import datetime as dt
import fnmatch
import hashlib
import os
import random
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .backends import Backend, BackendError, ImmutableViolation, build_backend, now_utc
from .config import Config, Target
from .crypto import IntegrityError, Keys
from .repo import CHUNK_SIZE, Repository, RepositoryError, chunk_key
from .state import LockBusy, State

VERIFY_LEVELS = ("none", "structure", "data", "restore-test")


class BackupError(Exception):
    pass


@dataclass
class Opened:
    target: Target
    backend: Backend
    repo: Repository


@dataclass
class VerifyResult:
    target: str
    snapshot: str
    level: str
    sample_percent: float = 100
    files_checked: int = 0
    chunks_checked: int = 0
    errors: list[str] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def ok(self) -> bool:
        return not self.errors

    def as_dict(self) -> dict:
        return {"snapshot": self.snapshot, "level": self.level,
                "sample_percent": self.sample_percent, "files_checked": self.files_checked,
                "chunks_checked": self.chunks_checked, "errors": len(self.errors),
                "error_samples": self.errors[:20], "seconds": round(self.seconds, 2)}


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _hook(cfg: Config, name: str, env: dict | None = None) -> None:
    cmd = cfg.hooks.get(name)
    if not cmd:
        return
    proc = subprocess.run(cmd, shell=True, env={**os.environ, "LUMBUNG_EVENT": name, **(env or {})},
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise BackupError(f"hook {name} failed ({proc.returncode}): {proc.stderr.strip()}")


def _excluded(path: str, patterns: list[str]) -> bool:
    name = os.path.basename(path)
    return any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(path, p) for p in patterns)


def _rel(abs_path: str) -> str:
    return abs_path.lstrip("/") or "."


def new_snapshot_id() -> str:
    # Microsecond precision keeps lexical order == chronological order, even for back-to-back runs.
    return now_utc().strftime("%Y%m%dT%H%M%S.%fZ") + "-" + uuid.uuid4().hex[:8]


def _detach(target, backend, state: State, connected: bool = True) -> str | None:
    """Detach one offline target, confirm it is unreachable and record the result.

    Returns a description of the problem, or None. With connected=False (connect itself failed, e.g. the
    drive is in the vault) a failing disconnect_cmd is expected, so only reachability decides.
    """
    problem = None
    try:
        backend.disconnect()
    except Exception as exc:  # noqa: BLE001
        problem = str(exc) if connected else None
    try:
        if backend.attached():
            problem = problem or "target is still reachable after disconnect_cmd"
    except Exception as exc:  # noqa: BLE001
        problem = problem or f"could not confirm detach: {exc}"
    state.record(target.name, "detach", {"ok": problem is None, "error": problem})
    return problem


def open_targets(cfg: Config, passphrase: str,
                 names: list[str] | None = None) -> tuple[dict[str, Opened], dict[str, str]]:
    """Connect and open targets. An offline target that cannot be opened is detached again at once."""
    state = State(cfg.state_dir)
    opened, errors = {}, {}
    for t in cfg.targets:
        if names and t.name not in names:
            continue
        backend, connected = None, False
        try:
            backend = build_backend(t.spec)
            if t.offline:
                backend.connect()
            connected = True
            repo = Repository(backend, t.name).open(passphrase)
            opened[t.name] = Opened(t, backend, repo)
        except BaseException as exc:
            problem = _detach(t, backend, state, connected) if t.offline and backend else None
            if not isinstance(exc, Exception):  # Ctrl-C: release the targets opened so far, then stop
                opened.pop(t.name, None)
                disconnect_offline(cfg, state, opened)
                raise
            errors[t.name] = f"{type(exc).__name__}: {exc}"
            if problem:
                errors[t.name] += f"; DETACH PROBLEM: {problem}"
    return opened, errors


def disconnect_offline(cfg: Config, state: State, opened: dict[str, Opened]) -> dict[str, str]:
    problems = {}
    for name, o in opened.items():
        if o.target.offline and (problem := _detach(o.target, o.backend, state)):
            problems[name] = problem
    return problems


@contextlib.contextmanager
def target_session(cfg: Config, state: State, passphrase: str, names: list[str] | None = None):
    """Yield (opened, errors, detach_problems) and always detach offline targets, even when the job fails.

    detach_problems is filled in when the block exits.
    """
    opened, errors = open_targets(cfg, passphrase, names)
    detach: dict[str, str] = {}
    try:
        yield opened, errors, detach
    finally:
        detach.update(disconnect_offline(cfg, state, opened))


@contextlib.contextmanager
def reader_session(cfg: Config, state: State, passphrase: str, names: list[str] | None = None):
    """target_session for commands that only read.

    Offline media are opened only under the job lock, because closing the session detaches them. While
    another job runs they are reported as errors, and the online targets stay readable.
    """
    chosen = [t for t in cfg.targets if not names or t.name in names]
    busy: dict[str, str] = {}
    with contextlib.ExitStack() as stack:
        if any(t.offline for t in chosen):
            try:
                stack.enter_context(state.exclusive())
            except LockBusy as exc:
                busy = {t.name: f"offline target not opened: {exc}" for t in chosen if t.offline}
        usable = [t.name for t in chosen if t.name not in busy]
        if not usable:
            yield {}, busy, {}
            return
        with target_session(cfg, state, passphrase, usable) as (opened, errors, detach):
            errors.update(busy)
            yield opened, errors, detach


# --------------------------------------------------------------------------
# init
# --------------------------------------------------------------------------

def init_targets(cfg: Config, passphrase: str) -> dict[str, str]:
    """Initialise every target with one shared master key."""
    state = State(cfg.state_dir)
    results, keys, handles, connected, problems = {}, None, [], set(), {}
    try:
        for t in cfg.targets:
            backend = build_backend(t.spec)
            repo = Repository(backend, t.name)
            handles.append((t, backend, repo))
            if t.offline:
                backend.connect()
                connected.add(t.name)
            if repo.is_initialized():
                repo.open(passphrase)
                if keys and keys.key_id != repo.keys.key_id:
                    raise RepositoryError(f"{t.name} was initialised with a different key")
                keys = keys or repo.keys
                results[t.name] = "already initialised"
        keys = keys or Keys.generate()
        for t, backend, repo in handles:
            if t.name not in results:
                repo.init(keys, passphrase, kdf_n=cfg.kdf_n)
                results[t.name] = f"initialised ({backend.describe()}, key {keys.key_id})"
    finally:
        for t, backend, _ in handles:
            if t.offline and (problem := _detach(t, backend, state, t.name in connected)):
                problems[t.name] = problem
    if problems:
        raise BackendError(f"targets are initialised, but offline media was not detached: {problems}")
    return results


# --------------------------------------------------------------------------
# backup
# --------------------------------------------------------------------------

def scan(sources: list[str], exclude: list[str], on_error=None):
    """Yield every path to back up. Directories that cannot be listed are passed to on_error(OSError)."""
    for src in sources:
        if not os.path.lexists(src):
            raise BackupError(f"source {src} does not exist")
        if os.path.isdir(src) and not os.path.islink(src):
            for root, dirs, files in os.walk(src, onerror=on_error, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not _excluded(os.path.join(root, d), exclude))
                yield root
                for d in dirs:  # os.walk lists symlinks to directories here but never visits them
                    if os.path.islink(os.path.join(root, d)):
                        yield os.path.join(root, d)
                for f in sorted(files):
                    full = os.path.join(root, f)
                    if not _excluded(full, exclude):
                        yield full
        else:
            yield src


def _refresh_locks(o: Opened, state: State, cids: set[str], new: set[str], extra_keys: list[str]) -> int:
    """Keep every chunk a new snapshot depends on locked for the full retention window."""
    days = o.backend.lock_days
    if not days:
        return 0
    cache = state.lock_cache(o.target.name)
    now = now_utc()
    full = (now + dt.timedelta(days=days)).isoformat()
    threshold = (now + dt.timedelta(days=days / 2)).isoformat()
    extended = 0
    for key in [chunk_key(c) for c in cids] + extra_keys:
        cid = key.rsplit("/", 1)[-1]
        if cid in new or key.startswith("snapshots/"):
            cache[key] = full
            continue
        if cache.get(key, "") < threshold:
            o.backend.extend_retention(key)
            cache[key] = full
            extended += 1
    state.save_lock_cache(o.target.name, cache)
    return extended


def backup(cfg: Config, passphrase: str, tags: list[str] | None = None,
           verify_level: str | None = None, targets: list[str] | None = None) -> dict:
    state = State(cfg.state_dir)
    verify_level = verify_level or cfg.verify.get("after_backup", "restore-test")
    if verify_level not in VERIFY_LEVELS:
        raise BackupError(f"verify level must be one of {VERIFY_LEVELS}")
    with state.exclusive():
        _hook(cfg, "pre_backup")
        with target_session(cfg, state, passphrase, targets) as (opened, errors, detach):
            if not opened:
                _hook_failure(cfg, errors)
                raise BackupError(f"no target could be opened: {errors}")
            live = dict(opened)
            sid = new_snapshot_id()
            started = time.monotonic()
            entries, new_chunks = [], {n: set() for n in live}
            stats = {"files": 0, "dirs": 0, "symlinks": 0, "bytes": 0, "changed_during_backup": 0}

            skipped = set()

            def unreadable(exc: OSError, path: str | None = None) -> None:
                if isinstance(exc, FileNotFoundError):  # removed while the job was running
                    stats["changed_during_backup"] += 1
                else:
                    skipped.add(path or exc.filename)
                    errors[f"read:{path or exc.filename}"] = str(exc)

            def read_entry(path: str) -> dict | None:
                st = os.lstat(path)
                entry = {"path": _rel(path), "mode": stat.S_IMODE(st.st_mode), "mtime": st.st_mtime,
                         "uid": st.st_uid, "gid": st.st_gid}
                if stat.S_ISLNK(st.st_mode):
                    entry.update(type="symlink", target=os.readlink(path))
                    stats["symlinks"] += 1
                elif stat.S_ISDIR(st.st_mode):
                    entry["type"] = "dir"
                    stats["dirs"] += 1
                elif stat.S_ISREG(st.st_mode):
                    digest, chunks, size = hashlib.sha256(), [], 0
                    with open(path, "rb") as fh:
                        while data := fh.read(CHUNK_SIZE):
                            digest.update(data)
                            size += len(data)
                            cid = None
                            for name, o in list(live.items()):
                                try:
                                    cid, is_new = o.repo.put_chunk(data, cid)
                                    if is_new:
                                        new_chunks[name].add(cid)
                                except Exception as exc:  # noqa: BLE001
                                    errors[name] = f"write failed: {exc}"
                                    del live[name]
                            if not live:
                                raise BackupError(f"all targets failed: {errors}")
                            chunks.append(cid)
                        after = os.fstat(fh.fileno())
                    if after.st_mtime != st.st_mtime or after.st_size != size:
                        stats["changed_during_backup"] += 1
                    entry.update(type="file", size=size, sha256=digest.hexdigest(), chunks=chunks)
                    stats["files"] += 1
                    stats["bytes"] += size
                else:
                    return None  # sockets, fifos and devices are skipped on purpose
                return entry

            for path in scan(cfg.sources, cfg.exclude, unreadable):
                try:
                    entry = read_entry(path)
                except OSError as exc:
                    unreadable(exc, path)
                    continue
                if entry:
                    entries.append(entry)
            manifest = {"id": sid, "time": now_utc().isoformat(), "host": socket.gethostname(),
                        "sources": cfg.sources, "tags": tags or [], "version": __version__,
                        "stats": stats, "files": entries}
            results = {}
            for name, o in list(live.items()):
                try:
                    o.repo.put_snapshot(manifest)
                    cids = {c for e in entries for c in e.get("chunks", [])}
                    ext = _refresh_locks(o, state, cids, new_chunks[name], [f"snapshots/{sid}", "config"])
                    imm = o.backend.immutability()
                    rec = {"status": "ok", "snapshot": sid, "new_chunks": len(new_chunks[name]),
                           "locks_extended": ext, "unreadable": len(skipped),
                           "immutability": {"level": imm.level, "enforced": imm.enforced,
                                            "storage_enforced": imm.storage_enforced}}
                    state.record(name, "backup", rec)
                    results[name] = rec
                except Exception as exc:  # noqa: BLE001
                    errors[name] = f"snapshot write failed: {exc}"
                    del live[name]
            for name, err in errors.items():
                if name in opened or name in {t.name for t in cfg.targets}:
                    state.record(name, "backup", {"status": "failed", "error": err, "snapshot": sid})
            verify = {}
            if verify_level != "none":
                for name, o in live.items():
                    res = verify_repo(o.repo, sid, verify_level, cfg.verify.get("sample_percent", 100),
                                      scratch=cfg.verify.get("scratch_dir"))
                    state.record(name, "verify", res.as_dict())
                    verify[name] = res.as_dict()
        report = {"snapshot": sid, "seconds": round(time.monotonic() - started, 2), "stats": stats,
                  "targets": results, "errors": errors, "verify": verify, "detach_problems": detach}
        failed = bool(errors) or any(v["errors"] for v in verify.values()) or bool(detach)
        report["status"] = "failed" if failed else "ok"
        if failed:
            _hook_failure(cfg, errors, sid)
        else:
            _hook(cfg, "post_backup", {"LUMBUNG_STATUS": "ok", "LUMBUNG_SNAPSHOT": sid})
        return report


def _hook_failure(cfg: Config, errors: dict, sid: str = "") -> None:
    try:
        _hook(cfg, "on_failure", {"LUMBUNG_STATUS": "failed", "LUMBUNG_SNAPSHOT": sid,
                                  "LUMBUNG_ERRORS": "; ".join(f"{k}: {v}" for k, v in errors.items())})
    except BackupError:
        pass


# --------------------------------------------------------------------------
# verify
# --------------------------------------------------------------------------

def verify_repo(repo: Repository, sid: str, level: str, sample_percent: float = 100,
                scratch: str | None = None) -> VerifyResult:
    res = VerifyResult(repo.name, sid, level, sample_percent)
    t0 = time.monotonic()
    try:
        manifest = repo.load_snapshot(sid)
    except Exception as exc:  # noqa: BLE001
        res.errors.append(f"snapshot {sid}: {exc}")
        res.seconds = time.monotonic() - t0
        return res
    files = [e for e in manifest["files"] if e["type"] == "file"]
    cids = sorted({c for e in files for c in e["chunks"]})
    if level in ("structure", "data"):
        for c in cids:
            if not repo.has_chunk(c):
                res.errors.append(f"missing chunk {c}")
        if level == "data":
            chosen = _sample(cids, sample_percent)
            for c in chosen:
                if not repo.has_chunk(c):
                    continue
                try:
                    repo.get_chunk(c)
                except (IntegrityError, BackendError) as exc:
                    res.errors.append(str(exc))
            res.chunks_checked = len(chosen)
        res.files_checked = len(files)
    elif level == "restore-test":
        chosen = {e["path"] for e in _sample(files, sample_percent)}
        tmp = tempfile.mkdtemp(prefix="lumbung-restore-test-", dir=scratch)
        try:
            out = restore_snapshot([repo], manifest, tmp, include_exact=chosen, overwrite=True,
                                   restore_owner=False)
            res.errors.extend(out["errors"])
            res.chunks_checked = out["chunks_read"]
            # Independent second read of what landed on disk.
            for e in files:
                if e["path"] not in chosen:
                    continue
                p = Path(tmp) / e["path"]
                if not p.exists():
                    res.errors.append(f"{e['path']}: not restored")
                    continue
                h = hashlib.sha256()
                with p.open("rb") as fh:
                    while blk := fh.read(1 << 20):
                        h.update(blk)
                if h.hexdigest() != e["sha256"] or p.stat().st_size != e["size"]:
                    res.errors.append(f"{e['path']}: restored content differs from backup manifest")
                res.files_checked += 1
        finally:
            _force_rmtree(tmp)
    else:
        raise ValueError(f"unknown verify level {level}")
    res.seconds = time.monotonic() - t0
    return res


def _sample(items: list, percent: float) -> list:
    if percent >= 100 or not items:
        return list(items)
    k = max(1, int(len(items) * percent / 100))
    return random.sample(list(items), k)


def _force_rmtree(path: str) -> None:
    def onexc(func, p, _exc):
        os.chmod(os.path.dirname(p), 0o700)
        func(p)
    if os.path.exists(path):
        shutil.rmtree(path, onexc=onexc)


def verify(cfg: Config, passphrase: str, targets: list[str] | None, level: str,
           snapshot: str = "latest", sample_percent: float | None = None) -> dict:
    state = State(cfg.state_dir)
    sample = cfg.verify.get("sample_percent", 100) if sample_percent is None else sample_percent
    out = {}
    with state.exclusive():
        with target_session(cfg, state, passphrase, targets) as (opened, errors, _):
            for name, err in errors.items():
                state.record(name, "verify", {"level": level, "errors": 1, "error_samples": [err],
                                              "snapshot": None})
                out[name] = {"errors": 1, "error_samples": [err]}
            for name, o in opened.items():
                try:
                    snaps = o.repo.list_snapshots() if snapshot == "all" else [o.repo.resolve(snapshot)]
                except RepositoryError as exc:
                    rec = {"level": level, "errors": 1, "error_samples": [str(exc)], "snapshot": None}
                    state.record(name, "verify", rec)
                    out[name] = rec
                    continue
                agg = None
                for sid in snaps:
                    r = verify_repo(o.repo, sid, level, sample, scratch=cfg.verify.get("scratch_dir"))
                    if agg is None:
                        agg = r
                    else:
                        agg.files_checked += r.files_checked
                        agg.chunks_checked += r.chunks_checked
                        agg.errors += r.errors
                        agg.seconds += r.seconds
                        agg.snapshot = r.snapshot
                rec = agg.as_dict() | {"snapshots_checked": len(snaps)}
                state.record(name, "verify", rec)
                out[name] = rec
    return out


# --------------------------------------------------------------------------
# restore
# --------------------------------------------------------------------------

class ChunkReader:
    """Reads a chunk from the first copy that returns it intact."""

    def __init__(self, repos: list[Repository]):
        self.repos = repos
        self.fallbacks: list[str] = []
        self.reads = 0

    def get(self, cid: str) -> bytes:
        problems = []
        for i, repo in enumerate(self.repos):
            if not repo.has_chunk(cid):
                problems.append(f"{repo.name}: missing")
                continue
            try:
                data = repo.get_chunk(cid)
                self.reads += 1
                if i:
                    self.fallbacks.append(f"{cid[:12]} served by {repo.name} ({'; '.join(problems)})")
                return data
            except (IntegrityError, BackendError) as exc:
                problems.append(f"{repo.name}: {exc}")
        raise IntegrityError(f"chunk {cid[:12]} unreadable on every copy: {'; '.join(problems)}")


def _safe_join(dest_real: str, rel: str) -> str:
    if rel.startswith("/") or ".." in Path(rel).parts:
        raise IntegrityError(f"refusing unsafe path in manifest: {rel!r}")
    full = os.path.join(dest_real, rel)
    parent = os.path.realpath(os.path.dirname(full))
    if os.path.commonpath([parent, dest_real]) != dest_real:
        raise IntegrityError(f"refusing path that escapes the restore directory: {rel!r}")
    return full


def restore_snapshot(repos: list[Repository], manifest: dict, dest: str,
                     include: list[str] | None = None, include_exact: set[str] | None = None,
                     overwrite: bool = False, restore_owner: bool = True) -> dict:
    os.makedirs(dest, exist_ok=True)
    dest_real = os.path.realpath(dest)
    reader = ChunkReader(repos)
    errors, restored = [], 0
    prefixes = [p.strip("/") for p in include or []]

    def wanted(e: dict) -> bool:
        if include_exact is not None:
            return e["type"] != "file" or e["path"] in include_exact
        if not prefixes:
            return True
        return any(e["path"] == p or e["path"].startswith(p + "/") for p in prefixes)

    entries = [e for e in manifest["files"] if wanted(e)]
    for p in include or []:
        want = p.strip("/")
        if not any(e["path"] == want or e["path"].startswith(want + "/") for e in entries):
            errors.append(f"{p}: no such path in the snapshot")
    dirs = []
    for e in entries:
        try:
            path = _safe_join(dest_real, e["path"])
            if e["type"] == "dir":
                os.makedirs(path, exist_ok=True)
                dirs.append((path, e))
                continue
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if os.path.lexists(path):
                if not overwrite:
                    errors.append(f"{e['path']}: exists (use --overwrite)")
                    continue
                if os.path.isdir(path) and not os.path.islink(path):
                    shutil.rmtree(path)
                else:
                    os.unlink(path)
            if e["type"] == "symlink":
                os.symlink(e["target"], path)
                restored += 1
                continue
            digest = hashlib.sha256()
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".lumbung-")
            try:
                with os.fdopen(fd, "wb") as fh:
                    for cid in e["chunks"]:
                        data = reader.get(cid)
                        digest.update(data)
                        fh.write(data)
                if digest.hexdigest() != e["sha256"]:
                    raise IntegrityError(f"{e['path']}: sha256 mismatch after reassembly")
                os.replace(tmp, path)
            except BaseException:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise
            os.chmod(path, e["mode"])
            os.utime(path, (e["mtime"], e["mtime"]))
            if restore_owner and os.geteuid() == 0:
                os.lchown(path, e.get("uid", -1), e.get("gid", -1))
            restored += 1
        except (IntegrityError, OSError) as exc:
            errors.append(f"{e['path']}: {exc}")
    for path, e in reversed(dirs):
        try:
            os.chmod(path, e["mode"] | 0o700 if not restore_owner else e["mode"])
            os.utime(path, (e["mtime"], e["mtime"]))
        except OSError as exc:
            errors.append(f"{e['path']}: {exc}")
    return {"restored": restored, "errors": errors, "fallbacks": reader.fallbacks,
            "chunks_read": reader.reads}


def restore(cfg: Config, passphrase: str, snapshot: str, dest: str, source: str = "auto",
            include: list[str] | None = None, overwrite: bool = False) -> dict:
    state = State(cfg.state_dir)
    names = None if source == "auto" else [source]
    with reader_session(cfg, state, passphrase, names) as (opened, errors, _):
        ordered = sorted(opened.values(), key=lambda o: o.target.priority)
        manifest, sid, used = None, None, None
        for o in ordered:
            try:
                sid = o.repo.resolve(snapshot) if snapshot != "latest" else o.repo.resolve("latest")
                manifest, used = o.repo.load_snapshot(sid), o.target.name
                break
            except Exception as exc:  # noqa: BLE001
                errors[o.target.name] = str(exc)
        if manifest is None:
            raise RepositoryError(f"snapshot {snapshot!r} not readable on any target: {errors}")
        repos = [o.repo for o in ordered if sid in o.repo.list_snapshots()] or [o.repo for o in ordered]
        out = restore_snapshot(repos, manifest, dest, include=include, overwrite=overwrite)
        out.update(snapshot=sid, manifest_from=used, target_errors=errors)
        return out


# --------------------------------------------------------------------------
# prune
# --------------------------------------------------------------------------

def select_keep(snapshot_ids: list[str], rules: dict) -> set[str]:
    def when(sid: str) -> dt.datetime:
        stamp = sid.split("-")[0]
        fmt = "%Y%m%dT%H%M%S.%fZ" if "." in stamp else "%Y%m%dT%H%M%SZ"
        return dt.datetime.strptime(stamp, fmt)

    ordered = sorted(snapshot_ids, key=lambda s: (when(s), s), reverse=True)
    keep = set(ordered[: int(rules.get("keep_last", 0))])
    for rule, bucket in (("keep_daily", lambda d: d.date()),
                         ("keep_weekly", lambda d: d.isocalendar()[:2]),
                         ("keep_monthly", lambda d: (d.year, d.month))):
        seen, limit = set(), int(rules.get(rule, 0))
        for sid in ordered:
            b = bucket(when(sid))
            if b in seen:
                continue
            if len(seen) >= limit:
                break
            seen.add(b)
            keep.add(sid)
    return keep


def prune(cfg: Config, passphrase: str, targets: list[str] | None = None, dry_run: bool = False) -> dict:
    state = State(cfg.state_dir)
    out = {}
    with state.exclusive():
        with target_session(cfg, state, passphrase, targets) as (opened, errors, _):
            for name, o in opened.items():
                rules = {**cfg.retention, **(o.target.spec.get("retention") or {})}
                snaps = o.repo.list_snapshots()
                keep = select_keep(snaps, rules)
                removed, locked = [], []
                for sid in snaps:
                    if sid in keep:
                        continue
                    if dry_run:
                        removed.append(sid)
                        continue
                    try:
                        o.repo.delete_snapshot(sid)
                        removed.append(sid)
                    except ImmutableViolation:
                        locked.append(sid)
                survivors = sorted(keep) if dry_run else [s for s in snaps if s not in removed]
                referenced = set()
                for sid in survivors:
                    referenced |= {c for e in o.repo.load_snapshot(sid)["files"] for c in e.get("chunks", [])}
                garbage = o.repo.all_chunks() - referenced
                freed, chunk_locked = 0, 0
                for cid in sorted(garbage):
                    if dry_run:
                        freed += 1
                        continue
                    try:
                        o.repo.delete_chunk(cid)
                        freed += 1
                    except ImmutableViolation:
                        chunk_locked += 1
                rec = {"kept": len(keep), "removed": removed, "locked_snapshots": locked,
                       "chunks_removed": freed, "chunks_locked": chunk_locked, "dry_run": dry_run}
                if not dry_run:
                    state.record(name, "prune", {k: v if not isinstance(v, list) else len(v) for k, v in rec.items()})
                out[name] = rec
            for name, err in errors.items():
                out[name] = {"error": err}
    return out
