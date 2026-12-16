"""Storage backends.

A backend stores opaque, already-encrypted objects under slash-separated keys.
Backends also report two properties the 3-2-1-1-1-0 policy depends on:

* immutability(): whether writes are locked against change or deletion, and
  which layer enforces the lock (software, filesystem, or S3 Object Lock);
* attached(): whether an offline (air-gapped) target is currently reachable.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

UTC = dt.UTC


class BackendError(Exception):
    pass


class ImmutableViolation(BackendError):
    """A write or delete was refused because the object is retention-locked."""


@dataclass
class ImmutabilityStatus:
    enforced: bool
    level: str  # none | software | filesystem | object-lock-governance | object-lock-compliance
    detail: str

    @property
    def storage_enforced(self) -> bool:
        return self.enforced and self.level != "software"


def now_utc() -> dt.datetime:
    return dt.datetime.now(UTC)


def _run(cmd: str, what: str) -> None:
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if proc.returncode != 0:
        raise BackendError(f"{what} failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")


class Backend:
    lock_days: int | None = None

    def put(self, key: str, data: bytes) -> None: raise NotImplementedError
    def get(self, key: str) -> bytes: raise NotImplementedError
    def exists(self, key: str) -> bool: raise NotImplementedError
    def list(self, prefix: str) -> list[str]: raise NotImplementedError
    def delete(self, key: str) -> None: raise NotImplementedError
    def retain_until(self, key: str) -> dt.datetime | None: return None
    def extend_retention(self, key: str) -> None: return None
    def immutability(self) -> ImmutabilityStatus:
        return ImmutabilityStatus(False, "none", "no retention lock configured")

    # offline / air-gap support
    offline: dict | None = None
    def connect(self) -> None: return None
    def disconnect(self) -> None: return None
    def attached(self) -> bool: return True
    def describe(self) -> str: return self.__class__.__name__


class LocalBackend(Backend):
    """Directory backend for local disks, NAS mounts, USB drives and tape-like LTFS mounts.

    worm: {"days": N, "chattr": bool}
      Objects are written once (never overwritten), set read-only, and a
      retention ledger refuses deletion before the lock expires. With
      chattr: true and root privileges, `chattr +i` adds a filesystem-level
      immutable flag (hardened-repository style).
    offline: {"connect_cmd": "...", "disconnect_cmd": "..."}
      Commands that attach and detach the medium (mount/umount, iSCSI logout,
      USB power switch, tape load/eject). The target counts as offline only if
      it is verifiably detached after each job.
    """

    LEDGER = ".worm"

    def __init__(self, path: str, worm: dict | None = None, offline: dict | None = None):
        self.root = Path(path)
        self.worm = worm or None
        self.lock_days = int(self.worm["days"]) if self.worm else None
        self.use_chattr = bool(self.worm and self.worm.get("chattr"))
        self.offline = offline or None

    def describe(self) -> str:
        return f"local:{self.root}"

    def _path(self, key: str) -> Path:
        if key.startswith("/") or ".." in key.split("/"):
            raise BackendError(f"unsafe key {key!r}")
        return self.root / key

    def _ledger(self, key: str) -> Path:
        return self.root / self.LEDGER / (key + ".json")

    def _chattr(self, flag: str, path: Path) -> bool:
        proc = subprocess.run(["chattr", flag, str(path)], capture_output=True)
        return proc.returncode == 0

    def put(self, key: str, data: bytes) -> None:
        dest = self._path(key)
        if self.worm and dest.exists():
            raise ImmutableViolation(f"{key} already exists on a WORM target")
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, dest)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        if self.worm:
            os.chmod(dest, 0o444)
            self._write_ledger(key, now_utc() + dt.timedelta(days=self.lock_days))
            if self.use_chattr:
                self._chattr("+i", dest)

    def _write_ledger(self, key: str, until: dt.datetime) -> None:
        ledger = self._ledger(key)
        ledger.parent.mkdir(parents=True, exist_ok=True)
        if ledger.exists():
            os.chmod(ledger, 0o644)
        ledger.write_text(json.dumps({"retain_until": until.isoformat()}))
        os.chmod(ledger, 0o444)

    def get(self, key: str) -> bytes:
        try:
            return self._path(key).read_bytes()
        except FileNotFoundError as exc:
            raise BackendError(f"missing object {key}") from exc

    def exists(self, key: str) -> bool:
        return self._path(key).exists()

    def list(self, prefix: str) -> list[str]:
        base = self._path(prefix.rstrip("/")) if prefix else self.root
        if not base.exists():
            return []
        out = []
        for p in base.rglob("*"):
            if p.is_file() and not p.name.startswith(".tmp-"):
                rel = p.relative_to(self.root).as_posix()
                if not rel.startswith(self.LEDGER + "/"):
                    out.append(rel)
        return sorted(out)

    def retain_until(self, key: str) -> dt.datetime | None:
        ledger = self._ledger(key)
        if not ledger.exists():
            return None
        return dt.datetime.fromisoformat(json.loads(ledger.read_text())["retain_until"])

    def extend_retention(self, key: str) -> None:
        if not self.worm:
            return
        target = now_utc() + dt.timedelta(days=self.lock_days)
        current = self.retain_until(key)
        if current is None or current < target:
            self._write_ledger(key, target)

    def delete(self, key: str) -> None:
        path = self._path(key)
        if self.worm:
            until = self.retain_until(key)
            if until and until > now_utc():
                raise ImmutableViolation(f"{key} is retention-locked until {until.isoformat()}")
            if self.use_chattr:
                self._chattr("-i", path)
            os.chmod(path, 0o644)
        path.unlink(missing_ok=True)
        ledger = self._ledger(key)
        if ledger.exists():
            os.chmod(ledger, 0o644)
            ledger.unlink()

    def immutability(self) -> ImmutabilityStatus:
        if not self.worm:
            return ImmutabilityStatus(False, "none", "WORM not configured")
        if self.use_chattr and self.root.exists():
            probe = self.root / self.LEDGER / ".probe"
            probe.parent.mkdir(parents=True, exist_ok=True)
            probe.write_text("probe")
            locked = False
            if self._chattr("+i", probe):
                try:
                    probe.unlink()
                except PermissionError:
                    locked = True
                self._chattr("-i", probe)
            probe.unlink(missing_ok=True)
            if locked:
                return ImmutabilityStatus(True, "filesystem",
                                          f"chattr +i verified, {self.lock_days}-day retention ledger")
            return ImmutabilityStatus(True, "software",
                                      "chattr +i requested but not effective (needs root and ext4/xfs); "
                                      "only the Lumbung retention ledger protects this copy")
        return ImmutabilityStatus(True, "software",
                                  f"{self.lock_days}-day retention ledger enforced by Lumbung only")

    # --- offline -----------------------------------------------------------
    def connect(self) -> None:
        if self.offline and self.offline.get("connect_cmd"):
            _run(self.offline["connect_cmd"], "connect_cmd")
        if not self.root.exists():
            raise BackendError(f"target path {self.root} is not available")

    def disconnect(self) -> None:
        if self.offline and self.offline.get("disconnect_cmd"):
            _run(self.offline["disconnect_cmd"], "disconnect_cmd")

    def attached(self) -> bool:
        # A mounted, initialised repository always has its config object.
        return (self.root / "config").exists()


class S3Backend(Backend):
    """S3-compatible object storage (AWS, MinIO, Wasabi, Backblaze B2, Ceph RGW).

    object_lock: {"mode": "COMPLIANCE"|"GOVERNANCE", "days": N}
      Every object is written with an Object Lock retention date. COMPLIANCE
      mode cannot be shortened or removed by any user, including the root
      account, which is the strongest immutability this tool can attest.
    """

    def __init__(self, bucket: str, prefix: str = "", endpoint_url: str | None = None,
                 region: str | None = None, object_lock: dict | None = None,
                 profile: str | None = None, offline: dict | None = None):
        try:
            import boto3
        except ImportError as exc:  # pragma: no cover
            raise BackendError("S3 targets need boto3: pip install 'lumbung[s3]'") from exc
        session = boto3.session.Session(profile_name=profile) if profile else boto3.session.Session()
        self.s3 = session.client("s3", endpoint_url=endpoint_url, region_name=region)
        self.bucket = bucket
        self.prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        self.lock = object_lock or None
        self.lock_days = int(self.lock["days"]) if self.lock else None
        self.lock_mode = (self.lock or {}).get("mode", "COMPLIANCE").upper()
        self.offline = offline or None

    def describe(self) -> str:
        return f"s3://{self.bucket}/{self.prefix}"

    def _k(self, key: str) -> str:
        return self.prefix + key

    def _lock_args(self) -> dict:
        if not self.lock:
            return {}
        return {"ObjectLockMode": self.lock_mode,
                "ObjectLockRetainUntilDate": now_utc() + dt.timedelta(days=self.lock_days)}

    def put(self, key: str, data: bytes) -> None:
        from botocore.exceptions import ClientError
        try:
            self.s3.put_object(Bucket=self.bucket, Key=self._k(key), Body=data,
                               ChecksumAlgorithm="SHA256", **self._lock_args())
        except ClientError as exc:
            raise BackendError(f"put {key}: {exc}") from exc

    def get(self, key: str) -> bytes:
        from botocore.exceptions import ClientError
        try:
            return self.s3.get_object(Bucket=self.bucket, Key=self._k(key))["Body"].read()
        except ClientError as exc:
            raise BackendError(f"get {key}: {exc}") from exc

    def exists(self, key: str) -> bool:
        from botocore.exceptions import ClientError
        try:
            self.s3.head_object(Bucket=self.bucket, Key=self._k(key))
            return True
        except ClientError:
            return False

    def list(self, prefix: str) -> list[str]:
        out = []
        pager = self.s3.get_paginator("list_objects_v2")
        for page in pager.paginate(Bucket=self.bucket, Prefix=self._k(prefix)):
            for obj in page.get("Contents", []):
                out.append(obj["Key"][len(self.prefix):])
        return sorted(out)

    def retain_until(self, key: str) -> dt.datetime | None:
        from botocore.exceptions import ClientError  # noqa: PLC0415
        try:
            head = self.s3.head_object(Bucket=self.bucket, Key=self._k(key))
        except ClientError:
            return None
        return head.get("ObjectLockRetainUntilDate")

    def version_id(self, key: str) -> str | None:
        return self.s3.head_object(Bucket=self.bucket, Key=self._k(key)).get("VersionId")

    def extend_retention(self, key: str) -> None:
        if not self.lock:
            return
        self.s3.put_object_retention(
            Bucket=self.bucket, Key=self._k(key),
            Retention={"Mode": self.lock_mode,
                       "RetainUntilDate": now_utc() + dt.timedelta(days=self.lock_days)})

    def delete(self, key: str) -> None:
        until = self.retain_until(key) if self.lock else None
        if until and until > now_utc():
            raise ImmutableViolation(f"{key} is object-locked until {until.isoformat()}")
        self.s3.delete_object(Bucket=self.bucket, Key=self._k(key))

    def immutability(self) -> ImmutabilityStatus:
        from botocore.exceptions import ClientError
        if not self.lock:
            return ImmutabilityStatus(False, "none", "object_lock not configured for this target")
        try:
            cfg = self.s3.get_object_lock_configuration(Bucket=self.bucket)["ObjectLockConfiguration"]
        except ClientError as exc:
            return ImmutabilityStatus(False, "none", f"bucket has no Object Lock: {exc}")
        if cfg.get("ObjectLockEnabled") != "Enabled":
            return ImmutabilityStatus(False, "none", "bucket Object Lock is not enabled")
        level = "object-lock-compliance" if self.lock_mode == "COMPLIANCE" else "object-lock-governance"
        return ImmutabilityStatus(True, level, f"S3 Object Lock {self.lock_mode}, {self.lock_days}-day retention")

    def connect(self) -> None:
        if self.offline and self.offline.get("connect_cmd"):
            _run(self.offline["connect_cmd"], "connect_cmd")

    def disconnect(self) -> None:
        if self.offline and self.offline.get("disconnect_cmd"):
            _run(self.offline["disconnect_cmd"], "disconnect_cmd")

    def attached(self) -> bool:
        return self.exists("config")


def build_backend(target: dict) -> Backend:
    kind = target.get("type", "local")
    if kind == "local":
        return LocalBackend(target["path"], worm=target.get("worm"), offline=target.get("offline"))
    if kind == "s3":
        return S3Backend(bucket=target["bucket"], prefix=target.get("prefix", ""),
                         endpoint_url=target.get("endpoint_url"), region=target.get("region"),
                         object_lock=target.get("object_lock"), profile=target.get("profile"),
                         offline=target.get("offline"))
    raise BackendError(f"unknown target type {kind!r} (supported: local, s3)")


__all__ = [
    "Backend",
    "BackendError",
    "ImmutabilityStatus",
    "ImmutableViolation",
    "LocalBackend",
    "S3Backend",
    "build_backend",
    "now_utc",
]
