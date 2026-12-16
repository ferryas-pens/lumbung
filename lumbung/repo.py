"""Repository layout on top of a backend.

    config                 plaintext JSON: format, repo id, key id, wrapped master key
    data/ab/<chunk-id>     encrypted, compressed file chunks (content-addressed)
    snapshots/<snap-id>    encrypted JSON manifest of one backup run

All targets of one Lumbung installation share the same master key, so chunk
IDs and snapshot IDs are identical on every copy. That lets the policy engine
count "the same snapshot exists, verified, on N independent targets".
"""

from __future__ import annotations

import json
import uuid

from .backends import Backend, BackendError
from .crypto import IntegrityError, Keys

REPO_FORMAT = 1
CHUNK_SIZE = 4 * 1024 * 1024


class RepositoryError(Exception):
    pass


def chunk_key(cid: str) -> str:
    return f"data/{cid[:2]}/{cid}"


class Repository:
    def __init__(self, backend: Backend, name: str = "repo"):
        self.backend = backend
        self.name = name
        self.keys: Keys | None = None
        self.meta: dict = {}
        self._known: set[str] = set()

    def is_initialized(self) -> bool:
        return self.backend.exists("config")

    def init(self, keys: Keys, passphrase: str, kdf_n: int = 2**15) -> None:
        if self.is_initialized():
            raise RepositoryError(f"{self.name}: already initialised")
        meta = {"format": REPO_FORMAT, "repo_id": uuid.uuid4().hex, "key_id": keys.key_id,
                "chunk_size": CHUNK_SIZE, "key": keys.wrap(passphrase, n=kdf_n)}
        self.backend.put("config", json.dumps(meta, indent=2).encode())
        self.meta, self.keys = meta, keys

    def open(self, passphrase: str) -> Repository:
        try:
            meta = json.loads(self.backend.get("config"))
        except BackendError as exc:
            raise RepositoryError(f"{self.name}: not initialised ({exc})") from exc
        if meta.get("format") != REPO_FORMAT:
            raise RepositoryError(f"{self.name}: unsupported repository format {meta.get('format')}")
        self.keys = Keys.unwrap(meta["key"], passphrase)
        if self.keys.key_id != meta["key_id"]:
            raise RepositoryError(f"{self.name}: key id mismatch")
        self.meta = meta
        self._known = {k.rsplit("/", 1)[-1] for k in self.backend.list("data/")}
        return self

    # --- chunks ------------------------------------------------------------
    def has_chunk(self, cid: str) -> bool:
        return cid in self._known

    def put_chunk(self, data: bytes, cid: str | None = None) -> tuple[str, bool]:
        assert self.keys is not None
        cid = cid or self.keys.object_id(data)
        if cid in self._known:
            return cid, False
        self.backend.put(chunk_key(cid), self.keys.seal(data, aad=cid))
        self._known.add(cid)
        return cid, True

    def get_chunk(self, cid: str) -> bytes:
        assert self.keys is not None
        data = self.keys.open(self.backend.get(chunk_key(cid)), aad=cid)
        if self.keys.object_id(data) != cid:
            raise IntegrityError(f"{cid}: content hash mismatch")
        return data

    def delete_chunk(self, cid: str) -> None:
        self.backend.delete(chunk_key(cid))
        self._known.discard(cid)

    def all_chunks(self) -> set[str]:
        return set(self._known)

    # --- snapshots -----------------------------------------------------------
    def put_snapshot(self, manifest: dict) -> None:
        assert self.keys is not None
        sid = manifest["id"]
        body = json.dumps(manifest, separators=(",", ":")).encode()
        self.backend.put(f"snapshots/{sid}", self.keys.seal(body, aad=f"snapshot:{sid}"))

    def list_snapshots(self) -> list[str]:
        return sorted(k.split("/", 1)[1] for k in self.backend.list("snapshots/"))

    def load_snapshot(self, sid: str) -> dict:
        assert self.keys is not None
        blob = self.backend.get(f"snapshots/{sid}")
        return json.loads(self.keys.open(blob, aad=f"snapshot:{sid}"))

    def delete_snapshot(self, sid: str) -> None:
        self.backend.delete(f"snapshots/{sid}")

    def resolve(self, ref: str) -> str:
        snaps = self.list_snapshots()
        if not snaps:
            raise RepositoryError(f"{self.name}: no snapshots")
        if ref == "latest":
            return snaps[-1]
        matches = [s for s in snaps if s == ref or s.endswith(ref) or s.startswith(ref)]
        if len(matches) != 1:
            raise RepositoryError(f"{self.name}: snapshot {ref!r} matched {len(matches)} snapshots")
        return matches[0]
