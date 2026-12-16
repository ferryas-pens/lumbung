"""Key management and authenticated encryption for repository objects.

Every object is compressed, then sealed with AES-256-GCM. Chunk IDs are
HMAC-SHA256 over the plaintext, so identical data deduplicates without the
storage provider learning content hashes. Reading a chunk re-checks both the
GCM tag and the HMAC, which is what makes "zero errors" verifiable.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT_BYTE = b"\x01"
_WRAP_AAD = b"lumbung-master-key-v1"


class IntegrityError(Exception):
    """Raised when an object fails decryption or its content hash."""


class WrongPassphrase(Exception):
    """Raised when the master key cannot be unwrapped."""


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _kek(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


class Keys:
    """Master key material: one key for encryption, one for chunk IDs."""

    def __init__(self, enc_key: bytes, mac_key: bytes):
        if len(enc_key) != 32 or len(mac_key) != 32:
            raise ValueError("keys must be 32 bytes")
        self.enc_key = enc_key
        self.mac_key = mac_key
        self._aead = AESGCM(enc_key)

    @classmethod
    def generate(cls) -> Keys:
        return cls(os.urandom(32), os.urandom(32))

    @property
    def key_id(self) -> str:
        """Public fingerprint used to confirm all targets share one key."""
        return hmac.new(self.mac_key, b"lumbung-key-id", hashlib.sha256).hexdigest()[:16]

    def wrap(self, passphrase: str, n: int = 2**15, r: int = 8, p: int = 1) -> dict:
        salt, nonce = os.urandom(16), os.urandom(12)
        kek = _kek(passphrase, salt, n, r, p)
        sealed = AESGCM(kek).encrypt(nonce, self.enc_key + self.mac_key, _WRAP_AAD)
        return {"kdf": "scrypt", "n": n, "r": r, "p": p,
                "salt": b64e(salt), "nonce": b64e(nonce), "key": b64e(sealed)}

    @classmethod
    def unwrap(cls, wrapped: dict, passphrase: str) -> Keys:
        if wrapped.get("kdf") != "scrypt":
            raise ValueError(f"unsupported kdf {wrapped.get('kdf')!r}")
        kek = _kek(passphrase, b64d(wrapped["salt"]), wrapped["n"], wrapped["r"], wrapped["p"])
        try:
            raw = AESGCM(kek).decrypt(b64d(wrapped["nonce"]), b64d(wrapped["key"]), _WRAP_AAD)
        except InvalidTag as exc:
            raise WrongPassphrase("wrong passphrase or damaged key block") from exc
        return cls(raw[:32], raw[32:])

    def object_id(self, data: bytes) -> str:
        return hmac.new(self.mac_key, data, hashlib.sha256).hexdigest()

    def seal(self, data: bytes, aad: str) -> bytes:
        nonce = os.urandom(12)
        return FORMAT_BYTE + nonce + self._aead.encrypt(nonce, zlib.compress(data, 6), aad.encode())

    def open(self, blob: bytes, aad: str) -> bytes:
        if len(blob) < 1 + 12 + 16 or blob[:1] != FORMAT_BYTE:
            raise IntegrityError(f"{aad}: truncated or unknown object format")
        try:
            packed = self._aead.decrypt(blob[1:13], blob[13:], aad.encode())
        except InvalidTag as exc:
            raise IntegrityError(f"{aad}: authentication tag mismatch") from exc
        try:
            return zlib.decompress(packed)
        except zlib.error as exc:
            raise IntegrityError(f"{aad}: decompression failed") from exc
