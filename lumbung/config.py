"""Configuration loading and validation."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml


class ConfigError(Exception):
    pass


DEFAULT_POLICY = {
    "min_copies": 3,              # total copies, production counted when count_production is true
    "count_production": True,
    "min_media_types": 2,         # distinct media among backup copies
    "min_offsite": 1,
    "min_immutable": 1,
    "require_storage_enforced_immutability": True,  # software-only WORM does not count
    "min_offline": 1,
    "max_errors": 0,
    "require_restore_test": True,  # the "0" needs a real restore, not only a checksum pass
    "min_restore_sample_percent": 100,  # a sampled restore test does not prove the whole copy
    "max_backup_age_hours": 26,
    "max_verify_age_hours": 168,
    "offline_max_backup_age_hours": 192,  # air-gapped media are rotated less often
}

DEFAULT_VERIFY = {"after_backup": "restore-test", "sample_percent": 100}
DEFAULT_RETENTION = {"keep_last": 7, "keep_daily": 14, "keep_weekly": 8, "keep_monthly": 12}
MEDIA_HINT = {"disk", "ssd", "nas", "san", "usb-hdd", "tape", "cloud", "optical"}


@dataclass
class Target:
    name: str
    spec: dict
    media: str
    site: str
    offline: bool
    priority: int

    @property
    def type(self) -> str:
        return self.spec.get("type", "local")


@dataclass
class Config:
    path: Path
    sources: list[str]
    exclude: list[str]
    targets: list[Target]
    production_site: str
    production_media: str
    state_dir: Path
    policy: dict
    verify: dict
    retention: dict
    hooks: dict
    raw: dict = field(repr=False, default_factory=dict)
    kdf_n: int = 2**15

    def target(self, name: str) -> Target:
        for t in self.targets:
            if t.name == name:
                return t
        raise ConfigError(f"unknown target {name!r}; known: {', '.join(t.name for t in self.targets)}")

    def passphrase(self) -> str:
        env = os.environ.get("LUMBUNG_PASSPHRASE")
        if env:
            return env
        if self.raw.get("passphrase_file"):
            pf = Path(self.raw["passphrase_file"]).expanduser()
            try:
                if pf.stat().st_mode & 0o077:
                    raise ConfigError(f"{pf} must not be readable by group/others (chmod 600)")
                return pf.read_text().strip()
            except OSError as exc:
                raise ConfigError(f"passphrase_file {pf} cannot be read: {exc.strerror}") from exc
        if self.raw.get("passphrase_command"):
            out = subprocess.run(self.raw["passphrase_command"], shell=True, capture_output=True, text=True)
            if out.returncode != 0:
                raise ConfigError("passphrase_command failed")
            return out.stdout.strip()
        raise ConfigError("no passphrase: set LUMBUNG_PASSPHRASE, passphrase_file or passphrase_command")


def load(path: str | os.PathLike) -> Config:
    p = Path(path)
    try:
        raw = yaml.safe_load(p.read_text()) or {}
    except FileNotFoundError as exc:
        raise ConfigError(f"config file {p} not found") from exc
    except OSError as exc:
        raise ConfigError(f"config file {p} cannot be read: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"config file {p} is not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"config file {p} must contain a YAML mapping")
    prod = raw.get("production", {})
    if not raw.get("sources"):
        raise ConfigError("'sources' must list at least one path")
    if not raw.get("targets"):
        raise ConfigError("'targets' must list at least one backup target")
    targets, seen = [], set()
    for i, t in enumerate(raw["targets"]):
        name = t.get("name")
        if not name or name in seen:
            raise ConfigError(f"target #{i + 1} needs a unique 'name'")
        seen.add(name)
        if "media" not in t or "site" not in t:
            raise ConfigError(f"target {name}: 'media' and 'site' are required for policy evaluation")
        if t.get("type", "local") == "local" and not t.get("path"):
            raise ConfigError(f"target {name}: local targets need 'path'")
        if t.get("type") == "s3" and not t.get("bucket"):
            raise ConfigError(f"target {name}: s3 targets need 'bucket'")
        targets.append(Target(name=name, spec=t, media=str(t["media"]).lower(), site=str(t["site"]),
                              offline=bool(t.get("offline")), priority=int(t.get("restore_priority", i))))
    base = p.parent
    state_dir = Path(raw.get("state_dir", "~/.local/state/lumbung")).expanduser()
    if not state_dir.is_absolute():
        state_dir = base / state_dir
    return Config(
        path=p,
        sources=[str(Path(s).expanduser() if Path(s).expanduser().is_absolute() else (base / s).resolve())
                 for s in raw["sources"]],
        exclude=list(raw.get("exclude", [])),
        targets=targets,
        production_site=str(prod.get("site", "production")),
        production_media=str(prod.get("media", "disk")).lower(),
        state_dir=state_dir,
        policy={**DEFAULT_POLICY, **(raw.get("policy") or {})},
        verify={**DEFAULT_VERIFY, **(raw.get("verify") or {})},
        retention={**DEFAULT_RETENTION, **(raw.get("retention") or {})},
        hooks=raw.get("hooks") or {},
        raw=raw,
        kdf_n=int(raw.get("kdf_n", 2**15)),
    )
