"""3-2-1-1-1-0 compliance evaluation.

    3  copies of the data (production + backups that are current and verified)
    2  different media types among the backup copies
    1  copy off-site (a site different from production)
    1  copy immutable (retention lock enforced by the storage layer)
    1  copy offline / air-gapped (verifiably detached after every job)
    0  errors in the latest restore verification on every target

A backup target only counts toward 3, 2, 1, 1 and 1 when it is *healthy*: the
last backup succeeded within the age limit and the last verification of that
target found zero errors. A copy nobody has proven restorable is not a copy.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from .backends import build_backend, now_utc
from .config import Config
from .state import State


@dataclass
class Rule:
    code: str
    title: str
    required: int
    actual: int
    passed: bool
    counted: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class TargetHealth:
    name: str
    media: str
    site: str
    offsite: bool
    offline: bool
    healthy: bool
    immutable: bool
    immutability: str
    detached: bool | None
    last_backup: str | None
    last_verify: str | None
    verify_level: str | None
    verify_errors: int | None
    problems: list[str] = field(default_factory=list)   # block the target from counting at all
    warnings: list[str] = field(default_factory=list)   # only affect the immutable/offline rules


def _age_hours(iso: str | None) -> float | None:
    if not iso:
        return None
    return (now_utc() - dt.datetime.fromisoformat(iso)).total_seconds() / 3600


def assess_target(cfg: Config, t, state: State, probe: bool = True) -> TargetHealth:
    pol = cfg.policy
    rec = state.target(t.name)
    b, v, d = rec.get("backup", {}), rec.get("verify", {}), rec.get("detach")
    problems, warnings = [], []
    max_age = pol["offline_max_backup_age_hours"] if t.offline else pol["max_backup_age_hours"]
    b_age = _age_hours(b.get("time"))
    if b.get("status") != "ok":
        problems.append(f"last backup {b.get('status', 'never ran')}" + (f": {b['error']}" if b.get("error") else ""))
    elif b_age is not None and b_age > max_age:
        problems.append(f"last backup is {b_age:.0f} h old (limit {max_age} h)")
    if b.get("unreadable"):
        problems.append(f"last backup skipped {b['unreadable']} unreadable path(s)")
    v_age = _age_hours(v.get("time"))
    if not v:
        problems.append("never verified")
    else:
        if v.get("errors", 1):
            problems.append(f"last verification found {v.get('errors')} error(s)")
        if v_age is not None and v_age > pol["max_verify_age_hours"]:
            problems.append(f"last verification is {v_age:.0f} h old (limit {pol['max_verify_age_hours']} h)")
        if pol["require_restore_test"] and v.get("level") != "restore-test":
            problems.append(f"last verification level is {v.get('level')!r}, a restore-test is required")
        elif pol["require_restore_test"] and v.get("sample_percent", 100) < pol["min_restore_sample_percent"]:
            problems.append(f"last restore-test covered a {v['sample_percent']:g}% sample "
                            f"(minimum {pol['min_restore_sample_percent']:g}%)")
        if b.get("snapshot") and v.get("snapshot") and v["snapshot"] < b["snapshot"]:
            problems.append("latest snapshot has not been verified yet")

    imm_level, immutable = "none", False
    rec_imm = b.get("immutability") or {}
    rec_immutable = bool(rec_imm.get("storage_enforced" if pol["require_storage_enforced_immutability"]
                                     else "enforced"))
    if not probe:
        imm_level, immutable = (rec_imm.get("level") or "none") + " (recorded, not probed)", rec_immutable
    else:
        try:
            backend = build_backend(t.spec)
            if not t.offline or backend.attached():
                st = backend.immutability()
                imm_level = st.level
                immutable = st.storage_enforced if pol["require_storage_enforced_immutability"] else st.enforced
                if st.enforced and not immutable:
                    warnings.append(f"immutability is {st.level} only: {st.detail}")
            else:
                # Detached air-gapped medium: use what was attested during the last job.
                imm_level = (rec_imm.get("level") or "none") + " (attested while attached)"
                immutable = rec_immutable
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"cannot probe target: {exc}")

    detached = None
    if t.offline:
        detached = bool(d and d.get("ok"))
        if not detached:
            warnings.append("offline target was not verifiably detached after the last job")
        if probe:
            try:
                if build_backend(t.spec).attached():
                    detached = False
                    warnings.append("offline target is attached right now")
            except Exception:  # noqa: BLE001
                pass

    healthy = not problems
    return TargetHealth(
        name=t.name, media=t.media, site=t.site, offsite=t.site != cfg.production_site,
        offline=t.offline, healthy=healthy, immutable=immutable, immutability=imm_level,
        detached=detached, last_backup=b.get("time"), last_verify=v.get("time"),
        verify_level=v.get("level"), verify_errors=v.get("errors"), problems=problems, warnings=warnings)


def evaluate(cfg: Config, probe: bool = True) -> dict:
    state = State(cfg.state_dir)
    pol = cfg.policy
    health = [assess_target(cfg, t, state, probe) for t in cfg.targets]
    good = [h for h in health if h.healthy]

    copies = len(good) + (1 if pol["count_production"] else 0)
    media = sorted({h.media for h in good})
    offsite = [h.name for h in good if h.offsite]
    immutable = [h.name for h in good if h.immutable]
    offline = [h.name for h in good if h.offline and h.detached]
    errors = sum((h.verify_errors or 0) for h in health) + sum(1 for h in health if h.verify_errors is None)

    rules = [
        Rule("3", "copies of data", pol["min_copies"], copies, copies >= pol["min_copies"],
             (["production"] if pol["count_production"] else []) + [h.name for h in good]),
        Rule("2", "different media types", pol["min_media_types"], len(media),
             len(media) >= pol["min_media_types"], media),
        Rule("1", "off-site copy", pol["min_offsite"], len(offsite), len(offsite) >= pol["min_offsite"], offsite),
        Rule("1", "immutable copy", pol["min_immutable"], len(immutable),
             len(immutable) >= pol["min_immutable"], immutable),
        Rule("1", "offline / air-gapped copy", pol["min_offline"], len(offline),
             len(offline) >= pol["min_offline"], offline),
        Rule("0", "restore-verification errors", pol["max_errors"], errors, errors <= pol["max_errors"],
             [h.name for h in health if h.verify_errors == 0]),
    ]
    for h in health:
        if not h.healthy:
            rules[0].notes.append(f"{h.name} not counted: {'; '.join(h.problems)}")
        for w in h.warnings:
            idx = 3 if "immutab" in w else 4 if "attached" in w or "detached" in w else 0
            rules[idx].notes.append(f"{h.name}: {w}")
    if pol["count_production"] and cfg.production_media in media:
        rules[1].notes.append(f"a backup shares the production medium ({cfg.production_media})")
    return {
        "compliant": all(r.passed for r in rules),
        "rule": "3-2-1-1-1-0",
        "evaluated_at": now_utc().isoformat(),
        "production": {"site": cfg.production_site, "media": cfg.production_media},
        "rules": [r.__dict__ for r in rules],
        "targets": [h.__dict__ for h in health],
    }


def to_markdown(result: dict) -> str:
    status = "COMPLIANT" if result["compliant"] else "NOT COMPLIANT"
    lines = ["# Lumbung 3-2-1-1-1-0 report", "",
             f"Status: **{status}**  ", f"Evaluated: {result['evaluated_at']}  ",
             f"Production: site `{result['production']['site']}`, media `{result['production']['media']}`", "",
             "| Rule | Requirement | Required | Actual | Result | Counted |",
             "|---|---|---|---|---|---|"]
    for r in result["rules"]:
        op = "<=" if r["code"] == "0" else ">="
        lines.append(f"| {r['code']} | {r['title']} | {op} {r['required']} | {r['actual']} | "
                     f"{'PASS' if r['passed'] else 'FAIL'} | {', '.join(r['counted']) or '-'} |")
    lines += ["", "## Targets", "",
              "| Target | Media | Site | Off-site | Offline | Immutability "
              "| Last backup | Last verify | Errors | Healthy |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for t in result["targets"]:
        lines.append(f"| {t['name']} | {t['media']} | {t['site']} | {'yes' if t['offsite'] else 'no'} | "
                     f"{'yes' if t['offline'] else 'no'} | {t['immutability']} | {t['last_backup'] or '-'} | "
                     f"{(t['verify_level'] or '-')} {t['last_verify'] or ''} | "
                     f"{'-' if t['verify_errors'] is None else t['verify_errors']} | "
                     f"{'yes' if t['healthy'] else 'no'} |")
    problems = [(t["name"], p) for t in result["targets"] for p in t["problems"] + t["warnings"]]
    notes = [n for r in result["rules"] for n in r["notes"]]
    if problems or notes:
        lines += ["", "## Findings", ""]
        lines += [f"- {n}: {p}" for n, p in problems]
        names = {t["name"] for t in result["targets"]}
        lines += [f"- {n}" for n in notes if not any(n.startswith(x) for x in names)]
    return "\n".join(lines) + "\n"
