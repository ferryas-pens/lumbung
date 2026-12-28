"""Command-line interface."""

from __future__ import annotations

import json
import sys

import click

from . import __version__, engine, policy
from .config import ConfigError, load
from .state import LockBusy

EXIT_OK, EXIT_ERROR, EXIT_POLICY = 0, 1, 2


def _emit(data, as_json: bool, human) -> None:
    if as_json:
        click.echo(json.dumps(data, indent=2, default=str))
    else:
        human(data)


@click.group()
@click.version_option(__version__, prog_name="lumbung")
@click.option("-c", "--config", "config_path", default="/etc/lumbung/lumbung.yaml", show_default=True,
              envvar="LUMBUNG_CONFIG", help="Path to the YAML configuration.")
@click.pass_context
def main(ctx, config_path):
    """Lumbung: encrypted, verified backup and restore that enforces the 3-2-1-1-1-0 rule."""
    ctx.obj = {"config_path": config_path}


def _load(ctx):
    try:
        return load(ctx.obj["config_path"])
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc


def _cfg(ctx, targets=()):
    """Load the configuration and passphrase, and reject target names that are not configured."""
    cfg = _load(ctx)
    try:
        for name in targets:
            cfg.target(name)
        return cfg, cfg.passphrase()
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.pass_context
def init(ctx):
    """Initialise every configured target with one shared master key."""
    cfg, pw = _cfg(ctx)
    try:
        results = engine.init_targets(cfg, pw)
    except engine.BackendError as exc:
        raise click.ClickException(str(exc)) from exc
    for name, msg in results.items():
        click.echo(f"{name}: {msg}")


@main.command()
@click.option("--tag", multiple=True, help="Tag the snapshot (repeatable).")
@click.option("--verify", "verify_level", type=click.Choice(engine.VERIFY_LEVELS),
              help="Override verify.after_backup.")
@click.option("--target", "targets", multiple=True, help="Limit to these targets.")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def backup(ctx, tag, verify_level, targets, as_json):
    """Back up all sources to every target, verify, then detach offline media."""
    cfg, pw = _cfg(ctx, targets)
    try:
        rep = engine.backup(cfg, pw, list(tag), verify_level, list(targets) or None)
    except (engine.BackupError, LockBusy) as exc:
        raise click.ClickException(str(exc)) from exc

    def human(r):
        s = r["stats"]
        click.echo(f"snapshot {r['snapshot']}: {s['files']} files, {s['dirs']} dirs, "
                   f"{s['bytes']:,} bytes in {r['seconds']} s")
        for n, t in r["targets"].items():
            v = r["verify"].get(n)
            vtxt = f", verify {v['level']}: {v['errors']} error(s)" if v else ""
            click.echo(f"  {n}: ok, {t['new_chunks']} new chunks{vtxt}")
        for n, e in r["errors"].items():
            click.echo(f"  {n}: FAILED {e}", err=True)
        for n, e in r["detach_problems"].items():
            click.echo(f"  {n}: DETACH PROBLEM {e}", err=True)
        if s["changed_during_backup"]:
            click.echo(f"  warning: {s['changed_during_backup']} file(s) changed while being read", err=True)
        click.echo(f"status: {r['status']}")
    _emit(rep, as_json, human)
    sys.exit(EXIT_OK if rep["status"] == "ok" else EXIT_ERROR)


@main.command()
@click.option("--target", "targets", multiple=True)
@click.option("--level", type=click.Choice(engine.VERIFY_LEVELS[1:]), default="restore-test", show_default=True)
@click.option("--snapshot", default="latest", show_default=True, help="Snapshot ID, 'latest' or 'all'.")
@click.option("--sample", type=float, help="Percent of files/chunks to check (default from config).")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def verify(ctx, targets, level, snapshot, sample, as_json):
    """Prove backups are restorable (the '0' in 3-2-1-1-1-0)."""
    cfg, pw = _cfg(ctx, targets)
    try:
        out = engine.verify(cfg, pw, list(targets) or None, level, snapshot, sample)
    except LockBusy as exc:
        raise click.ClickException(str(exc)) from exc

    def human(o):
        for n, r in o.items():
            click.echo(f"{n}: {r.get('level', level)} {r.get('snapshot') or ''} -> {r['errors']} error(s), "
                       f"{r.get('files_checked', 0)} files, {r.get('chunks_checked', 0)} chunks")
            for e in r.get("error_samples", []):
                click.echo(f"    {e}", err=True)
    _emit(out, as_json, human)
    sys.exit(EXIT_OK if all(r["errors"] == 0 for r in out.values()) else EXIT_ERROR)


@main.command()
@click.argument("snapshot", default="latest")
@click.option("--to", "dest", required=True, type=click.Path(file_okay=False), help="Restore directory.")
@click.option("--from", "source", default="auto", show_default=True,
              help="Target to restore from; 'auto' tries targets by restore_priority and falls back per chunk.")
@click.option("--include", multiple=True, help="Restore only this path prefix (repeatable).")
@click.option("--overwrite", is_flag=True, help="Replace files that already exist in the restore directory.")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def restore(ctx, snapshot, dest, source, include, overwrite, as_json):
    """Restore a snapshot into a directory (never in place unless you point --to there)."""
    cfg, pw = _cfg(ctx, () if source == "auto" else [source])
    try:
        out = engine.restore(cfg, pw, snapshot, dest, source, list(include) or None, overwrite)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    def human(o):
        click.echo(f"restored {o['restored']} entries from snapshot {o['snapshot']} "
                   f"(manifest from {o['manifest_from']}) into {dest}")
        for f in o["fallbacks"]:
            click.echo(f"  fallback: {f}")
        for e in o["errors"]:
            click.echo(f"  ERROR {e}", err=True)
    _emit(out, as_json, human)
    sys.exit(EXIT_OK if not out["errors"] else EXIT_ERROR)


@main.command()
@click.option("--target", "targets", multiple=True)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def snapshots(ctx, targets, as_json):
    """List snapshots on each target."""
    cfg, pw = _cfg(ctx, targets)
    with engine.reader_session(cfg, engine.State(cfg.state_dir), pw, list(targets) or None) as (opened, errors, _):
        out = {n: o.repo.list_snapshots() for n, o in opened.items()}
        out.update({n: {"error": e} for n, e in errors.items()})

    def human(o):
        for n, s in o.items():
            if isinstance(s, dict):
                click.echo(f"{n}: ERROR {s['error']}", err=True)
                continue
            click.echo(f"{n}: {len(s)} snapshot(s)")
            for sid in s:
                click.echo(f"  {sid}")
    _emit(out, as_json, human)
    sys.exit(EXIT_ERROR if errors else EXIT_OK)


@main.command("ls")
@click.argument("snapshot", default="latest")
@click.option("--target", default=None, help="Target to read from (default: first available).")
@click.pass_context
def ls_cmd(ctx, snapshot, target):
    """List files in a snapshot."""
    cfg, pw = _cfg(ctx, [target] if target else ())
    names = [target] if target else None
    with engine.reader_session(cfg, engine.State(cfg.state_dir), pw, names) as (opened, errors, _):
        if not opened:
            raise click.ClickException(f"no target available: {errors}")
        o = min(opened.values(), key=lambda x: x.target.priority)
        m = o.repo.load_snapshot(o.repo.resolve(snapshot))
        click.echo(f"# {m['id']} from {o.target.name}, host {m['host']}, {m['time']}")
        for e in m["files"]:
            size = e.get("size", "")
            click.echo(f"{e['type']:7} {oct(e['mode'])[2:]:>4} {size!s:>12}  /{e['path']}")


@main.command()
@click.option("--target", "targets", multiple=True)
@click.option("--dry-run", is_flag=True)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def prune(ctx, targets, dry_run, as_json):
    """Apply retention; locked (immutable) objects are skipped, never forced."""
    cfg, pw = _cfg(ctx, targets)
    try:
        out = engine.prune(cfg, pw, list(targets) or None, dry_run)
    except LockBusy as exc:
        raise click.ClickException(str(exc)) from exc

    def human(o):
        for n, r in o.items():
            if "error" in r:
                click.echo(f"{n}: ERROR {r['error']}", err=True)
                continue
            click.echo(f"{n}: keep {r['kept']}, {'would remove' if dry_run else 'removed'} "
                       f"{len(r['removed'])} snapshot(s) and {r['chunks_removed']} chunk(s); "
                       f"locked: {len(r['locked_snapshots'])} snapshot(s), {r['chunks_locked']} chunk(s)")
    _emit(out, as_json, human)
    sys.exit(EXIT_ERROR if any("error" in r for r in out.values()) else EXIT_OK)


@main.command("policy")
@click.option("--json", "as_json", is_flag=True)
@click.option("--no-probe", is_flag=True, help="Use recorded state only; do not contact targets.")
@click.pass_context
def policy_cmd(ctx, as_json, no_probe):
    """Evaluate 3-2-1-1-1-0 compliance. Exit code 2 when not compliant."""
    res = policy.evaluate(_load(ctx), probe=not no_probe)
    if as_json:
        click.echo(json.dumps(res, indent=2, default=str))
    else:
        for r in res["rules"]:
            op = "<=" if r["code"] == "0" else ">="
            mark = "PASS" if r["passed"] else "FAIL"
            click.echo(f"[{mark}] {r['code']}  {r['title']:<30} {r['actual']} ({op} {r['required']})  "
                       f"{', '.join(r['counted'])}")
            for n in r["notes"]:
                click.echo(f"         - {n}")
        click.echo("3-2-1-1-1-0: " + ("COMPLIANT" if res["compliant"] else "NOT COMPLIANT"))
    sys.exit(EXIT_OK if res["compliant"] else EXIT_POLICY)


@main.command()
@click.option("--format", "fmt", type=click.Choice(["md", "json"]), default="md", show_default=True)
@click.option("-o", "--output", type=click.Path(dir_okay=False), help="Write to a file instead of stdout.")
@click.pass_context
def report(ctx, fmt, output):
    """Write an audit-ready compliance report."""
    res = policy.evaluate(_load(ctx))
    text = policy.to_markdown(res) if fmt == "md" else json.dumps(res, indent=2, default=str)
    if output:
        with open(output, "w") as fh:
            fh.write(text)
        click.echo(f"report written to {output}")
    else:
        click.echo(text)


if __name__ == "__main__":  # pragma: no cover
    main()
