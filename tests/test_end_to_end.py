import hashlib
import os
from pathlib import Path

import pytest
from botocore.exceptions import ClientError
from click.testing import CliRunner

from lumbung import engine, policy
from lumbung.backends import ImmutableViolation, LocalBackend, build_backend
from lumbung.cli import main
from lumbung.crypto import IntegrityError, Keys, WrongPassphrase
from lumbung.repo import chunk_key

PW = "correct horse battery staple"


def tree_digest(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            out[rel] = "link:" + os.readlink(p)
        elif p.is_file():
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def test_crypto_roundtrip_and_tamper():
    k = Keys.generate()
    blob = k.seal(b"hello", aad="x")
    assert k.open(blob, aad="x") == b"hello"
    with pytest.raises(IntegrityError):
        k.open(blob[:-1] + bytes([blob[-1] ^ 1]), aad="x")
    with pytest.raises(IntegrityError):
        k.open(blob, aad="other-id")
    wrapped = k.wrap(PW, n=2**12)
    assert Keys.unwrap(wrapped, PW).key_id == k.key_id
    with pytest.raises(WrongPassphrase):
        Keys.unwrap(wrapped, "wrong")


def test_full_cycle_is_compliant(make_config, source, tmp_path):
    cfg = make_config()
    assert set(engine.init_targets(cfg, PW)) == {"nas", "cloud", "usb"}
    assert not (tmp_path / "usb-mount").exists(), "offline target must be detached after init"

    rep = engine.backup(cfg, PW)
    assert rep["status"] == "ok", rep
    assert set(rep["targets"]) == {"nas", "cloud", "usb"}
    assert all(v["errors"] == 0 and v["level"] == "restore-test" for v in rep["verify"].values())
    assert not (tmp_path / "usb-mount").exists()

    res = policy.evaluate(cfg)
    assert res["compliant"], policy.to_markdown(res)
    by_title = {r["title"]: r for r in res["rules"]}
    assert by_title["copies of data"]["actual"] == 4
    assert by_title["immutable copy"]["counted"] == ["cloud"]
    assert by_title["offline / air-gapped copy"]["counted"] == ["usb"]

    # Restore from each copy and compare byte-for-byte with the source.
    expected = {k: v for k, v in tree_digest(source).items() if not k.endswith(".tmp")}
    for name in ("nas", "cloud", "usb"):
        dest = tmp_path / f"restore-{name}"
        out = engine.restore(cfg, PW, "latest", str(dest), source=name)
        assert out["errors"] == []
        restored_root = dest / str(source).lstrip("/")
        assert tree_digest(restored_root) == expected
        assert (restored_root / "docs" / "report.txt").stat().st_mode & 0o777 == 0o640


def test_dedup_second_backup_writes_no_new_chunks(make_config):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW, verify_level="none")
    rep = engine.backup(cfg, PW, verify_level="structure")
    assert all(t["new_chunks"] == 0 for t in rep["targets"].values())


def test_corruption_is_detected_and_restore_falls_back(make_config, tmp_path, source):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW)
    nas = tmp_path / "nas"
    victim = sorted(p for p in (nas / "data").rglob("*") if p.is_file())[-1]
    victim.write_bytes(victim.read_bytes()[:-5] + b"XXXXX")  # bit rot / ransomware tampering

    out = engine.verify(cfg, PW, ["nas"], "data")
    assert out["nas"]["errors"] == 1
    assert not policy.evaluate(cfg)["compliant"]  # the "0" rule fails

    dest = tmp_path / "restore"
    res = engine.restore(cfg, PW, "latest", str(dest))  # auto: nas first, then fall back
    assert res["errors"] == []
    assert res["fallbacks"], "corrupt chunk must be served by another copy"


def test_object_lock_blocks_deletion(make_config):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW, verify_level="none")
    cloud = build_backend(cfg.target("cloud").spec)
    assert cloud.immutability().level == "object-lock-compliance"
    key = cloud.list("data/")[0]
    assert cloud.retain_until(key) is not None
    with pytest.raises(ImmutableViolation):
        cloud.delete(key)
    # Even bypassing Lumbung, the storage itself refuses to destroy the locked version.
    with pytest.raises(ClientError):
        cloud.s3.delete_object(Bucket=cloud.bucket, Key=key, VersionId=cloud.version_id(key))
    out = engine.prune(cfg, PW, ["cloud"])
    assert out["cloud"]["removed"] == []


def test_local_worm_refuses_overwrite_and_delete(tmp_path):
    b = LocalBackend(str(tmp_path / "worm"), worm={"days": 7})
    b.put("data/aa/x", b"1")
    with pytest.raises(ImmutableViolation):
        b.put("data/aa/x", b"2")
    with pytest.raises(ImmutableViolation):
        b.delete("data/aa/x")
    assert b.immutability().level in {"software", "filesystem"}
    assert b.list("data/") == ["data/aa/x"]


def test_policy_fails_without_offline_and_immutable(make_config):
    cfg = make_config()
    cfg.targets = [t for t in cfg.targets if t.name == "nas"]
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW)
    res = policy.evaluate(cfg)
    failed = {r["title"] for r in res["rules"] if not r["passed"]}
    assert failed == {"copies of data", "different media types", "off-site copy",
                      "immutable copy", "offline / air-gapped copy"}


def test_offline_left_attached_does_not_count(make_config, tmp_path):
    cfg = make_config()
    usb = cfg.target("usb")
    engine.init_targets(cfg, PW)
    usb.spec["offline"]["disconnect_cmd"] = "true"  # operator forgot to unplug the drive
    rep = engine.backup(cfg, PW)
    assert rep["status"] == "failed" and "usb" in rep["detach_problems"]
    rule = {r["title"]: r for r in policy.evaluate(cfg)["rules"]}["offline / air-gapped copy"]
    assert not rule["passed"]


def test_unverified_backup_does_not_count(make_config):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW, verify_level="data")  # checksum only, no restore test
    res = policy.evaluate(cfg)
    assert not res["compliant"]
    assert {r["title"]: r for r in res["rules"]}["copies of data"]["actual"] == 1


def test_restore_rejects_path_traversal(make_config, tmp_path):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    opened, _ = engine.open_targets(cfg, PW, ["nas"])
    repo = opened["nas"].repo
    cid, _ = repo.put_chunk(b"pwned")
    evil = {"id": "20260101T000000Z-evil0001", "files": [
        {"path": "../escape.txt", "type": "file", "mode": 0o644, "mtime": 0, "size": 5,
         "sha256": hashlib.sha256(b"pwned").hexdigest(), "chunks": [cid]},
        {"path": "lnk", "type": "symlink", "target": str(tmp_path), "mode": 0o777, "mtime": 0},
        {"path": "lnk/escape2.txt", "type": "file", "mode": 0o644, "mtime": 0, "size": 5,
         "sha256": hashlib.sha256(b"pwned").hexdigest(), "chunks": [cid]},
    ]}
    out = engine.restore_snapshot([repo], evil, str(tmp_path / "dest"), restore_owner=False)
    assert len(out["errors"]) == 2
    assert not (tmp_path / "escape.txt").exists() and not (tmp_path / "escape2.txt").exists()


def test_prune_keeps_referenced_chunks(make_config, tmp_path, source):
    cfg = make_config(retention={"keep_last": 1, "keep_daily": 0, "keep_weekly": 0, "keep_monthly": 0})
    cfg.targets = [t for t in cfg.targets if t.name == "nas"]
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW, verify_level="none")
    (source / "new.bin").write_bytes(os.urandom(1000))
    os.remove(source / "db.dump")
    engine.backup(cfg, PW, verify_level="none")
    out = engine.prune(cfg, PW)
    assert len(out["nas"]["removed"]) == 1 and out["nas"]["chunks_removed"] == 2
    assert engine.verify(cfg, PW, ["nas"], "restore-test")["nas"]["errors"] == 0


def test_select_keep():
    ids = [f"2026{m:02d}{d:02d}T010000Z-aaaaaaaa" for m in (10, 11, 12) for d in (1, 2, 3)]
    keep = engine.select_keep(ids, {"keep_last": 2, "keep_daily": 0, "keep_weekly": 0, "keep_monthly": 3})
    assert "20261203T010000Z-aaaaaaaa" in keep and "20261202T010000Z-aaaaaaaa" in keep
    assert "20261103T010000Z-aaaaaaaa" in keep and "20261003T010000Z-aaaaaaaa" in keep
    assert len(keep) == 4


def test_cli_flow(make_config, tmp_path):
    cfg = make_config()
    r = CliRunner()
    base = ["-c", str(cfg.path)]
    assert r.invoke(main, base + ["init"]).exit_code == 0
    res = r.invoke(main, base + ["backup", "--tag", "daily"])
    assert res.exit_code == 0, res.output
    res = r.invoke(main, base + ["policy"])
    assert res.exit_code == 0 and "COMPLIANT" in res.output, res.output
    assert r.invoke(main, base + ["ls", "--target", "nas"]).exit_code == 0
    assert r.invoke(main, base + ["restore", "latest", "--to", str(tmp_path / "r")]).exit_code == 0
    out = tmp_path / "report.md"
    assert r.invoke(main, base + ["report", "-o", str(out)]).exit_code == 0
    assert "Status: **COMPLIANT**" in out.read_text()
    # Tamper with the NAS copy -> verify fails -> policy exits 2.
    victim = sorted(p for p in (tmp_path / "nas" / "data").rglob("*") if p.is_file())[0]
    victim.write_bytes(b"\x01garbage" * 10)
    assert r.invoke(main, base + ["verify", "--target", "nas"]).exit_code == 1
    assert r.invoke(main, base + ["policy"]).exit_code == 2


def test_chunk_key_layout():
    assert chunk_key("abcdef") == "data/ab/abcdef"


def test_snapshot_ids_sort_chronologically_within_one_second():
    ids = [engine.new_snapshot_id() for _ in range(50)]
    assert sorted(ids) == ids


def _usb_detached(cfg, tmp_path) -> bool:
    recorded = engine.State(cfg.state_dir).target("usb")["detach"]["ok"]
    return recorded and not os.path.lexists(tmp_path / "usb-mount")


@pytest.mark.parametrize("args", [["backup"], ["verify"], ["snapshots"], ["ls"], ["prune"], ["restore", "--to", "R"]])
def test_offline_detached_when_passphrase_is_wrong(make_config, tmp_path, monkeypatch, args):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW, verify_level="none")
    monkeypatch.setenv("LUMBUNG_PASSPHRASE", "wrong")
    args = [str(tmp_path / "r") if a == "R" else a for a in args]
    res = CliRunner().invoke(main, ["-c", str(cfg.path), *args])
    assert "WrongPassphrase" in res.output
    assert _usb_detached(cfg, tmp_path)


def test_offline_detached_when_job_crashes(make_config, tmp_path, monkeypatch):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW, verify_level="none")

    def boom(*_a, **_k):
        raise RuntimeError("boom")

    def interrupt(*_a, **_k):
        raise KeyboardInterrupt

    for attr, fn, job in [
        ("scan", boom, lambda: engine.backup(cfg, PW)),
        ("scan", interrupt, lambda: engine.backup(cfg, PW)),
        ("verify_repo", boom, lambda: engine.verify(cfg, PW, None, "data")),
        ("select_keep", boom, lambda: engine.prune(cfg, PW)),
        ("restore_snapshot", boom, lambda: engine.restore(cfg, PW, "latest", str(tmp_path / "r"))),
    ]:
        with monkeypatch.context() as m:
            m.setattr(engine, attr, fn)
            with pytest.raises((RuntimeError, KeyboardInterrupt)):
                job()
        assert _usb_detached(cfg, tmp_path), attr
    cfg.sources.append(str(tmp_path / "missing"))
    with pytest.raises(engine.BackupError, match="does not exist"):
        engine.backup(cfg, PW)
    assert _usb_detached(cfg, tmp_path)


def test_failed_open_reports_detach_problem(make_config, tmp_path):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    cfg.target("usb").spec["offline"]["disconnect_cmd"] = "echo busy >&2; false"
    opened, errors = engine.open_targets(cfg, "wrong")
    assert not opened and "DETACH PROBLEM" in errors["usb"]
    assert not engine.State(cfg.state_dir).target("usb")["detach"]["ok"]


def test_absent_drive_is_not_a_detach_problem(make_config, tmp_path):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW)
    cfg.target("usb").spec["offline"].update(connect_cmd="false", disconnect_cmd="false")  # drive is in the vault
    rep = engine.backup(cfg, PW)
    assert "usb" in rep["errors"] and "DETACH PROBLEM" not in rep["errors"]["usb"]
    assert set(rep["targets"]) == {"nas", "cloud"}
    assert _usb_detached(cfg, tmp_path)


def test_init_detaches_and_reports_problem(make_config, tmp_path):
    cfg = make_config()
    cfg.target("usb").spec["offline"]["disconnect_cmd"] = "true"
    with pytest.raises(engine.BackendError, match="not detached"):
        engine.init_targets(cfg, PW)


def test_unreadable_directory_fails_the_backup(make_config, source, monkeypatch):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    real, blocked = os.scandir, str(source / "docs")

    def scandir(path="."):  # chmod would not stop root, so refuse the listing here
        if str(path) == blocked:
            raise PermissionError(13, "Permission denied", blocked)
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    res = CliRunner().invoke(main, ["-c", str(cfg.path), "backup", "--verify", "none"])
    assert res.exit_code == 1 and "status: failed" in res.output
    assert f"read:{blocked}: FAILED" in res.output


def test_directory_symlink_is_backed_up_but_not_followed(make_config, source, tmp_path):
    (source / "current").symlink_to("docs")
    (source / "skip.tmp").symlink_to("docs")
    cfg = make_config()
    engine.init_targets(cfg, PW)
    assert engine.backup(cfg, PW)["stats"]["symlinks"] == 2  # "link" and "current"; skip.tmp is excluded
    assert engine.restore(cfg, PW, "latest", str(tmp_path / "r"), source="nas")["errors"] == []
    restored = tmp_path / "r" / str(source).lstrip("/")
    assert os.readlink(restored / "current") == "docs"
    assert not os.path.lexists(restored / "skip.tmp")


def test_shipped_verify_unit_leaves_setup_compliant(make_config):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW, verify_level="none")
    unit = Path(__file__).parents[1] / "deploy" / "systemd" / "lumbung-verify.service"
    jobs = [ln.split()[1:] for ln in unit.read_text().splitlines() if ln.startswith("ExecStart=")]
    assert jobs
    for args in jobs:
        assert CliRunner().invoke(main, ["-c", str(cfg.path), *args]).exit_code == 0
    assert policy.evaluate(cfg)["compliant"]


def test_unknown_target_is_an_error(make_config):
    base = ["-c", str(make_config().path)]
    for args in (["backup", "--target"], ["verify", "--target"], ["snapshots", "--target"], ["ls", "--target"],
                 ["prune", "--target"], ["restore", "--to", "r", "--from"]):
        res = CliRunner().invoke(main, [*base, *args, "typo"])
        assert res.exit_code == 1 and "Error: unknown target 'typo'" in res.output, args


def test_sampled_restore_test_does_not_count(make_config):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW)
    assert policy.evaluate(cfg)["compliant"]
    engine.verify(cfg, PW, None, "restore-test", sample_percent=50)
    res = policy.evaluate(cfg)
    assert not res["compliant"] and "50% sample" in policy.to_markdown(res)
    cfg.policy["min_restore_sample_percent"] = 50  # explicit opt-in
    assert policy.evaluate(cfg)["compliant"]


def test_unreadable_file_makes_policy_non_compliant(make_config, source, monkeypatch):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    real, blocked = os.lstat, str(source / "db.dump")

    def lstat(path, **kw):
        if str(path) == blocked:
            raise PermissionError(13, "Permission denied", blocked)
        return real(path, **kw)

    with monkeypatch.context() as m:
        m.setattr(os, "lstat", lstat)
        rep = engine.backup(cfg, PW)
    assert rep["status"] == "failed" and f"read:{blocked}" in rep["errors"]
    res = policy.evaluate(cfg)
    assert not res["compliant"] and "skipped 1 unreadable path(s)" in policy.to_markdown(res)
    assert engine.backup(cfg, PW)["status"] == "ok"
    assert policy.evaluate(cfg)["compliant"]


def test_file_removed_during_backup_is_a_warning(make_config, source, monkeypatch):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    scan = engine.scan

    def racing(*args):
        for path in scan(*args):
            if path.endswith("empty.txt"):
                os.unlink(path)
            yield path

    monkeypatch.setattr(engine, "scan", racing)
    rep = engine.backup(cfg, PW)
    assert rep["status"] == "ok" and rep["stats"]["changed_during_backup"] == 1
    assert rep["stats"]["files"] == 2


def test_readers_leave_offline_drive_to_the_running_job(make_config, tmp_path, monkeypatch):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW)
    base, scan, seen = ["-c", str(cfg.path)], engine.scan, []

    def busy(*args):
        for cmd in (["snapshots"], ["ls"], ["restore", "--to", str(tmp_path / "r")], ["ls", "--target", "usb"]):
            res = CliRunner().invoke(main, base + cmd)
            seen.append((res.exit_code, (tmp_path / "usb-mount").exists()))
        yield from scan(*args)

    monkeypatch.setattr(engine, "scan", busy)
    assert engine.backup(cfg, PW)["status"] == "ok"
    assert seen == [(1, True), (0, True), (0, True), (1, True)]  # online copies stay readable
    assert CliRunner().invoke(main, base + ["snapshots"]).exit_code == 0  # the lock is released again
    assert _usb_detached(cfg, tmp_path)


def test_policy_no_probe_uses_recorded_immutability(make_config):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW)
    res = policy.evaluate(cfg, probe=False)
    assert res["compliant"]
    assert {r["title"]: r for r in res["rules"]}["immutable copy"]["counted"] == ["cloud"]


def test_target_errors_set_exit_code(make_config, monkeypatch):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    monkeypatch.setenv("LUMBUNG_PASSPHRASE", "wrong")
    for cmd in ("snapshots", "prune"):
        res = CliRunner().invoke(main, ["-c", str(cfg.path), cmd])
        assert res.exit_code == 1 and "nas: ERROR WrongPassphrase" in res.stderr and not res.stdout


def test_restore_include_without_match_is_an_error(make_config, source, tmp_path):
    cfg = make_config()
    engine.init_targets(cfg, PW)
    engine.backup(cfg, PW, verify_level="none")
    base = ["-c", str(cfg.path), "restore", "--to", str(tmp_path / "r"), "--include", f"{source}/docs"]
    assert CliRunner().invoke(main, base).exit_code == 0
    res = CliRunner().invoke(main, [*base, "--overwrite", "--include", "no/such"])
    assert res.exit_code == 1 and "ERROR no/such: no such path in the snapshot" in res.output


def test_configuration_and_lock_problems_are_plain_errors(make_config, tmp_path, monkeypatch):
    cfg = make_config()
    bad, scalar = tmp_path / "bad.yaml", tmp_path / "scalar.yaml"
    bad.write_text("targets: [")
    scalar.write_text("hello")
    nopass = tmp_path / "nopass.yaml"
    nopass.write_text(cfg.path.read_text() + "passphrase_file: /no/such/file\n")

    def error(path, *cmd):
        res = CliRunner().invoke(main, ["-c", str(path), *cmd])
        assert res.exit_code == 1 and isinstance(res.exception, SystemExit), (cmd, res.exception)
        return res.output

    assert "not found" in error(tmp_path / "none.yaml", "report")
    assert "not valid YAML" in error(bad, "policy")
    assert "YAML mapping" in error(scalar, "policy")
    with engine.State(cfg.state_dir).exclusive():
        assert "another Lumbung job is running" in error(cfg.path, "prune")
    monkeypatch.delenv("LUMBUNG_PASSPHRASE")
    assert "passphrase_file /no/such/file cannot be read" in error(nopass, "backup")
