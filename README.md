# Lumbung

Open-source backup and restore that enforces the **3-2-1-1-1-0** rule rather than only documenting it.

Lumbung (Indonesian for a rice barn, the village store kept for bad seasons) writes one encrypted, deduplicated snapshot to several independent targets. It then proves each copy can be restored and reports, rule by rule, whether your setup is compliant. A copy counts only after it has been restored and checked.

## The rule

The widely cited 3-2-1-1-0 rule asks for three copies, two media types, one off-site copy, one offline/air-gapped *or* immutable copy, and zero verification errors ([Veeam best-practice guide](https://bp.veeam.com/vbr/1_Assessment/A_Infra_Overview/infra_overview.html), [Microsoft Learn](https://learn.microsoft.com/en-us/azure/backup/azure-backup-3-2-1-1-0-strategy)). Lumbung uses the stricter **3-2-1-1-1-0** form. Immutable and offline are separate requirements because they stop different attacks. An immutable copy can stay online for fast recovery, but it depends on the lock and on the platform that enforces it. An offline copy is out of network reach, but it is only as recent as its last connection ([Wizard Cyber](https://wizardcyber.com/learning-hub/learning-post/what-is-an-immutable-backup/)).

| Digit | Requirement | How Lumbung enforces it |
|---|---|---|
| 3 | Three copies of the data | Production plus every target that is current **and** passed its last restore test. Set `count_production: false` to require three backups in addition to production. |
| 2 | Two different media | Distinct `media` values among healthy backup copies (`nas`, `cloud`, `usb-hdd`, `tape`, …). |
| 1 | One off-site copy | Healthy targets whose `site` differs from `production.site`. |
| 1 | One immutable copy | Retention lock that the **storage** enforces and Lumbung probes live: S3 Object Lock (COMPLIANCE/GOVERNANCE) or `chattr +i` on a hardened Linux repository. A software-only lock is reported but not counted. |
| 1 | One offline / air-gapped copy | Target with `connect_cmd`/`disconnect_cmd`. It must be verifiably unreachable after every job and still unreachable when the policy is checked. |
| 0 | Zero errors | The latest verification on every target must be a full **restore test** with zero errors. Checksums alone are not enough. |

`lumbung policy` exits with code **2** when any rule fails, so it can gate monitoring, CI, or an audit pipeline.

## Features

- **Encryption**: AES-256-GCM per object, with the master key wrapped by scrypt. Chunk IDs are keyed HMAC-SHA256, so the storage provider never sees content hashes.
- **Deduplication**: 4 MiB content-addressed chunks with zlib compression, shared across snapshots.
- **One key, many copies**: all targets share the master key, so the same snapshot ID exists on every copy and can be counted across them.
- **Backends**: local directory (disk, NAS mount, USB, LTFS tape) and any S3-compatible store (AWS, MinIO, Wasabi, Backblaze B2, Ceph RGW).
- **Immutability**: S3 Object Lock retention on every object. Retention is extended automatically on chunks that new snapshots still reference, so an old lock cannot expire under a live backup. The local WORM mode is write-once, read-only, has a retention ledger and an optional `chattr +i` flag.
- **Air gap**: `connect_cmd`/`disconnect_cmd` hooks run mount/umount, USB power-off, iSCSI logout or tape eject, followed by a reachability check.
- **Verification levels**: `structure` (all chunks present), `data` (every chunk decrypted and hash-checked), and `restore-test` (snapshot restored to scratch space, then every file re-hashed against the manifest).
- **Self-healing restore**: if a chunk is missing or corrupt on one copy, the restore pulls that chunk from the next copy and reports the fallback.
- **Safe restore**: never in place by default. Rejects `..` paths and symlink escapes, and writes atomically with a sha256 check per file.
- **Retention**: keep-last, daily, weekly and monthly, with per-target overrides. Locked objects are skipped and never forced.
- **Operations**: pre/post/failure hooks (for example database dumps and alerts), a host-level job lock, a JSON-lines journal, Markdown/JSON audit reports, and systemd timers.

## Install

```bash
pip install "lumbung[s3] @ git+https://github.com/ferryas-pens/lumbung"
# or from a checkout
pip install -e ".[s3]"
```

Requires Python 3.12+.

## Quick start

```bash
sudo mkdir -p /etc/lumbung
sudo cp examples/lumbung.yaml /etc/lumbung/lumbung.yaml      # edit sources and targets
openssl rand -base64 32 | sudo tee /etc/lumbung/passphrase >/dev/null
sudo chmod 600 /etc/lumbung/passphrase                        # store a sealed copy off-site too

sudo lumbung init                 # initialise all targets with one shared key
sudo lumbung backup               # back up, restore-test each copy, detach offline media
sudo lumbung policy               # rule-by-rule result, exit 2 if not compliant
sudo lumbung report -o report.md  # audit report
```

Example output:

```
[PASS] 3  copies of data                 4 (>= 3)  production, nas, cloud, usb
[PASS] 2  different media types          3 (>= 2)  cloud, nas, usb-hdd
[PASS] 1  off-site copy                  2 (>= 1)  cloud, usb
[PASS] 1  immutable copy                 1 (>= 1)  cloud
[PASS] 1  offline / air-gapped copy      1 (>= 1)  usb
[PASS] 0  restore-verification errors    0 (<= 0)  nas, cloud, usb
3-2-1-1-1-0: COMPLIANT
```

## Restore

```bash
lumbung snapshots
lumbung ls latest
lumbung restore latest --to /srv/restore                 # auto: best copy first, per-chunk fallback
lumbung restore 20261217T013000Z --from cloud --to /srv/restore --include srv/app/uploads
```

Paths inside a snapshot are absolute paths without the leading slash. To restore `/srv/app` in place, use `--to / --include srv/app --overwrite`, and only after a restore to scratch space has been checked.

## Commands

| Command | Purpose |
|---|---|
| `init` | Initialise every target (an existing target's key is reused). |
| `backup [--tag T] [--verify LEVEL] [--target N]` | Back up, verify, and detach offline media. Exits 1 on any failure. |
| `verify [--level L] [--snapshot latest\|all\|ID] [--sample P]` | Prove that copies are restorable. |
| `restore SNAPSHOT --to DIR [--from N] [--include P] [--overwrite]` | Restore with integrity checks. |
| `snapshots`, `ls SNAPSHOT` | Inventory. |
| `prune [--dry-run]` | Apply retention and remove unreferenced chunks. Locked objects are skipped. |
| `policy [--json] [--no-probe]` | Evaluate 3-2-1-1-1-0. Exit code 2 when not compliant. |
| `report [--format md\|json] [-o FILE]` | Audit report. |

## Reference deployment

```
 production (SSD, DC1)
        │  lumbung backup (nightly, systemd timer)
        ├──────────────► NAS (on-site, medium "nas")           fast restores
        ├──────────────► S3 Object Lock COMPLIANCE, 30 days     off-site + immutable
        └──────────────► USB HDD, mounted only during the job   offline, carried to the vault
                         weekly: lumbung verify (restore drill) + lumbung report
```

Install the timers:

```bash
sudo cp deploy/systemd/* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now lumbung-backup.timer lumbung-verify.timer lumbung-prune.timer
```

### Creating the immutable S3 bucket

```bash
aws s3api create-bucket --bucket pens-lumbung-immutable --object-lock-enabled-for-bucket \
  --create-bucket-configuration LocationConstraint=ap-southeast-3
```

Give the backup host credentials that can `PutObject`, `GetObject`, `ListBucket`, `PutObjectRetention` and `GetBucketObjectLockConfiguration`, but not `BypassGovernanceRetention`. Keep the root and admin credentials for the bucket separate from the server being protected.

### Hardened local repository

For an on-premises immutable copy, run the target on a separate Linux host with ext4 or XFS. Mount it to the backup server through a non-root account, and set `worm: {days: N, chattr: true}`. Lumbung then requires that `chattr +i` actually blocks deletion before it counts the copy as immutable.

## Repository format

```
config                  plaintext JSON: format, repo id, key id, scrypt-wrapped master key
data/ab/<chunk-id>      0x01 | nonce(12) | AES-256-GCM(zlib(chunk)), AAD = chunk id
snapshots/<snap-id>     same envelope around the JSON manifest (paths, modes, sizes, sha256, chunk list)
.worm/…                 local WORM retention ledger (local targets only)
```

## Security notes and limits

- **Losing the passphrase means losing the data.** Keep a sealed copy off-site, separate from the backups.
- Software WORM, a retention ledger enforced only by Lumbung, is **not** counted as immutable: an attacker with root can remove it. Use S3 Object Lock COMPLIANCE or a separate hardened host.
- The air gap can only be as strong as the procedure around it. Lumbung checks that the medium is unreachable after each job and at policy time, but someone still has to unplug it or carry it to the vault.
- The S3 backend stores one object per chunk. That suits up to about a few TB. Pack files are on the roadmap for larger data sets.
- Files are read in full on every run (deduplication avoids re-uploading them, not re-reading them). Changes made during the read are counted and reported. For databases, use a `pre_backup` dump hook.
- Owners are restored only when running as root. ACLs and extended attributes are not captured yet.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

The test suite runs a real S3 Object Lock server (moto) and a simulated detachable USB drive. It covers full-cycle compliance, deduplication, tamper detection with per-chunk fallback, Object Lock deletion refusal (including direct version deletion), WORM overwrite refusal, non-compliance when the offline drive is left attached or a backup is unverified, path-traversal and symlink-escape rejection, and retention.

## License

Apache-2.0
