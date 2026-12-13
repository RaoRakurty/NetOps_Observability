---
title: Back up and restore
description: Read the Data Protection status page, set up the off-host daily backup in three steps, prove a restore works, and restore for real.
page_type: task
sidebar_position: 11
---

# Back up and restore

Correlix protects two different things in two different ways. The search tier is snapshotted by the cluster itself, daily and incrementally, out of the box. Everything else, which is PostgreSQL, ClickHouse and the whole `data/` tree, is covered by a full backup that ships disabled and stays disabled until you give it somewhere off-host to write.

That default is deliberate. A nightly full backup on the same disk fills the volume it needs.

## Before you begin

- Platform administrator rights. The data-protection surface is platform-global, not per tenant.
- An off-host destination: an absolute path to a separately mounted device, or an `rsync://`, `s3://`, `gs://`, `file://`, `b2://` or `azure://` URL.
- A transport the host can run: `rsync`, `rclone`, `scp`, `aws`, `gsutil`, `b2`, `azcopy` or `cp`, with bare flags only.
- Shell access on the host for the appliance backup's test restore.

## Steps

1. Go to **Platform → Security → Data Protection**.

2. Read the headline before changing anything. It is one of four words — **Protected**, **At risk**, **Not protected** or **Off by choice** — with one sentence saying why, one button for the next step, and the line *If this host were lost now, you would lose: …*. A store that has never been copied is named there ("Everything in Metrics history — never copied"), never skipped. **Protected** needs recent copies, an appliance backup kept off this host and verified there, and passed test restores; an unreadable status reads **Unknown**, never green.

3. If the appliance has never been backed up, the page shows three numbered steps. Follow them in order:

   1. **Set the off-host destination** — an absolute path to a separately mounted device, or an `rsync://`, `s3://`, `gs://`, `file://`, `b2://` or `azure://` URL.
   2. **Turn on the daily backup** — 02:30 host time by default; **More settings** in the same form changes the time, the transfer command and how many copies the host keeps.
   3. **Run a test restore** — see step 6.

4. Make sure something on the host puts the daily backup into effect. The api runs in a container and cannot write the host's schedule, so a host-side applier does it within a minute of every change. The stack watchdog does it when it is installed; otherwise re-run the installer and answer **yes** when it offers to run the daily backup (unattended: `python3 scripts/install.py --backup-applier=yes`; `--backup-applier=no` removes it, and so does uninstalling). Until an applier is running, the page says **On · not running on the host** and the headline reads **At risk**.

5. If you keep the daily backup off on purpose — a development lab, for example — say why in the **Why is it off?** box of the same form. The page then reads **Off by choice**, with who turned it off, when, and the reason, in grey rather than red.

6. Prove a restore works. The status table's **Last test restore** column has one fixed word per state:

   | Word | Meaning |
   |---|---|
   | **Never run** (grey) | No test restore has been done. |
   | **Passed … ago** (green) | A real restore was compared with the live data and matched. |
   | **Failed** (red) | A real restore did NOT match. Act on this one. |
   | **Couldn't run** (amber) | The test never got as far as comparing — the search tier was restarting, for example. It is retried automatically and is not a failure. |
   | **Not comparable** (amber) | The restore worked, but nothing in that copy could be compared fairly with live data (the only indices left were still taking writes). |

   For **log & event search copies**, **Run a test restore** does it from the page: it restores the smallest index dated *before* the copy was taken into a throwaway name, compares the record count with the live index, and deletes the throwaway. For the **appliance backup**, the test runs on the host and restores the newest backup into throwaway copies of each store:

   ```bash
   scripts/backup-drill.sh
   ```

   Its result appears on the page when it finishes.

7. Re-run the test restore after any change to the backup path, and periodically as a disaster-recovery exercise. A backup that has never been restored is a hypothesis.

## Result

The headline reads **Protected**. The status table has three rows — **Appliance backup** (with chips for the settings, flows, metrics and secrets it carries; a chip reads **Partial** when part of that store was copied as structure only), **Log & event search copies** and **Device configurations** — and each row shows its last good copy, its age against its target, its last test restore, where it is kept and its next step. **Settings** holds the three switches, each with **Edit**. Restore points sit behind **Restore…**, and **Activity** lists what ran, with repeated attempts of the same thing as one entry. Measured bytes on disk are on **Platform → Tools → Stack Health**. The snapshot policy reads back through the API:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:8000/api/system/backup/snapshots
```

```json
{
  "enabled": true,
  "schedule_cron": "30 1 * * *",
  "retention_max_count": 14,
  "retention_max_age_days": 0,
  "last_run": {
    "status": "FAILED",
    "time": "2026-09-02T01:31:27Z",
    "duration_seconds": 59
  },
  "next_run": "2026-09-04T01:30:00Z"
}
```

The live posture reads back from the companion route:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:8000/api/system/backup
```

```json
{
  "config": {
    "remote_url": "",
    "schedule_enabled": false,
    "updated_at": "0001-01-01T00:00:00Z"
  },
  "status": {
    "remote_configured": false,
    "schedule_enabled": false,
    "os_snapshot_repo_ok": true,
    "os_last_snapshot_age_hours": 184,
    "os_snapshot_detail": "newest successful snapshot 184h ago",
    "on_host_only_warning": true
  }
}
```

That response is an honest one, and worth reading closely. The search tier has a registered repository and a snapshot, but the newest is 184 hours old, there is no off-host copy, and `on_host_only_warning` is true. Backups and primary data share a disk, so one disk failure loses both. On the page that same state reads **At risk**, with the search copies row **Stale** and **Off-host destination: Not set**.

## Two behaviours that will surprise you if nobody says them

**A schedule with no off-host remote is refused with a `400`.** Both the API and the host-side applier refuse it. The error names the reason:

```
cannot enable the scheduled backup without an off-host remote — a local-only nightly backup fills the disk it needs
```

Set the off-host destination first, then turn on the daily backup.

**A scheduled backup with no run report renders as "never ran / not reporting", never as blank.** The status carries the full-backup component's last run, read from the report the backup script writes. When the schedule is enabled and no report exists, the page says so:

```
no run report — never ran, or the host cron is not reporting
```

That is two facts, not one: the job may never have run, or it ran on a host whose cron is not reporting back. Both need investigation, and neither is "fine".

## What protects what

| Store | Protected by | Automatic | Where it lands |
|---|---|---|---|
| OpenSearch (logs, flows) | Daily incremental cluster snapshots | Yes | `data/opensearch-snapshots` |
| PostgreSQL, ClickHouse, the whole `data/` tree | `scripts/backup.sh`, one tarball | No, by default | Wherever you point it |
| Everything, off-host | The `BACKUP_REMOTE` push | Only when configured | Your remote |

Snapshots are incremental and deduplicated: the first is about the size of the index, and a second same-day snapshot adds a fraction of it. Daily is the right frequency for exactly that reason. If space is tight, lower the retention count rather than reducing the frequency, because a weekly schedule saves a few days of small deltas at the cost of up to seven days of recovery point.

:::caution The snapshot repository lives inside the tree it protects
`data/opensearch-snapshots` sits under `data/`. It is real protection against index corruption and accidental deletion, and it is no protection at all against losing the disk. Only the off-host copy covers that.
:::

## The full backup

`scripts/backup.sh <out.tar.zst>` captures a PostgreSQL dump, the ClickHouse schema and data, the OpenSearch snapshot, and `data/` plus `.env`, into one tarball.

```bash
scripts/backup.sh /var/backups/netops/$(date +%F).tar.zst
```

It records `PASS` or `FAIL` per component in a manifest inside the tarball and exits non-zero if any component failed. A backup job that cannot fail is not a backup job. `--verify` re-reads a tarball's manifest and fails if it records a failure or is missing an artifact.

The backend stores your intent in its own state, and a host-side applier enforces it: it writes `BACKUP_REMOTE` into `.env` and installs or removes the backup cron entry. The split exists because the backend runs in a container and cannot write the host crontab. The applier runs every minute — from the watchdog cron, or from the line `install.py --backup-applier=yes` adds — applies the stored intent whenever it is newer than its last-applied stamp, and stamps a heartbeat the page reads, so a change made in the console is live on the host within a minute and a schedule nothing enforces is shown as such. Run only one applier per host: whichever stamped the heartbeat in the last three minutes keeps the role, and the other steps aside.

## Restoring for real

1. Fetch the latest tarball from the off-host remote.
2. Extract it: `tar --zstd -xf backup.tar.zst -C /restore`.
3. Load the PostgreSQL dump into a fresh instance.
4. Recreate the ClickHouse schema, then load each table's native-format data file.
5. Restore OpenSearch from the snapshot repository, or from the copied repository directory.
6. Bring the stack up against the restored volumes.
7. Run `scripts/restore-drill.sh` to confirm the result, and `bash scripts/deploy-qualify.sh` to confirm the pipeline is working.

Definitions for anything on the page — what decides the headline, what "would lose" measures, why an off-host copy matters, how long copies are kept — are behind the `(i)` beside each label: it asks Iris, which answers from the authored file and cites it.

## Known gaps, stated rather than hidden

- The off-host destination has to be provisioned by you. The push hook is ready; the storage is not.
- The snapshot repository path still lives on the data volume. Move it to separate storage, or make sure the off-host copy captures it independently.
- `.env` holds the credentials for every store. A restore that recovers `data/` without `.env` recovers data nothing can open.

## Related

- [Upgrade a deployment](/deploy/upgrade) - the pre-upgrade snapshot, and the rollback that uses it.
- [Verify a deployment is doing work](/deploy/verify-deployment) - run it after a restore.
- [Administration](/administration/overview) - the console map, including where the Data Protection page lives.
