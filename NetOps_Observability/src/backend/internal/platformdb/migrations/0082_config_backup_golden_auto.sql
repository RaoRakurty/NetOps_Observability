-- 0082_config_backup_golden_auto.sql — the AUTOMATIC golden baseline (owner
-- decision 2026-12-01: "setting golden for each device is such a manual work …
-- it should automatically set the first copy it backs up … also keep the
-- manual option too").
--
-- config_backup_versions.golden_auto — TRUE when the golden mark on this row was
-- set automatically: the device had no golden, so its next successful capture
-- became the baseline (configstore SetAutoGolden). FALSE for every operator
-- choice (SetGolden always writes FALSE), and meaningless while golden is FALSE.
-- The UI shows it as an "Auto baseline" chip so an operator can tell a baseline
-- nobody reviewed from one somebody chose.
--
-- The one-golden-per-device partial unique index from 0038 is unchanged: an
-- automatic mark is still THE golden. The automatic write is one conditional
-- UPDATE ("only if this device has no golden") taken under a per-device
-- transaction advisory lock it shares with SetGolden, so a concurrent manual
-- choice can never be overwritten.
--
-- No data rewrite: existing golden rows were all set by an operator, which is
-- exactly what the FALSE default says. Devices with versions but no golden get
-- their baseline on their NEXT successful capture; nothing retro-picks an old
-- version here.
--
-- RLS: config_backup_versions already carries tenant_iso FORCE (0038); a new
-- column is covered by the same row policy. Additive and idempotent. 0081 is
-- taken by an open change (tac_output_views); numbers are applied by file name,
-- so the gap is harmless.

ALTER TABLE config_backup_versions
    ADD COLUMN IF NOT EXISTS golden_auto BOOLEAN NOT NULL DEFAULT FALSE;
