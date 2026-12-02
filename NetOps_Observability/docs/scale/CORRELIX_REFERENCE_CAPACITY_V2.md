# CORRELIX REFERENCE CAPACITY — V2 (versioned qualification profile, numbers PENDING)

**Filed 2026-12-02 on owner decision (tracker 220).** V2 exists because the
owner turned the config-change syslog rule ON (`syslog.config.change`,
`shadow: false`, parser_rev `2026-12-02-config-change-syslog`). V1's workload
used `%SYS-5-CONFIG_I` as noise that never classifies; on a build where that
rule emits, the same line is a real `device_config_change` symptom. Under the
binding versioning rule in
[`CORRELIX_REFERENCE_CAPACITY_V1.md`](CORRELIX_REFERENCE_CAPACITY_V1.md) that is
a **semantic** change to the workload, so it is a new profile and V1 is not
edited.

> **NO V2 CAPACITY NUMBER EXISTS YET.** Every measured figure below is
> **PENDING a rig re-measure** (tracker 220). Nothing in V1 §9 carries over as a
> V2 result: V2 is a different stream on a different engine. Until a V2 leg of
> record exists, nobody may quote a V2 completion, memory, accuracy or T1
> figure, and V1's figures describe builds before parser_rev
> `2026-12-02-config-change-syslog` only.

---

## 1. What V2 changes, and nothing else

| | V1 (frozen) | V2 |
|---|---|---|
| noise arm 1 (35 of 100 slots) | `%SYS-5-CONFIG_I: Configured from console by admin on vty0` (info) | `%SYS-6-LOGOUT: User ops has exited tty session 2(10.{oct2}.{oct3}.50)` (info) |
| noise arms 2–5 (65 slots) | LOGIN_SUCCESS 25 · SSH2_SESSION 20 · LOGGINGHOST_STARTSTOP 12 · SNMP COLDSTART 8 | identical |
| noise table | `Harness.EVENT_MIX_NOISE` | `Harness.EVENT_MIX_NOISE_V2` |
| mix tables | `production`, `storm` | `production-v2`, `storm-v2` (same shapes: 100 realistic + 1,900 / 200 noise slots) |
| profiles | every V1 profile, unchanged | a `-v2` twin of every profile with a noise-bearing lane (17 of them), `_V2` on the workload class; `legacy` and `s3-stress` have no noise and no twin |
| parser | `syslog.config.change` shadow | `syslog.config.change` emits |

**V2 re-classifies the CONFIG_I share.** It is moved out of the noise pool
(a real symptom must never be benchmark noise) and replaced, slot for slot, by
an inert session-teardown line. Every rate, window, lane split, device count,
scenario, seed, gate, cap and scorer is V1's. The promotion plan is therefore
the ratified one: ~5 % on `production-v2`, ~33 % on `storm-v2`
(`tests/test_workload_profiles.py`, against the real classifier), and V2
promotes on every slot exactly what V1 promoted on an engine where the row was
shadow (`test_v2_promotes_slot_for_slot_what_v1_promoted_before_the_row_emitted`),
which is why `PRODUCTION_MIX_PROMOTION_PCT = 4.92` carries to a V2 lane.

**The reference leg is `t-storm-2.5k-v2`** (2,500 devices, lane
`[("fleet", 1.0, "production-v2", 1000.0)]`, 15 min, scenario `storm-2.5k`,
seed 20260829): V1 §2/§3 with the mix swapped.

## 2. Pinned identity

- **V2 registry digest** (`tests/test_workload_profiles.py`
  `V2_PROFILE_DIGEST`, the canonical form of every `-v2` profile plus the V2
  noise table): `9e356c3c85322625c950e2fb8af3c39aa5cc84fce9237b8103a76d99e5b9b054`.
  Once a V2 leg of record exists, a change that moves it is a V3.
- **V1 registry digest** (`PRE_LADDER_PROFILE_DIGEST`,
  `5c634edce461d95d42991ec59ac9ef9cc8948827d3b7425d38c52609e60a5082`) is
  unchanged: V1's injected bytes are reproducible.
- **Scenario wire digest** (`tests/test_storm_scenario_profile.py`
  `DEFAULT_SCENARIO_WIRE_DIGEST`) is unchanged: the scenario does not use the
  noise table. V2's stream differs from V1's only in the background lines.

## 3. Why V1 is reproducible but not the profile to qualify on

V1's bytes still inject exactly as before (`--profile t-storm-2.5k`). On a build
where `syslog.config.change` emits, the V1 tables promote their CONFIG_I share
as well: `production` ≈ 38.25 % and `storm` ≈ 56.7 % instead of ~5 % / ~33 %
(pinned by `test_v1_tables_on_this_build_promote_their_config_i_share`). A V1
leg on such a build would push roughly 290,000 extra info signals (665 of every
2,000 background slots, over ~884,000 background lines) through the
engine in the 15-minute burst, so its numbers would describe neither V1 nor V2.
`scripts/release-qualify.py` therefore refuses to RUN a V1 leg on a checkout
where a V1 noise arm classifies (pins stage → INVALID, exit 2, with the reason);
re-grading a historical leg with `--skip-leg` is unaffected.

## 4. What is pending, and who does it (tracker 220)

1. **Rig re-measure.** Run `t-storm-2.5k-v2` on the reference box (V1 §1),
   under the V1 §8(e) environment clause, and grade it with the V1 §8(a)–(d)
   bar: nine harness gates, completion ≤ 2,700 s after burst end, exact
   accounting, memory caps, accuracy ≥ 93 % on scorer v2, aggregation accounting
   exact. Record the leg of record here as §5, with images and digests, the way
   V1 §9 does.
2. **V2 baseline + release gate.** `scripts/release-qualify.py` is V1-only by
   design (a different workload is never a flag on it). Wire the V2 constants
   (`t-storm-2.5k-v2`, the V2 pin tests) and extract
   `docs/scale/baselines/<leg>.v2.json` from the V2 leg of record with
   `--extract-baseline`; until then there is no V2 release qualification.
3. **Plane per-leg count.** V1 §7's deterministic `corr_agg_observed_total` per
   leg (54,767) is a property of the V1 stream on the V1 engine. V2's is
   measured by the leg in step 1, not derived.

## 5. V2 leg of record

**PENDING — no V2 leg has been run.**
