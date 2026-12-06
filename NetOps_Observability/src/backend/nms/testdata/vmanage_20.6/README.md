# vManage 20.6.1 — recorded payloads

Captured read-only from the lab Catalyst SD-WAN Manager (20.6.1) on 2026-11-01
for tracker 371 / the source-equivalence programme (E2a):

- `alarms.json` — `POST /dataservice/alarms` (last 168 h), all 20 alarms, fields
  trimmed to those the connector reads. Note the real shape: the device is in
  `devices[].system-ip` and context in `values[]`, not top-level fields.
- `events.json` — `POST /dataservice/event` (last 168 h), two examples of each
  event name / BGP state seen (bgp-peer-state-change, cpu-usage,
  tunnel-ipsec-rekey, system-login/logout-change).
- `alarm_rules.json` — `GET /dataservice/alarms/rulenamedisplay/keyvalue`: the
  release's full alarm-rule vocabulary (99 distinct keys; the endpoint returns 106 entries including blanks and a duplicate). Every key must be mapped or
  explicitly unclassified in vmanage.go (vmanageAlarmKinds /
  vmanageUnclassifiedAlarms); a new release's new rule fails the test.
- `auditlog.json` — `GET /dataservice/auditlog?count=500` (2026-11-02, E5b):
  the release's real AuditLogEntry field set (`logid, entry_time,
  statcycletime, logmodule, logfeature, loguser, logusersrcip, logmessage,
  logdeviceid, auditdetails[], tenant, id`), one example of each of the two
  entry kinds the lab held (all 119 were module `user`: logins and session
  timeouts — no change had been made in the window). Note the payload's own
  `tenant` field ("default", vManage's tenancy): the transform must never read
  it; the tenant is the integration's (§3a).
- `events_control_connection.json` — the 4 `control-connection-state-change`
  events of the tracker-399 drill (2026-11-25 23:23:32Z, `clear sdwan control
  connections` on cEDGE-80). Recovered READ-ONLY from the connector's own
  `netops.controller_events` messages on the lab bus (the connector keeps
  `event_id`, `event_time`, the reporting `system_ip` / `host_name`, the
  component and `eventname + " " + details` verbatim); `severity_level` is not
  preserved downstream, so it is omitted (a down is high by kind; an up is the
  clear). The real shape: the CONTROLLER reports it (vSmart / vManage,
  `personality=vsmart|vmanage`, `peer-type=vedge` even for a cEdge) and names the
  edge as `peer-system-ip`; the edge reported nothing itself.
- `alarms_cleared.json` — tracker 524 (2026-12-06): 16 real alarms from a
  read-only `GET /dataservice/alarms` (90-day `last_n_hours` window), chosen so
  each fault is recorded WITH the alarm that cleared it (`cleared_by`): BFD /
  control / OMP down→up, a vSmart's `OMP_Vsmart_Down/Up` (rules the vocabulary
  endpoint does not list), `Control_No_Active_vBond` cleared by a
  `Control_vBond_State_Change` with `new-state=up`, an interface down→up, a
  Critical `CPU_Usage` cleared by a Minor one, plus an `OMP_State_Change`, a
  `Pseudo_Commit_Status`, an unclassified `New_CSR_Generated` and an
  `OSPF_Router_Down` never cleared by an alarm. Kept in the controller's own
  order (newest first). Trimmed to the fields the connector reads plus
  `active` / `cleared_time` / `cleared_by`; `values[]` keeps only system-ip,
  host-name, site-id, if-name, new-state, color and vpn-id (no `tenant`,
  `consumed_events`, `possible_causes`, user names or addresses). Every row is
  `active=false`: vManage flips `active` in place when a later alarm clears it.
- `alarms_empty_window.json` — the controller's answer (header trimmed) for the
  connector's own cursor query on 2026-12-06, and equally for 24 h, 7 d and
  168 h windows: no alarm. The lab vManage raised its last alarm on
  2026-11-07 04:58:14Z and `GET /dataservice/alarms/stats` reported zero events
  added to its correlation engine, while `/dataservice/event` kept delivering
  BFD and control-connection transitions.
