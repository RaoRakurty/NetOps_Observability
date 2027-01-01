# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Every vendor's wire frame, through the real edge (tracker 387, PR 10).

Raw bytes go into the shipped syslog-ng config, through the shipped Vector transforms
and into the engine's real classifier, and every assertion is on a VALUE: the fields'
presence is what let a lane sit at 100% `notice` unnoticed.

The frames are the documented literals of `docs/design/research/VENDOR_PACK_SOURCES_2026-11-09.md`
§9 and the 2026-11-09 lab capture (scrubbed). Only Cisco SD-WAN has been seen on the wire;
the rest prove the ENVELOPE of a documented shape, and say nothing about body grammars.

The docker legs skip loudly without docker, as the other Vector suites do.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import textwrap
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import syslog_edge_harness as H

ROOT = Path(__file__).resolve().parent.parent
SYSLOG_NG = ROOT / "deployment" / "docker" / "syslog-ng"
VECTOR_YAML = ROOT / "deployment" / "docker" / "vector" / "vector.yaml"
ROUTER_YAML = ROOT / "deployment" / "docker" / "vector-router" / "vector.yaml"
CATALOG = ROOT / "telemetry-catalog"
CORRELATION = ROOT / "src" / "correlation"
LOG_MSG_SIZE = 32768

#: How long a frame may take from the sender to the document on a loaded test host.
RECORD_TOLERANCE_S = 60
SENDER = "<the sender's address>"  # the container's own address, known only at run time
_SKIP = ("docker is unavailable, so the edge suite DID NOT RUN against the shipped "
         "syslog-ng config. Run it before shipping.")


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30,
                              check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.fixture(scope="module")
def edge() -> Iterator[H.Edge]:
    if not _docker_available():
        pytest.skip(_SKIP)
    with H.running_edge(SYSLOG_NG, VECTOR_YAML,
                        registry=[("vEdge-1", "lab"), ("router1", "lab")]) as running:
        yield running


# ── the engine's real answer, in its own process (its modules import flat) ───────

_ENGINE_PROBE = textwrap.dedent("""\
    import json, sys
    from datetime import datetime, timezone
    import producers as P
    now = datetime(2026, 11, 9, 10, 0, tzinfo=timezone.utc)
    out = []
    for ev in json.load(sys.stdin):
        sig = P.syslog_control_signal(dict(ev), "t1", now) or P.port_event_signal(dict(ev), "t1", now)
        out.append({
            "promotable": P.syslog_promotable(dict(ev)),
            "kind": sig.kind if sig else None,
            "severity": sig.severity.value if sig else None,
            "entity": sig.entity_id if sig else None,
            "link_cause": sig.attrs.get("link_cause") if sig else None,
            "rule_id": sig.attrs.get("rule_id") if sig else None,
        })
    json.dump(out, sys.stdout)
""")


def engine(docs: list[dict]) -> list[dict]:
    proc = subprocess.run(
        [sys.executable, "-c", _ENGINE_PROBE], input=json.dumps(docs),
        capture_output=True, text=True, check=False, timeout=120,
        env={"PYTHONPATH": str(CORRELATION), "PATH": "/usr/bin:/bin"})
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def opens_alone(answer: dict) -> bool:
    """The stage [5] singleton rule: `severity_open_floor` is `high`."""
    return answer["severity"] in ("high", "crit")


# ── every vendor's frame ─────────────────────────────────────────────────────────

VEDGE_ERR = (b"<187>1 2026-11-09T09:00:00.123Z vEdge-1 FTMD 3875 - - "
             b"%Viptela-vEdge-1-FTMD-3-ERRO-1000002: control connection went away")
VEDGE_CRIT = (b"<186>1 2026-11-09T09:00:00.123-06:00 vEdge-1 SYSMGR 913 - - "
              b"%Viptela-vEdge-1-SYSMGR-2-CRIT-200069: System cpu usage is above 90% (critically high)")
# A vEdge daemon line in the frame the lab's vEdges send: the program must survive the edge,
# because the pack's DNS row reads it (tracker 387; coordinator, 2026-11-10).
VEDGE_DNS = (b"<187>1 2026-11-09T09:00:00.123Z vEdge-1 VTRACKER 1234 - - "
             b"dnsclient_ares_callback[258]: DNS lookup failed for 0/vbond.example.net via none, "
             b"reason: Timeout while contacting DNS servers")
SSHD_KEX = (b"<35>1 2026-11-09T09:00:00.123Z vEdge-1 sshd 27761 - - "
            b"error: kex_exchange_identification: Connection closed by remote host")
CEDGE = (b"<189>25165: Nov  9 09:00:00.123: %DMI-5-AUTH_PASSED: R0/0: dmiauthd: "
         b"User svc-user authenticated successfully from 192.0.2.1:50000")
JUNOS_SD = (b'<165>1 2007-02-15T09:17:15.719Z router1 mgd 3046 UI_DBASE_LOGOUT_EVENT '
            b'[junos@2636.1.1.1.2.18 username="regress"] User \'regress\' exiting configuration mode')
JUNOS_STD = (b"<28>Apr  7 07:32:34 Branch1 rpd[2310]: RPD_BGP_NEIGHBOR_STATE_CHANGED: "
             b"BGP peer 10.1.1.1 (External AS 1111) changed state from Established to Idle")
ASA = (b"<166>:2018-06-27T12:17:46Z: %ASA-6-110002: Failed to locate egress interface")
ASA_PLAIN = (b"<166>2018-06-27T12:17:46Z asa : %ASA-6-110002: Failed to locate egress interface")
NXOS = (b"<190>sw01.pdx01: 2017 Jul 28 14:42:46 UTC: %AUTHPRIV-6-SYSTEM_MSG: "
        b"pam_unix(dcos_sshd:session): session opened for user luke by (uid=0) - dcos_sshd[12977]")
IOSXR = (b"<187>94307: gw2.acy1 LC/0/2/CPU0:Jul  7 20:16:14.834 : ifmgr[214]: "
         b"%PKT_INFRA-LINK-3-UPDOWN : Interface TenGigE0/2/0/4, changed state to Down")
EOS = (b"<149>Apr 16 11:04:17 edge01 Rib: %BGP-3-NOTIFICATION: received from neighbor "
       b"194.53.172.97 (AS 2611) 6/1 (Cease/maximum number of prefixes reached) 0 bytes")
SROS = (b"<188>Jan  2 18:43:23 10.221.38.108 TMNX: 17 Base "
        b"SYSTEM-WARNING-tmnxStateChange-2009 [subject]: Status of Card 1 changed")
SONIC = (b"<30>2026-11-09T09:00:00.123456+00:00 sonic-1 INFO bgp#bgpd[123]: neighbor 10.0.0.1 Down")
SONIC_ERR = (b"<27>2026-11-09T09:00:00.123456+00:00 sonic-1 ERR syncd#syncd: SAI_API_PORT failed")
# Tracker 387 wave 2. Comware: H3C SOHO System Log Messages (Comware V5) LINK_UPDOWN text
# in the log-host framing of H3C "Information center configuration" Table 7; the second is
# that table's own example, location field and year after the time included.
COMWARE = (b"<187>May 30 06:44:22 sw-core1 %%10IFNET/3/LINK_UPDOWN: Ethernet1/0/1 link status is DOWN.")
COMWARE_LOC = (b"<190>Nov 24 16:22:21 2016 Sysname %%10SHELL/5/SHELL_LOGIN: -DevIP=1.1.1.1; "
               b"VTY logged in from 192.168.1.26")
# The same table's CMCC example: one percent sign, and an unpadded day before the year.
COMWARE_CMCC = (b"<189>Oct 9 14:59:04 2016 Sysname %10SHELL/5/SHELL_LOGIN: VTY logged in from 192.168.1.21")
# Dell PowerSwitch N (DNOS 6): SC4S tests/test_dell_emc_networking.py (Apache-2.0).
DNOS6 = (b"<189>Nov 13 10:00:00 dn1 CMDLOGGER[emWeb]: cmd_logger_api.c(83) 29333 %% NOTE "
         b"CLI:10.1.3.211:administrator:User  logged in")
# The IOS XE boot banner (tracker 387, live on the lab's Catalyst 8000v 17.3.2, 2026-11-11):
# a sequence number and no time, so the legacy parser took the first word for the program
# (`Cisco`, `Technical`, `Copyright`, `Compiled`) and cut it off the message. Edge shape
# `sequence_number_without_time` frames them as the untagged IOS lines they are.
IOSXE_BANNER = [
    ((b"<189>65: Cisco IOS Software [Amsterdam], Virtual XE Software "
      b"(X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.3.2, RELEASE SOFTWARE (fc3)"),
     "ios_boot_version"),
    (b"<189>66: Technical Support: http://www.cisco.com/techsupport", "ios_boot_banner"),
    (b"<189>67: Copyright (c) 1986-2020 by Cisco Systems, Inc.", "ios_boot_banner"),
    (b"<189>68: Compiled Sat 31-Oct-20 13:16 by mcpre", "ios_boot_banner"),
]
FORTI = (b"<189>date=2026-11-09 time=09:00:00 devname=fw01 devid=FGT60E logid=0000000013 "
         b"type=traffic subtype=forward level=notice srcip=10.0.0.1 dstip=10.0.0.2 action=accept")

#: The published line of Versa Analytics. The page shows no PRI; <13> is what a sender without one gets.
VERSA = (b"<13>"
         b"2022-07-18T21:03:16+0000 alarmLog, applianceName=controller-2, tenantName=Tenant1, "
         b"alarmType=sdwan-datapath-down, alarmKey=controller-2|WAN2|branch-1|WAN1|fc_nc, "
         b"generateTime=1658178227, applianceId=1, vsnId=0, tenantId=2, "
         b"alarmCause=connectionEstablishmentError, alarmClearable=yes, alarmClass=cleared, "
         b"alarmKind=symptom, alarmEventType=communicationsAlarm, alarmSeverity=cleared, "
         b'alarmOwner=tenant, alarmSeqNo=1198, alarmText="Datapath from controller-2/WAN2 to '
         b'branch-1/WAN1 for fwdClass fc_nc is up ", alarmKeyExt=controller-2, serialNum=N/A')

#: A PAN-OS system line. The headers are the two published ones, with the host name and without it.
PANOS = (b'1,2026/11/09 09:00:00,007251000362138,SYSTEM,vpn,2817,2026/11/09 09:00:00,,tunnel-status-down,'
         b'tl_0101_007251000362133_0101,0,0,general,critical,"Tunnel tl_0101_007251000362133_0101 is down",'
         b"7286123782408765846,0x0,0,0,0,0,,branch-1,0,0,2026-11-09T09:00:00.363-07:00")

#: name, frame, the fields it must arrive with.
FRAMES = [
    ("vEdge err", VEDGE_ERR, {
        "frame_format": "rfc5424", "hostname": "vEdge-1", "appname": "FTMD", "procid": 3875,
        "severity": "err", "syslog_facility": "local7", "timestamp": "2026-11-09T09:00:00.123Z",
        "message": "%Viptela-vEdge-1-FTMD-3-ERRO-1000002: control connection went away",
        "parser_id": "cisco_sdwan.v1", "facility": "FTMD", "event_type": "ftmd_1000002",
        "tenant_id": "lab"}),
    ("vEdge crit, zone offset kept", VEDGE_CRIT, {
        "frame_format": "rfc5424", "hostname": "vEdge-1", "appname": "SYSMGR", "procid": 913,
        "severity": "crit", "syslog_facility": "local7", "timestamp": "2026-11-09T15:00:00.123Z",
        "normalized_severity": "critical", "parser_id": "cisco_sdwan.v1"}),
    ("vEdge daemon line keeps its program and parses", VEDGE_DNS, {
        "frame_format": "rfc5424", "hostname": "vEdge-1", "appname": "VTRACKER", "procid": 1234,
        "severity": "err",
        "message": "dnsclient_ares_callback[258]: DNS lookup failed for 0/vbond.example.net via "
                   "none, reason: Timeout while contacting DNS servers",
        "parser_id": "cisco_sdwan.v1", "parser_status": "parsed",
        "event_type": "dns_lookup_failed", "vendor": "cisco",
        "title": "DNS lookup failed for vbond.example.net via none on vEdge-1 (Timeout while contacting DNS servers)",
        "correlation_key": "dns:vEdge-1:vbond.example.net"}),
    ("vEdge sshd", SSHD_KEX, {
        "frame_format": "rfc5424", "hostname": "vEdge-1", "appname": "sshd", "procid": 27761,
        "severity": "err", "syslog_facility": "auth",
        "message": "error: kex_exchange_identification: Connection closed by remote host",
        "event_type": "ssh_banner_probe", "event_category": "management_audit"}),
    ("cEdge, no hostname and the mnemonic survives", CEDGE, {
        "frame_format": "rfc3164", "hostname": SENDER, "appname": "unknown",
        "severity": "notice", "syslog_facility": "local7",
        "message": "%DMI-5-AUTH_PASSED: R0/0: dmiauthd: User svc-user authenticated "
                   "successfully from 192.0.2.1:50000",
        "structured_data": '[meta sequenceId="25165"]',
        "vendor": "cisco", "parser_id": "cisco_mgmt_audit.v1", "event_type": "dmi_auth_passed"}),
    ("Junos structured data", JUNOS_SD, {
        "frame_format": "rfc5424", "hostname": "router1", "appname": "mgd", "procid": 3046,
        "msgid": "UI_DBASE_LOGOUT_EVENT", "severity": "notice", "syslog_facility": "local4",
        "timestamp": "2007-02-15T09:17:15.719Z",
        "message": "User 'regress' exiting configuration mode",
        "structured_data": '[junos@2636.1.1.1.2.18 username="regress"]',
        "event_type": "ui_dbase_logout_event", "vendor": "juniper", "tenant_id": "lab",
        # Tracker 387 wave 1: the Junos grammar reads the tag from MSGID.
        "parser_id": "junos.v1", "parser_status": "parsed", "facility": "UI",
        "summary": "User 'regress' exiting configuration mode"}),
    ("Junos standard", JUNOS_STD, {
        "frame_format": "rfc3164", "hostname": "Branch1", "appname": "rpd", "procid": 2310,
        "severity": "warning", "syslog_facility": "daemon",
        "message": "RPD_BGP_NEIGHBOR_STATE_CHANGED: BGP peer 10.1.1.1 (External AS 1111) "
                   "changed state from Established to Idle",
        "vendor": "juniper", "parser_id": "junos.v1", "parser_status": "parsed",
        "facility": "RPD", "event_type": "rpd_bgp_neighbor_state_changed"}),
    ("ASA EMBLEM", ASA, {
        "frame_format": "rfc3164", "hostname": SENDER, "appname": "unknown",
        "severity": "info", "syslog_facility": "local4", "timestamp": "2018-06-27T12:17:46Z",
        "message": "%ASA-6-110002: Failed to locate egress interface",
        "parser_id": "ios_style.v1", "facility": "ASA", "event_type": "110002"}),
    ("ASA with a device id", ASA_PLAIN, {
        "frame_format": "rfc3164", "hostname": "asa", "appname": "unknown", "severity": "info",
        "message": "%ASA-6-110002: Failed to locate egress interface", "parser_id": "ios_style.v1"}),
    ("NX-OS", NXOS, {
        "frame_format": "rfc3164", "hostname": "sw01.pdx01", "appname": "unknown",
        "severity": "info", "syslog_facility": "local7",
        "message": "%AUTHPRIV-6-SYSTEM_MSG: pam_unix(dcos_sshd:session): session opened for "
                   "user luke by (uid=0) - dcos_sshd[12977]",
        "parser_id": "ios_style.v1", "facility": "AUTHPRIV", "event_type": "system_msg"}),
    ("IOS-XR", IOSXR, {
        "frame_format": "rfc3164", "hostname": "gw2.acy1", "appname": "ifmgr", "procid": 214,
        "severity": "err", "syslog_facility": "local7",
        "message": "%PKT_INFRA-LINK-3-UPDOWN : Interface TenGigE0/2/0/4, changed state to Down",
        # Tracker 387 wave 1: the four-part grammar (vendor-packs/cisco_ios.yaml).
        "parser_id": "cisco_iosxr.v1", "parser_status": "parsed", "vendor": "cisco",
        "facility": "PKT_INFRA-LINK", "event_type": "updown", "normalized_severity": "error"}),
    ("EOS", EOS, {
        "frame_format": "rfc3164", "hostname": "edge01", "appname": "Rib", "severity": "notice",
        "syslog_facility": "local2",
        "message": "%BGP-3-NOTIFICATION: received from neighbor 194.53.172.97 (AS 2611) 6/1 "
                   "(Cease/maximum number of prefixes reached) 0 bytes",
        "normalized_severity": "error", "parser_id": "ios_style.v1", "facility": "BGP",
        "event_type": "notification"}),
    ("SR OS", SROS, {
        "frame_format": "rfc3164", "hostname": "10.221.38.108", "appname": "TMNX",
        "severity": "warning", "syslog_facility": "local7",
        "message": "17 Base SYSTEM-WARNING-tmnxStateChange-2009 [subject]: Status of Card 1 changed",
        # Tracker 387 wave 1 (vendor-packs/nokia_sros.yaml).
        "parser_id": "nokia_sros.v1", "parser_status": "parsed", "vendor": "nokia",
        "facility": "SYSTEM", "event_type": "system_2009", "severity_native_text": "WARNING",
        "summary": "Status of Card 1 changed"}),
    ("SONiC, the severity word is not the program", SONIC, {
        "frame_format": "rfc3164", "hostname": "sonic-1", "appname": "bgp#bgpd", "procid": 123,
        "severity": "info", "syslog_facility": "daemon", "timestamp": "2026-11-09T09:00:00.123Z",
        "message": "neighbor 10.0.0.1 Down"}),
    ("SONiC err, no pid", SONIC_ERR, {
        "frame_format": "rfc3164", "hostname": "sonic-1", "appname": "syncd#syncd",
        "severity": "err", "message": "SAI_API_PORT failed"}),
    # The module/level/mnemonic tag is not a program: core.conf puts it back in the message.
    ("Comware, the tag is not the program", COMWARE, {
        "frame_format": "rfc3164", "hostname": "sw-core1", "appname": "unknown",
        "severity": "err", "syslog_facility": "local7",
        "message": "%%10IFNET/3/LINK_UPDOWN: Ethernet1/0/1 link status is DOWN.",
        "parser_id": "hpe_comware.v1", "parser_status": "parsed", "vendor": "hp",
        "facility": "IFNET", "event_type": "link_updown", "severity_native_code": "3"}),
    ("Comware with the location field and a year", COMWARE_LOC, {
        "frame_format": "rfc3164", "hostname": "Sysname", "appname": "unknown",
        "severity": "info",
        "message": "%%10SHELL/5/SHELL_LOGIN: -DevIP=1.1.1.1; VTY logged in from 192.168.1.26",
        "parser_id": "hpe_comware.v1", "parser_status": "parsed", "event_type": "shell_login",
        "audit_user": "VTY", "audit_source": "192.168.1.26", "event_category": "management_audit"}),
    ("Comware CMCC, an unpadded day and a year keep the hostname", COMWARE_CMCC, {
        "frame_format": "rfc3164", "hostname": "Sysname", "appname": "unknown",
        "severity": "notice",
        "message": "%10SHELL/5/SHELL_LOGIN: VTY logged in from 192.168.1.21",
        "parser_id": "hpe_comware.v1", "parser_status": "parsed", "event_type": "shell_login"}),
    ("DNOS 6, the component is the program", DNOS6, {
        "frame_format": "rfc3164", "hostname": "dn1", "appname": "CMDLOGGER", "procid": "emWeb",
        "severity": "notice",
        "message": "cmd_logger_api.c(83) 29333 %% NOTE CLI:10.1.3.211:administrator:User  logged in",
        "parser_id": "dell_dnos6.v1", "parser_status": "parsed", "vendor": "dell",
        "event_type": "cli_logged_in", "audit_user": "administrator"}),
    # Our own senders. The cloud lane's filter (`cloud=<provider> {`) reads the message.
    ("a cloud lane line", b'<134>1 2026-11-09T09:00:00Z fw1 cloudd - - - cloud=aws {"event":"x"}', {
        "frame_format": "rfc5424", "hostname": "fw1", "appname": "cloudd",
        "message": 'cloud=aws {"event":"x"}'}),
    ("FortiGate key-value, no header", FORTI, {
        "frame_format": "no_header", "hostname": SENDER, "appname": "traffic/forward",
        "severity": "notice", "syslog_facility": "local7", "vendor": "fortinet",
        "message": "date=2026-11-09 time=09:00:00 devname=fw01 devid=FGT60E logid=0000000013 "
                   "type=traffic subtype=forward level=notice srcip=10.0.0.1 dstip=10.0.0.2 "
                   "action=accept"}),
    ("Versa Analytics, a time and no host", VERSA, {
        "frame_format": "no_header", "hostname": SENDER, "vendor": "versa",
        "message": VERSA[4:].decode(), "parser_id": "versa_vos.v1", "parser_status": "parsed",
        "event_type": "versa_path_up"}),
    ("PAN-OS after a host", b"<14>Nov  9 09:00:00 branch-1 " + PANOS, {
        "frame_format": "rfc3164", "hostname": "branch-1", "appname": "unknown", "vendor": "paloalto",
        "message": PANOS.decode(), "parser_id": "panos_system.v1", "parser_status": "parsed",
        "event_type": "panos_tunnel_down"}),
    ("PAN-OS without a host", b"<14>Nov  9 09:00:00 " + PANOS, {
        "frame_format": "rfc3164", "hostname": SENDER, "appname": "unknown", "vendor": "paloalto",
        "message": PANOS.decode(), "parser_id": "panos_system.v1", "parser_status": "parsed",
        "event_type": "panos_tunnel_down"}),
] + [
    (f"IOS XE boot banner line {seq}", frame, {
        "frame_format": "rfc3164", "hostname": SENDER, "appname": "unknown",
        "severity": "notice", "syslog_facility": "local7",
        "message": frame.decode().split(": ", 1)[1],
        "structured_data": f'[meta sequenceId="{seq}"]',
        "vendor": "cisco", "parser_id": "cisco_iosxe.v1", "parser_status": "parsed",
        "event_type": event_type, "event_category": "system_lifecycle"})
    for seq, (frame, event_type) in enumerate(IOSXE_BANNER, start=65)
]


@pytest.mark.parametrize("name,frame,want", FRAMES, ids=[f[0] for f in FRAMES])
def test_a_wire_frame_arrives_with_these_values(edge: H.Edge, name: str, frame: bytes, want: dict) -> None:
    doc = edge.send(frame)
    for key, value in want.items():
        expected = edge.sender_ip if value == SENDER else value
        assert doc.get(key) == expected, f"{name}: {key}={doc.get(key)!r}, wanted {expected!r}\n{doc}"
    # What every frame owes, whatever its vendor.
    assert doc["source_ip"] == edge.sender_ip, doc
    assert doc["message_original"] == frame.decode(), doc
    assert "frame_problem" not in doc, doc
    assert not doc["message"].startswith("﻿"), "the BOM is framing, not message text"


# ── what the engine makes of them ────────────────────────────────────────────────

#: frame, kind, severity. `None` is "no signal": the line stays a searchable log.
ENGINE_CASES = [
    ("vEdge crit opens through its typed row", VEDGE_CRIT, "device_resource_anomaly", "crit"),
    ("the SSH banner probe emits nothing at err", SSHD_KEX, None, None),
    ("a vEdge err stays below the floor", VEDGE_ERR, "device_alarm", "warn"),
    ("a vEdge vBond DNS failure reaches its typed row", VEDGE_DNS, "device_alarm", "warn"),
    ("cEdge audit is not an alarm", CEDGE, None, None),
    ("EOS BGP notification types as it always did", EOS, "bgp_adjacency_change", "high"),
    # Tracker 387 wave 1: XR's standard fields read like IOS, so the IOS link row types it.
    ("IOS-XR link fault opens as the IOS one does", IOSXR, "link_state_change", "high"),
    ("Junos BGP down is typed, below the floor (D3)", JUNOS_STD, "bgp_adjacency_change", "warn"),
    ("SONiC err is kept below the floor", SONIC_ERR, "device_alarm", "warn"),
    ("SONiC info is a log", SONIC, None, None),
    ("SR OS warning is kept below the floor", SROS, "device_alarm", "warn"),
    # Tracker 387 wave 2: Comware's IFNET fields read like IOS, so the IOS link row types it.
    ("Comware V5 link down opens as the IOS one does", COMWARE, "link_state_change", "high"),
    ("a Comware login is not an alarm", COMWARE_LOC, None, None),
    ("a DNOS 6 login is not an alarm", DNOS6, None, None),
    ("ASA info is a log", ASA, None, None),
    ("FortiGate notice is a log", FORTI, None, None),
    ("the IOS XE boot banner is a log", IOSXE_BANNER[0][0], None, None),
]


@pytest.mark.parametrize("name,frame,kind,severity", ENGINE_CASES, ids=[c[0] for c in ENGINE_CASES])
def test_the_engine_reads_the_framed_line(edge: H.Edge, name: str, frame: bytes, kind: str | None,
                                          severity: str | None) -> None:
    got = engine([edge.send(frame)])[0]
    assert (got["kind"], got["severity"]) == (kind, severity), got


def test_a_vedge_dns_failure_is_answered_by_its_own_row_not_the_net(edge: H.Edge) -> None:
    """The generic net would also say device_alarm/warn at err, so the rule id is the fact."""
    got = engine([edge.send(VEDGE_DNS)])[0]
    assert got["rule_id"] == "syslog.sdwan.dns.failed", got


def test_a_tag_carried_only_in_msgid_reaches_the_field_the_rules_read(edge: H.Edge) -> None:
    """Junos structured data carries the tag in MSGID and nowhere else."""
    doc = edge.send(b'<189>1 2026-11-09T09:00:00.000Z router1 mgd 3046 UI_COMMIT '
                    b'[junos@2636.1.1.1.2.18 username="regress"] '
                    b"User 'regress' requested 'commit' operation")
    # The rule that reads it is a shadow row today (events.yaml, syslog.config.change),
    # so the event_type is the fact to pin: its guard reads this field or the message.
    assert doc["event_type"] == "ui_commit"
    assert "UI_COMMIT" not in doc["message"]


def test_the_prefilter_keeps_rejecting_what_it_rejected(edge: H.Edge) -> None:
    """`local` is a screen literal. If the PRI facility stayed in .facility, every line
    from a fleet on local7, Cisco's default, would pass the screen."""
    doc = edge.send(b"<190>Nov  9 09:00:01 r1 ntpd[1]: an ordinary informational line")
    assert doc["syslog_facility"] == "local7"
    assert "facility" not in doc, doc
    got = engine([doc])[0]
    assert got["promotable"] is False, got
    assert got["kind"] is None
    assert "cx_admission" not in doc, "the generated screen must agree with the engine's"


def test_the_other_pri_facility_words_would_not_widen_the_screen() -> None:
    """The engine's screen reads .facility, and of the PRI facility words only local* is
    a literal. Pinned so moving them out of .facility stays a fix for a known cause."""
    words = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
             "authpriv", "ftp", "ntp", "security", "console", "solaris-cron"]
    docs = [{"hostname": "r1", "appname": "x", "severity": "info", "message": "m", "facility": w,
             "timestamp": "2026-11-09T10:00:00Z"} for w in words]
    assert [a["promotable"] for a in engine(docs)] == [False] * len(words)


# ── link state, in both directions (tracker 385, stage [5]) ─────────────────────
#
# Stage [5] opens on peak severity, and `_admin_change_only` (#155) filters on the same
# floor, so what moves a link line's severity moves what can open an object.

LINK_UP = "Interface GigabitEthernet1, changed state to up"
LINK_DOWN = "Interface GigabitEthernet1, changed state to down"
PROTO_DOWN = "Line protocol on Interface GigabitEthernet1, changed state to down"
ADMIN_DOWN = "Interface GigabitEthernet1, changed state to administratively down"
LINK_FRAMES = [
    # A real link fault: must open, as it did where the line was readable.
    ("fault, IOS no hostname", f"<187>25166: Nov  9 09:00:01.123: %LINK-3-UPDOWN: {LINK_DOWN}", "high"),
    ("fault, IOS zone word", f"<187>25166: Nov  9 09:00:01.123 UTC: %LINK-3-UPDOWN: {LINK_DOWN}", "high"),
    ("fault, IOS hostname", f"<187>Nov  9 09:00:01 r1 %LINK-3-UPDOWN: {LINK_DOWN}", "high"),
    ("fault, IOS logging origin-id", f"<187>34: r1: *Nov  9 09:00:01.123: %LINK-3-UPDOWN: {LINK_DOWN}", "high"),
    ("fault, tagged", f"<187>Nov  9 09:00:01 edge01 Ebra: %LINK-3-UPDOWN: {LINK_DOWN}", "high"),
    # EOS logs only the protocol line, so that line is the fault.
    ("fault, protocol line, EOS", f"<149>Nov  9 09:00:01 edge01 Ebra: %LINEPROTO-5-UPDOWN: {PROTO_DOWN}", "high"),
    # On IOS the same line follows both a fault and a shutdown, so alone it cannot open.
    ("protocol line, IOS no hostname", f"<189>25167: Nov  9 09:00:02.123: %LINEPROTO-5-UPDOWN: {PROTO_DOWN}", "warn"),
    ("protocol line, IOS hostname", f"<189>Nov  9 09:00:02 r1 %LINEPROTO-5-UPDOWN: {PROTO_DOWN}", "warn"),
    # Recovery: never opens.
    # Tracker 380: a recovery is the clear `link_state_change_clear`, at info.
    ("recovery, IOS no hostname", f"<189>25168: Nov  9 09:00:03.123: %LINK-3-UPDOWN: {LINK_UP}", "info"),
    # An operator's shutdown: the line that says so must not open. Since tracker 388 it is
    # evidence, below the floor and carrying link_cause=admin (the change half 385 acts on).
    ("admin, IOS no hostname", f"<189>25169: Nov  9 09:00:03.123: %LINK-5-CHANGED: {ADMIN_DOWN}", "warn"),
    ("admin, IOS hostname", f"<189>Nov  9 09:00:03 r1 %LINK-5-CHANGED: {ADMIN_DOWN}", "warn"),
    ("admin, IOS-XR", ("<189>94308: gw2.acy1 LC/0/2/CPU0:Jul  7 20:16:14.834 : ifmgr[214]: "
                       "%PKT_INFRA-LINK-5-CHANGED : Interface TenGigE0/2/0/4, changed state to Administratively Down"), "warn"),
    ("admin, NX-OS", ("<189>sw01.pdx01: 2017 Jul 28 14:42:46 UTC: %ETHPORT-5-IF_DOWN_ADMIN_DOWN: "
                      "Interface Ethernet1/1 is down (Administratively down)"), "warn"),
]


@pytest.mark.parametrize("name,line,severity", LINK_FRAMES, ids=[f[0] for f in LINK_FRAMES])
def test_a_link_line_opens_exactly_what_it_should(edge: H.Edge, name: str, line: str, severity: str | None) -> None:
    got = engine([edge.send(line.encode())])[0]
    assert got["severity"] == severity, f"{name}: {got}"
    if severity is not None:
        # Tracker 380: a recovery is the clear; a fault or a change is the fault kind.
        want = "link_state_change_clear" if name.startswith("recovery") else "link_state_change"
        assert got["kind"] == want, got
    # Tracker 388: the cause is stated only by a line that says administratively down.
    assert (got["link_cause"] == "admin") == name.startswith("admin"), got


def test_a_junos_admin_link_down_cannot_open_an_object(edge: H.Edge) -> None:
    doc = edge.send(b"<28>Nov  9 09:00:01 r1 mib2d[1]: SNMP_TRAP_LINK_DOWN: ifIndex 1, "
                    b"ifAdminStatus down(2), ifOperStatus down(2), ifName ge-0/0/0")
    got = engine([doc])[0]
    # Tracker 388: typed, and the line's own ifAdminStatus says it was a shutdown.
    assert (got["kind"], got["severity"], got["link_cause"]) == ("link_state_change", "warn", "admin"), got
    assert not opens_alone(got)


# The edge-to-stage-[5] cases (an IOS fault opens one object, an IOS shutdown opens
# none, an EOS fault still opens, a device five hours behind still correlates) live in
# src/correlation/test_syslog_edge_stage5_387.py: stage [5] imports pydantic, which
# this suite's CI job does not install. They drive the same edge harness.


@pytest.mark.parametrize("pri", range(8))
def test_true_pri_cannot_move_a_typed_link_rows_severity(pri: int) -> None:
    """The rows state severity by link STATE (`by_state: {down: high}`). Whatever PRI a
    device sends, a down line is high and an up line is warn: PRI cannot widen or narrow
    what stage [5] opens on these rows, nor what #155's filter sees as opening."""
    word = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"][pri]
    base = {"hostname": "r1", "severity": word, "timestamp": "2026-11-09T10:00:00Z",
            "facility": "LINK", "event_type": "updown", "appname": "unknown"}
    down, up = engine([
        {**base, "message": f"%LINK-3-UPDOWN: {LINK_DOWN}"},
        {**base, "message": f"%LINK-3-UPDOWN: {LINK_UP}"},
    ])
    assert (down["kind"], down["severity"]) == ("link_state_change", "high")
    # Tracker 380: the up is the recovery clear at info, whatever the PRI.
    assert (up["kind"], up["severity"]) == ("link_state_change_clear", "info")


# ── time: a zone-less claim cannot prove an instant (log-time standard R2, R4, R5) ──
#
# Every shape's frame states a time relative to NOW, so these hold on any day.

def _bsd(at: datetime) -> str:
    return f"{at.strftime('%b')} {at.day:2d} {at.strftime('%H:%M:%S')}"


def _iso(at: datetime, zone: str = "Z") -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03d}" + zone


#: Vendor shapes with no zone the parser can read. A zone WORD is dropped, so it counts.
ZONELESS = [
    ("IOS no hostname", "<187>25166: {bsd}.123: %LINK-3-UPDOWN: Interface Gi1, changed state to down"),
    ("IOS zone word", "<187>25166: {bsd}.123 PST: %LINK-3-UPDOWN: Interface Gi1, changed state to down"),
    ("IOS hostname", "<187>{bsd} r5 %LINK-3-UPDOWN: Interface Gi1, changed state to down"),
    ("IOS origin-id", "<187>34: r5: *{bsd}.123: %LINK-3-UPDOWN: Interface Gi1, changed state to down"),
    ("NX-OS", "<190>sw01: {year} {bsd} UTC: %AUTHPRIV-6-SYSTEM_MSG: session opened"),
    ("IOS-XR", "<187>94307: gw2 LC/0/2/CPU0:{bsd}.834 : ifmgr[214]: %PKT_INFRA-LINK-3-UPDOWN : Interface Te0/2/0/4, changed state to Down"),
    ("EOS", "<149>{bsd} edge01 Rib: %BGP-3-NOTIFICATION: received from neighbor 192.0.2.1"),
    ("Junos standard", "<28>{bsd} Branch1 rpd[2310]: RPD_BGP_NEIGHBOR_STATE_CHANGED: BGP peer 192.0.2.1 down"),
    ("SR OS", "<188>{bsd} 10.221.38.108 TMNX: 17 Base SYSTEM-WARNING-tmnxStateChange-2009 [subject]: changed"),
]
#: Vendor shapes that state an instant.
ZONED = [
    ("vEdge RFC 5424", "<187>1 {iso} vEdge-1 FTMD 3875 - - a line"),
    ("Junos structured data", '<165>1 {iso} router1 mgd 3046 UI_X [junos@2636.1.1 u="x"] a line'),
    ("ASA EMBLEM", "<166>:{iso}: %ASA-6-110002: a line"),
    ("ASA with a device id", "<166>{iso} asa : %ASA-6-110002: a line"),
    ("SONiC", "<30>{iso} sonic-1 INFO bgp#bgpd[123]: a line"),
]
FIVE_HOURS = timedelta(hours=5)


def _frame(template: str, at: datetime) -> bytes:
    return template.format(bsd=_bsd(at), year=at.year, iso=_iso(at)).encode()


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@pytest.mark.parametrize("name,template", ZONELESS, ids=[z[0] for z in ZONELESS])
def test_a_zoneless_device_five_hours_behind_is_read_at_receive_time(edge: H.Edge, name: str, template: str) -> None:
    now = datetime.now(timezone.utc)
    claimed = now - FIVE_HOURS
    doc = edge.send(_frame(template, claimed))
    assert doc["ts_source"] == "edge_receive", doc
    assert abs((_ts(doc["timestamp"]) - now).total_seconds()) < RECORD_TOLERANCE_S, doc
    assert doc["timestamp"] == doc["ingested_at"], doc
    assert abs((_ts(doc["device_timestamp"]) - claimed).total_seconds()) < 2, doc
    assert -FIVE_HOURS.total_seconds() - RECORD_TOLERANCE_S < doc["clock_skew_s"] < -FIVE_HOURS.total_seconds() + RECORD_TOLERANCE_S, doc
    assert doc["message_original"] == _frame(template, claimed).decode(), "the claim stays on the record"


@pytest.mark.parametrize("name,template", ZONELESS, ids=[z[0] for z in ZONELESS])
def test_a_zoneless_device_within_the_skew_keeps_its_true_time(edge: H.Edge, name: str, template: str) -> None:
    claimed = datetime.now(timezone.utc) - timedelta(seconds=60)
    doc = edge.send(_frame(template, claimed))
    assert "ts_source" not in doc and "device_timestamp" not in doc and "clock_skew_s" not in doc, doc
    assert abs((_ts(doc["timestamp"]) - claimed).total_seconds()) < 2, doc
    assert abs((_ts(doc["ingested_at"]) - datetime.now(timezone.utc)).total_seconds()) < RECORD_TOLERANCE_S, doc


@pytest.mark.parametrize("name,template", ZONED, ids=[z[0] for z in ZONED])
def test_a_frame_that_states_its_zone_keeps_its_time_and_is_flagged(edge: H.Edge, name: str, template: str) -> None:
    """It may truly be old, and re-stamping would fabricate freshness (buffer_signal says
    the same). Five hours off it is flagged, and buffer_signal counts it past the window."""
    claimed = datetime.now(timezone.utc) - FIVE_HOURS
    doc = edge.send(_frame(template, claimed))
    assert "ts_source" not in doc and "device_timestamp" not in doc, doc
    assert abs((_ts(doc["timestamp"]) - claimed).total_seconds()) < 2, doc
    assert -FIVE_HOURS.total_seconds() - RECORD_TOLERANCE_S < doc["clock_skew_s"] < -FIVE_HOURS.total_seconds() + RECORD_TOLERANCE_S, doc


def test_a_zoneless_device_ahead_is_read_at_receive_time_too(edge: H.Edge) -> None:
    claimed = datetime.now(timezone.utc) + FIVE_HOURS
    doc = edge.send(_frame(ZONELESS[2][1], claimed))
    assert doc["ts_source"] == "edge_receive", doc
    assert abs((_ts(doc["timestamp"]) - datetime.now(timezone.utc)).total_seconds()) < RECORD_TOLERANCE_S, doc


def test_a_banner_line_has_no_time_and_is_read_at_receive_time_unflagged(edge: H.Edge) -> None:
    """No time in the frame: nothing to believe or distrust, so no skew stamp, and the
    record's minute is the one key every line of that boot carries."""
    doc = edge.send(IOSXE_BANNER[0][0])
    assert "ts_source" not in doc and "clock_skew_s" not in doc, doc
    assert abs((_ts(doc["timestamp"]) - datetime.now(timezone.utc)).total_seconds()) < RECORD_TOLERANCE_S, doc
    assert re.fullmatch(rf"boot:{re.escape(edge.sender_ip)}:\d{{4}}-\d\d-\d\dT\d\d:\d\d",
                        doc["correlation_key"]), doc
    assert doc["title"] == (f"{edge.sender_ip} booted Cisco IOS XE 17.3.2 (Amsterdam), "
                            "image X86_64_LINUX_IOSD-UNIVERSALK9-M"), doc


#: A sequence number with no time that already read correctly: the banner's shape must
#: leave each as it was. name, frame, the fields it must keep.
SEQUENCE_NO_TIME_UNCHANGED = [
    ("a mnemonic, which r_mnemonic_is_not_a_program puts back",
     b"<189>69: %SYS-5-RESTART: System restarted --",
     {"appname": "unknown", "message": "%SYS-5-RESTART: System restarted --",
      "structured_data": '[meta sequenceId="69"]', "parser_id": "ios_style.v1",
      "event_type": "restart"}),
    ("IOS logging origin-id, a host before the text",
     b"<189>70: r1: %SYS-5-CONFIG_I: Configured from console",
     {"message": "%SYS-5-CONFIG_I: Configured from console", "parser_id": "ios_style.v1",
      "event_type": "config_i", "structured_data": '[meta sequenceId="70"]'}),
    ("a process tag with a pid",
     b"<13>71: myprog[45]: a tagged line",
     {"appname": "myprog", "procid": 45, "message": "a tagged line"}),
]


@pytest.mark.parametrize("name,frame,want", SEQUENCE_NO_TIME_UNCHANGED,
                         ids=[c[0] for c in SEQUENCE_NO_TIME_UNCHANGED])
def test_a_sequence_number_frame_that_read_before_still_reads_the_same(
        edge: H.Edge, name: str, frame: bytes, want: dict) -> None:
    doc = edge.send(frame)
    for key, value in want.items():
        assert doc.get(key) == value, f"{name}: {key}={doc.get(key)!r}, wanted {value!r}\n{doc}"
    assert doc["frame_format"] == "rfc3164" and "frame_problem" not in doc, doc


# ── syslog-ng's own `-- MARK --` (tracker 387, 2026-11-11) ───────────────────────

def _conf_with_mark_freq(tmp: Path, where: str) -> Path:
    """The shipped conf.d with `mark-freq(1)` set BEFORE or AFTER the shipped options."""
    conf = tmp / "conf.d"
    shutil.copytree(SYSLOG_NG, conf)
    core = conf / "core.conf"
    text = core.read_text(encoding="utf-8")
    if where == "before":
        text = text.replace("options {\n", "options {\n    mark-freq(1);\n", 1)
    else:
        text = text.replace("    log-msg-size(32768);\n", "    log-msg-size(32768);\n    mark-freq(1);\n", 1)
    assert "mark-freq(1);" in text
    core.write_text(text, encoding="utf-8")
    for path in (tmp, conf):
        path.chmod(0o755)
    for f in conf.iterdir():
        f.chmod(0o644)
    return conf


@pytest.mark.parametrize("where,marks", [("before", False), ("after", True)],
                         ids=["the shipped mark-freq(0) wins", "control: a later mark-freq(1) marks"])
def test_the_edge_writes_no_mark_of_its_own(tmp_path: Path, where: str, marks: bool) -> None:
    """At syslog-ng's default the edge wrote `-- MARK --` into the relay every 20 idle
    minutes, under its container id: a record from a device that does not exist. The
    shipped options turn it off. The control proves the probe can see a mark at all."""
    if not _docker_available():
        pytest.skip(_SKIP)
    with H.running_edge(_conf_with_mark_freq(tmp_path, where), VECTOR_YAML,
                        registry=[("vEdge-1", "lab")]) as running:
        first = running.send(VEDGE_ERR)
        assert first["hostname"] == "vEdge-1"
        # Six idle seconds, then one snapshot: not `settle`, which waits for a quiet the
        # control (a mark every second) never gives.
        time.sleep(6)
        seen = [d for d in running._stdout_docs() if d.get("message") == "-- MARK --"]
    assert bool(seen) is marks, seen
    if marks:
        # What the edge used to store: its own container id as the host, no program.
        assert seen[0]["hostname"] != "vEdge-1" and seen[0]["appname"] == "unknown", seen[0]


def test_a_frame_with_no_time_is_not_flagged(edge: H.Edge) -> None:
    doc = edge.send(FORTI)
    assert "ts_source" not in doc and "clock_skew_s" not in doc, doc


def test_the_tolerance_is_one_number_in_both_executors() -> None:
    shipped = yaml.safe_load(VECTOR_YAML.read_text(encoding="utf-8"))["transforms"]
    assert 'abs(cx_skew) > 300' in shipped["syslog_sender"]["source"]
    assert 'abs(skew_s) > 300' in shipped["syslog_normalized"]["source"]
    producers = (CORRELATION / "producers.py").read_text(encoding="utf-8")
    assert "SYSLOG_CLOCK_SKEW_TOLERANCE_S = 300.0" in producers


# ── the generic net: real PRI, no pack (owner D3) ────────────────────────────────

GENERIC_LADDER = [("emerg", "crit"), ("alert", "crit"), ("crit", "crit"), ("err", "warn"),
                  ("warning", "warn"), ("notice", None), ("info", None), ("debug", None)]


@pytest.mark.parametrize("word,severity", GENERIC_LADDER)
def test_the_generic_net_opens_only_on_a_critical_line(word: str, severity: str | None) -> None:
    got = engine([{"hostname": "r1", "appname": "otherd", "severity": word,
                   "message": "a line no rule and no pack knows", "timestamp": "2026-11-09T10:00:00Z"}])[0]
    assert got["severity"] == severity, got
    assert opens_alone(got) is (severity == "crit"), got


def test_an_err_mnemonic_at_the_start_of_a_tagged_line_is_read() -> None:
    """It used to reach the engine in the tag, by accident of the double parse. Lost,
    `Rib: %FOO-3-BAR` under a notice PRI would be nothing at all."""
    got = engine([{"hostname": "r1", "appname": "Rib", "severity": "notice",
                   "message": "%FOO-3-BAR: no rule knows this", "timestamp": "2026-11-09T10:00:00Z"}])[0]
    assert (got["kind"], got["severity"]) == ("device_alarm", "warn"), got


def test_a_mnemonic_later_in_the_line_sets_no_severity() -> None:
    """A sender writes its own message text; it cannot talk its way to critical."""
    got = engine([{"hostname": "r1", "appname": "otherd", "severity": "notice",
                   "message": "user typed %FOO-1-BAR into a field", "timestamp": "2026-11-09T10:00:00Z"}])[0]
    assert got["kind"] is None, got


# ── malformed and oversized frames: counted, and the lane lives ──────────────────

MALFORMED = [
    ("empty PRI, which the legacy parser reads as kern.emerg", b"<>nothing", "malformed_pri"),
    ("PRI out of range", b"<999>Nov  9 09:00:01 r1 app: out of range", "malformed_pri"),
    ("PRI 192, one past the last valid", b"<192>Nov  9 09:00:01 r1 app: one past", "malformed_pri"),
    ("PRI not a number", b"<abc>Nov  9 09:00:01 r1 app: bad pri", "malformed_pri"),
    ("RFC 5424 cut in the timestamp", b"<187>1 2026-11-09T09:00", "malformed_5424"),
    ("RFC 5424 with nothing after the version", b"<186>1 ", "malformed_5424"),
    ("RFC 5424 with a bad timestamp", b"<186>1 notatime vEdge-1 FTMD 3875 - - message", "malformed_5424"),
]


@pytest.mark.parametrize("name,frame,problem", MALFORMED, ids=[m[0] for m in MALFORMED])
def test_a_malformed_frame_is_kept_counted_and_harmless(edge: H.Edge, name: str, frame: bytes, problem: str) -> None:
    doc = edge.send(frame)
    assert doc["frame_problem"] == problem, doc
    assert doc["frame_format"] == problem, doc
    assert doc["severity"] == "notice", f"an unreadable frame states no severity: {doc}"
    assert doc["hostname"] == edge.sender_ip, doc
    assert doc["message_original"] == frame.decode(), doc
    assert doc["message"].strip() == frame.decode().strip(), "nothing of it is lost"
    got = engine([doc])[0]
    assert got["kind"] is None and not opens_alone(got), got
    # The next frame is on time: the lane did not stall.
    assert edge.send(VEDGE_ERR)["hostname"] == "vEdge-1"


def test_a_frame_with_no_pri_gets_the_default_and_is_counted(edge: H.Edge) -> None:
    doc = edge.send(b"just some text with no pri at all")
    assert doc["frame_problem"] == "no_pri", doc
    assert doc["severity"] == "notice" and doc["syslog_facility"] == "user", doc
    assert doc["message_original"] == "just some text with no pri at all", doc


def test_a_bad_byte_does_not_stall_the_lane(edge: H.Edge) -> None:
    """Vector's octet decoder treats one non-UTF-8 byte as a broken stream, and syslog-ng
    then waits time-reopen (60 s), with every device's syslog behind it. RECORD_TIMEOUT_S
    is well under that, so a stall fails here."""
    before = edge.vector_log().count("Failed framing bytes")
    doc = edge.send(b"<187>Nov  9 09:00:01 r1 app: bin\x00ary\xff\xfe\xc3\x28 end")
    assert doc["message"] == "bin\\x00ary\\xff\\xfe\\xc3( end", doc
    assert doc["severity"] == "err" and doc["hostname"] == "r1", doc
    assert doc["message_original"] == "<187>Nov  9 09:00:01 r1 app: bin\\x00ary\\xff\\xfe\\xc3( end", doc
    assert edge.send(VEDGE_ERR)["hostname"] == "vEdge-1"
    assert edge.vector_log().count("Failed framing bytes") == before


def test_valid_utf8_is_left_alone(edge: H.Edge) -> None:
    frame = "<189>Nov  9 09:00:01 r1 app: café 日本語 ok".encode()
    doc = edge.send(frame)
    assert doc["message"] == "café 日本語 ok", doc
    assert doc["message_original"] == frame.decode(), doc


def test_an_oversized_udp_datagram_is_trimmed_and_counted(edge: H.Edge) -> None:
    frame = b"<187>Nov  9 09:00:01 r1 app: " + b"x" * 40000
    doc = edge.send(frame)
    assert doc["frame_problem"] == "oversized", {k: v for k, v in doc.items() if k != "message_original"}
    assert len(doc["message_original"]) == LOG_MSG_SIZE
    assert doc["hostname"] == "r1" and doc["severity"] == "err"
    assert edge.settle() == [], "the rest of the datagram is not another frame"


def test_the_tail_of_an_oversized_tcp_line_is_counted_and_cannot_alarm(edge: H.Edge) -> None:
    """syslog-ng reads a long line in 32 KiB pieces. Each is bounded, stored and counted,
    and the pieces after the first have no header, so they state no severity."""
    frame = b"<186>Nov  9 09:00:01 r1 app: " + b"x" * (LOG_MSG_SIZE + 100) + b"\n"
    edge.send_raw(frame, "tcp")
    first, tail = edge.collect(2)
    assert first["frame_problem"] == "oversized", first["frame_format"]
    assert first["hostname"] == "r1"
    assert tail["frame_problem"] == "no_pri", tail
    assert tail["severity"] == "notice" and tail["hostname"] == edge.sender_ip, tail
    assert engine([tail])[0]["kind"] is None
    assert edge.settle() == []
    assert edge.send(VEDGE_ERR)["hostname"] == "vEdge-1"


def test_the_worst_case_relay_frame_fits_the_aggregator(edge: H.Edge) -> None:
    """Every byte of a maximal frame escaped, in the field escaped twice. Past
    syslog_in.max_length Vector drops the frame, and a device could silence itself."""
    pad = b'"' * (LOG_MSG_SIZE - 80)
    frame = b'<165>1 2026-11-09T09:00:00Z r9 app 1 ID [a@1 q="' + pad.replace(b'"', b'\\"')[:LOG_MSG_SIZE - 80] + b'"] m'
    doc = edge.send(frame[:LOG_MSG_SIZE])
    assert doc["source_ip"] == edge.sender_ip
    assert edge.send(VEDGE_ERR)["hostname"] == "vEdge-1"


def test_the_bound_is_stated_in_step_at_both_ends() -> None:
    core = (SYSLOG_NG / "core.conf").read_text(encoding="utf-8")
    assert f"log-msg-size({LOG_MSG_SIZE});" in core
    shipped = yaml.safe_load(VECTOR_YAML.read_text(encoding="utf-8"))
    assert shipped["sources"]["syslog_in"]["max_length"] >= 7 * LOG_MSG_SIZE
    assert f"strlen(cx_raw) >= {LOG_MSG_SIZE}" in shipped["transforms"]["syslog_sender"]["source"]


def test_the_router_counts_every_bad_frame() -> None:
    router = yaml.safe_load(ROUTER_YAML.read_text(encoding="utf-8"))
    t = router["transforms"]
    assert t["syslog_bad_frame_events"]["inputs"] == ["syslog_tagged"]
    assert t["syslog_bad_frame_events"]["condition"] == "exists(.frame_problem)"
    metric = t["syslog_bad_frame_metric"]["metrics"][0]
    assert metric["name"] == "netops_ingest_syslog_bad_frames"
    assert metric["tags"] == {"reason": "{{ frame_problem }}"}
    exporter = [s for s in router["sinks"].values() if s.get("type") == "prometheus_exporter"]
    assert any("syslog_bad_frame_metric" in s["inputs"] for s in exporter)


# ── structured data: a sender cannot write the event's fields (§3) ───────────────

def test_structured_data_cannot_land_on_a_field(edge: H.Edge) -> None:
    """Vector writes each SD element onto the top of the event. Forwarded as elements,
    `[hostname y="evil"]` would replace the hostname: it did, in the evaluation."""
    doc = edge.send(b'<165>1 2026-11-09T09:00:00Z r9 app 1 ID '
                    b'[tenant_id x="evil"][hostname y="evil"][origin ip="6.6.6.6" software="z"]'
                    b'[__key a="b"][frame_format f="rfc5424"][frame_problem p="q"] hello')
    assert doc["hostname"] == "r9", doc
    assert doc["tenant_id"] == "", doc
    assert doc["__key"] == "global", doc
    assert doc["frame_format"] == "rfc5424", doc
    assert "frame_problem" not in doc, doc
    assert doc["source_ip"] == edge.sender_ip, "the network fact wins over the claim"
    assert doc["origin"] == {"ip": edge.sender_ip}, doc
    assert doc["message"] == "hello"
    assert doc["structured_data"].startswith('[tenant_id x="evil"]'), "kept, as text"


def test_the_sender_structured_data_keeps_its_escapes_and_no_dotted_key_appears(edge: H.Edge) -> None:
    frame = b'<165>1 2026-11-09T09:00:00Z r9 app 1 ID [a@1.2.3 q="he said \\"x\\" \\] \\\\ end"] hello'
    doc = edge.send(frame)
    assert doc["structured_data"] == '[a@1.2.3 q="he said \\"x\\" \\] \\\\ end"]', doc
    assert doc["message_original"] == frame.decode(), doc

    def dotted(node: object) -> list[str]:
        if not isinstance(node, dict):
            return []
        out = [k for k in node if "." in k]
        for value in node.values():
            out += dotted(value)
        return out

    # The CLAUDE.md gotcha: OpenSearch reads a dotted key as an object path.
    assert dotted(doc) == [], doc


# ── framing the catalogue, and its own guards ────────────────────────────────────

def test_the_stop_gap_is_gone_and_a_genuine_line_is_left_alone(edge: H.Edge) -> None:
    doc = edge.send(b"<189>Nov  9 09:00:01 r1 app: 12 - - a genuine message")
    assert doc["message"] == "12 - - a genuine message", doc
    assert "procid" not in doc, doc
    packs = (CATALOG / "vendor-packs" / "standard.yaml").read_text(encoding="utf-8")
    assert "rfc5424_remnant" not in packs


def test_tcp_carries_several_frames_on_one_connection(edge: H.Edge) -> None:
    edge.send_raw(VEDGE_ERR + b"\n" + EOS + b"\n", "tcp")
    docs = edge.collect(2)
    assert {d["hostname"] for d in docs} == {"vEdge-1", "edge01"}, docs


def test_a_nil_hostname_falls_back_to_the_sender(edge: H.Edge) -> None:
    doc = edge.send(b"<187>1 2026-11-09T09:00:00Z - - - - - message")
    assert doc["hostname"] == edge.sender_ip, doc
    assert doc["appname"] == "unknown" and doc["message"] == "message", doc
    assert doc["frame_format"] == "rfc5424"


def _load_bake():
    sys.path.insert(0, str(CATALOG))
    import bake_rules
    return bake_rules


@pytest.mark.parametrize("row,why", [
    ({"id": "x", "match": "abc", "replace": "$1", "fidelity": "lab_validated"}, "anchored"),
    ({"id": "x", "match": "^<a'b", "replace": "$1", "fidelity": "lab_validated"}, "soundly"),
    ({"id": "x", "match": "^<a", "replace": "$1`x`", "fidelity": "lab_validated"}, "soundly"),
    ({"id": "x", "match": "^<(", "replace": "$1", "fidelity": "lab_validated"}, "compile"),
    ({"id": "x", "match": "^<a", "fidelity": "lab_validated"}, "exactly one"),
    ({"id": "x", "match": "^<a", "replace": "$1", "no_header": True, "fidelity": "lab_validated"}, "exactly one"),
    ({"id": "x", "match": "^<a", "replace": "$1", "fidelity": "doc_claimed"}, "source"),
    ({"id": "x", "match": "^<a", "replace": "$1", "fidelity": "lab_validated", "typo": 1}, "unknown"),
])
def test_a_bad_edge_shape_does_not_bake(row: dict, why: str) -> None:
    bake = _load_bake()
    with pytest.raises(bake.BakeError, match=why):
        bake.edge_shapes([{"pack": "p", "edge_shapes": [row]}])


def test_the_mechanism_names_no_vendor() -> None:
    """Vendors live in pack comments and `source`; the edge's own config names shapes."""
    core = (SYSLOG_NG / "core.conf").read_text(encoding="utf-8")
    start = core.index("# >>> BEGIN GENERATED-EDGE-SHAPES")
    end = core.index("# <<< END GENERATED-EDGE-SHAPES")
    shapes = core[start:end]
    words = re.compile(r"viptela|vedge|cedge|juniper|junos|nokia|arista|sonic|fortinet|fortigate", re.IGNORECASE)
    assert not words.findall(shapes), shapes


@pytest.mark.parametrize("variant", ["syslog-ng.conf", "syslog-ng-tls.conf"])
def test_both_variants_frame_the_same_way(variant: str) -> None:
    conf = (SYSLOG_NG / variant).read_text(encoding="utf-8")
    log = re.search(r"log\s*\{(.*?)\};", conf, re.DOTALL)
    assert log, variant
    steps = re.findall(r"(\w+)\((\w+)\);", log.group(1))
    assert steps == [("source", "s_network"), ("parser", "p_frame"), ("rewrite", "r_frame_facts"),
                     ("rewrite", "r_sender_address"), ("destination", "d_vector")], steps


# ── the mesh-TLS variant, end to end ─────────────────────────────────────────────

def _make_certs(dest: Path) -> None:
    def openssl(*args: str) -> None:
        proc = subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60, check=False)
        assert proc.returncode == 0, proc.stderr
    (dest / "svid").mkdir()
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(dest / "ca.key"),
            "-out", str(dest / "ca.pem"), "-subj", "/CN=test-ca", "-days", "2")
    for stem, cn in ((dest / "aggregator", "vector-aggregator"), (dest / "svid" / "syslog-ng", "syslog-ng")):
        ext = dest / f"{cn}.ext"
        ext.write_text(f"subjectAltName=DNS:{cn}\n", encoding="utf-8")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{stem}.key", "-out", f"{stem}.csr",
                "-subj", f"/CN={cn}")
        openssl("x509", "-req", "-in", f"{stem}.csr", "-CA", str(dest / "ca.pem"), "-CAkey", str(dest / "ca.key"),
                "-CAcreateserial", "-out", f"{stem}.crt", "-days", "2", "-extfile", str(ext))
    for path in dest.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    dest.chmod(0o755)


def test_the_tls_variant_frames_identically(tmp_path: Path) -> None:
    if not _docker_available():
        pytest.skip(_SKIP)
    if shutil.which("openssl") is None:
        pytest.skip("openssl is unavailable, so the TLS variant DID NOT RUN")
    _make_certs(tmp_path)
    with H.running_edge(SYSLOG_NG, VECTOR_YAML, variant="syslog-ng-tls.conf", tls_dir=tmp_path) as tls_edge:
        for name, frame, want in FRAMES:
            if name not in ("vEdge err", "cEdge, no hostname and the mnemonic survives", "Junos structured data"):
                continue
            doc = tls_edge.send(frame)
            for key, value in want.items():
                if key == "tenant_id":
                    continue  # this edge's registry is empty
                expected = tls_edge.sender_ip if value == SENDER else value
                assert doc.get(key) == expected, f"{name}: {key}={doc.get(key)!r}"
            assert doc["source_ip"] == tls_edge.sender_ip
