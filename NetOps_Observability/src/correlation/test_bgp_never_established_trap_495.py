# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Tracker 495, trap remainder: one never-established rule for every lane.

The metric lane (#439, bgp_session_admission) stopped scoring a BGP neighbour
that never came up. The trap lane still let its "down" through when the trap
could not state the transition: BGP4-MIB `bgpBackwardTransition` carries no
state, CISCO-BGP4-MIB `cbgpPeer2BackwardTransition` may carry only the new state
(fsm_to=1), and with no receiver class the transition class is "unknown", so the
rule's down stood. Lab: 86 such downs in 7 days (2026-11-23 → 11-29) on cEdge-81's
neighbour 192.168.200.34, whose state series never left idle/active.

Pinned here, end to end through main.handle_snmptrap:
  * the lab shapes (both families) are WITHHELD when the peer's state series has
    evidence and never showed established — counted as never_established, as
    traps_withheld, never as dropped, and no corr_signals row;
  * a real session (state 6 seen) going down is still a signal;
  * a peer with NO state evidence keeps the trap's down (fail-open);
  * a trap reporting the session UP marks the peer established for both lanes;
  * the trap's own evidence (fsm_from=6) beats the memory;
  * tenants never share the memory.
"""
from __future__ import annotations

import unittest

import main
import producers as P
from bgp_session_admission import BgpSessionAdmission
from test_trap_classify import HandleSnmptrapCountersTest, trap

STATE = "device_bgp_peer_state"
PEER = "192.168.200.34"
ENTITY = f"leaf1:{PEER}"
CBGP = "1.3.6.1.4.1.9.9.187.0."
PEER2 = "1.3.6.1.4.1.9.9.187.1.2.5.1."      # cbgpPeer2Entry


def backward_rfc(peer: str = PEER) -> dict:
    """BGP4-MIB bgpBackwardTransition: no prior or new state at all."""
    return trap(trap_oid="1.3.6.1.2.1.15.7.2", trap_name="bgpBackwardTransition",
                event_type="bgp_backward_transition",
                varbinds=[{"oid": f"1.3.6.1.2.1.15.3.1.7.{peer}", "value": peer}])


def established_rfc(peer: str = PEER) -> dict:
    """BGP4-MIB bgpEstablishedNotification."""
    return trap(trap_oid="1.3.6.1.2.1.15.7.1", trap_name="bgpEstablishedNotification",
                event_type="bgp_established",
                varbinds=[{"oid": f"1.3.6.1.2.1.15.3.1.7.{peer}", "value": peer}])


def cbgp_peer2(n: int, state: str, prev: str | None = None, peer: str = PEER) -> dict:
    """CISCO-BGP4-MIB cbgpPeer2* notification (n=6 backward, n=5 established)."""
    vbs = [{"oid": f"{PEER2}17.{peer}", "value": "0x0000"},
           {"oid": f"{PEER2}3.{peer}", "value": state}]
    if prev is not None:
        vbs.append({"oid": f"{PEER2}29.{peer}", "value": prev})
    return trap(trap_oid=f"{CBGP}{n}", trap_name="enterpriseSpecific",
                event_type="enterprise_specific", severity="notice", varbinds=vbs)


class TrapLaneNeverEstablishedTest(HandleSnmptrapCountersTest):
    def setUp(self) -> None:
        super().setUp()
        self._prev_adm = main.BGP_SESSION_ADMISSION
        main.BGP_SESSION_ADMISSION = BgpSessionAdmission(max_peers=64)
        self._prev_by_state = main.BGP_TRAP_WITHHELD_BY_PEER_STATE
        main.BGP_TRAP_WITHHELD_BY_PEER_STATE = 0
        self._prev_cls = dict(P.BGP_NOT_A_SESSION_FAILURE)
        # A fresh collapser: one transition reported twice must not hide a leg.
        self._prev_tt = main.TRAP_TRANSITIONS
        main.TRAP_TRANSITIONS = type(main.TRAP_TRANSITIONS)()
        self.addCleanup(self._restore_495)

    def _restore_495(self) -> None:
        main.BGP_SESSION_ADMISSION = self._prev_adm
        main.BGP_TRAP_WITHHELD_BY_PEER_STATE = self._prev_by_state
        P.BGP_NOT_A_SESSION_FAILURE.clear()
        P.BGP_NOT_A_SESSION_FAILURE.update(self._prev_cls)
        main.TRAP_TRANSITIONS = self._prev_tt

    def _state(self, value: float, entity: str = ENTITY, tenant: str = "global") -> None:
        main.BGP_SESSION_ADMISSION.admit(tenant, entity, STATE, value)

    async def _signals(self) -> list[dict]:
        await main.SIGNAL_BATCH.flush()
        return [r for r in self.rows if r["_table"] == "netops.corr_signals"]

    async def test_the_lab_shapes_are_withheld_for_a_never_established_peer(self) -> None:
        self._state(1.0)
        self._state(3.0)   # idle <-> active, never 6 (the lab neighbour)
        never_before = P.BGP_NOT_A_SESSION_FAILURE["never_established"]
        await main.handle_snmptrap(backward_rfc())
        await main.handle_snmptrap(cbgp_peer2(6, "1"))   # fsm_to=1 only
        self.assertEqual(await self._signals(), [])
        self.assertEqual((main.TRAPS_WITHHELD, main.TRAPS_NORMALIZED, main.TRAPS_DROPPED,
                          main.TRAPS_UNCLASSIFIED), (2, 0, 0, 0))
        self.assertEqual(main.BGP_TRAP_WITHHELD_BY_PEER_STATE, 2)
        self.assertEqual(P.BGP_NOT_A_SESSION_FAILURE["never_established"], never_before + 2)

    async def test_a_real_session_going_down_is_still_a_signal(self) -> None:
        self._state(6.0)   # established
        self._state(1.0)   # and now idle: the session failure the rule counts
        await main.handle_snmptrap(backward_rfc())
        sigs = await self._signals()
        self.assertEqual(len(sigs), 1)
        self.assertEqual(sigs[0]["entity_id"], ENTITY)
        self.assertEqual(main.TRAPS_NORMALIZED, 1)
        self.assertEqual(main.BGP_TRAP_WITHHELD_BY_PEER_STATE, 0)

    async def test_no_state_evidence_keeps_the_down(self) -> None:
        # A source that polls no BGP state: "unknown" never fails closed.
        await main.handle_snmptrap(backward_rfc())
        self.assertEqual(len(await self._signals()), 1)
        self.assertEqual(main.BGP_TRAP_WITHHELD_BY_PEER_STATE, 0)

    async def test_an_up_report_marks_the_peer_established_for_both_lanes(self) -> None:
        self._state(3.0)
        await main.handle_snmptrap(established_rfc())   # the session came up
        self.assertTrue(main.BGP_SESSION_ADMISSION.admit("global", ENTITY, "device_bgp_peer_in_updates", 1.0))
        await main.handle_snmptrap(backward_rfc())        # ...and went down: real
        sigs = await self._signals()
        self.assertEqual([s["kind"] for s in sigs].count("bgp_adjacency_change"), 1)
        self.assertEqual(main.BGP_TRAP_WITHHELD_BY_PEER_STATE, 0)

    async def test_the_traps_own_evidence_beats_the_memory(self) -> None:
        self._state(3.0)   # memory: never established
        await main.handle_snmptrap(cbgp_peer2(6, "1", prev="6"))   # trap: FROM established
        self.assertEqual(len(await self._signals()), 1)
        self.assertEqual(main.BGP_TRAP_WITHHELD_BY_PEER_STATE, 0)

    async def test_tenants_never_share_the_memory(self) -> None:
        self._state(3.0, tenant="t_other")   # another tenant's same-named peer
        await main.handle_snmptrap(backward_rfc())   # leaf1 is a platform device (tenant "global")
        self.assertEqual(len(await self._signals()), 1)

    async def test_the_counter_is_exposed(self) -> None:
        self._state(3.0)
        await main.handle_snmptrap(backward_rfc())
        self.assertEqual(main._health_payload()["ingest"]["traps_withheld_by_peer_state"], 1)
        body = (await main.metrics_exposition()).body.decode()
        self.assertIn("corr_trap_bgp_withheld_by_peer_state_total 1", body)


class AdmissionCrossLaneTest(unittest.TestCase):
    def test_never_established_needs_state_evidence(self) -> None:
        a = BgpSessionAdmission(max_peers=8)
        self.assertFalse(a.never_established("t", "d:p"))   # unknown peer
        a.admit("t", "d:p", STATE, 3.0)
        self.assertTrue(a.never_established("t", "d:p"))
        self.assertFalse(a.never_established("u", "d:p"))   # tenant-keyed
        a.admit("t", "d:p", STATE, 6.0)
        self.assertFalse(a.never_established("t", "d:p"))

    def test_observe_established_admits_and_is_bounded(self) -> None:
        a = BgpSessionAdmission(max_peers=2)
        a.admit("t", "d:p", STATE, 3.0)
        a.observe_established("t", "d:p")
        self.assertFalse(a.never_established("t", "d:p"))
        self.assertTrue(a.admit("t", "d:p", "device_bgp_peer_in_updates", 5.0))
        a.observe_established("t", "d:q")
        a.observe_established("t", "d:r")
        self.assertEqual(a.health()["peers"], 2)
        self.assertEqual(a.evicted, 1)

    def test_a_never_established_read_counts_nothing(self) -> None:
        a = BgpSessionAdmission(max_peers=8)
        a.admit("t", "d:p", STATE, 3.0)
        before = a.not_established
        a.never_established("t", "d:p")
        self.assertEqual(a.not_established, before)


if __name__ == "__main__":
    unittest.main()
