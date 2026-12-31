# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
"""Invented networks, and the case that each fault must open (`common_cause`).

The expected answers were written before the first run. They are not changed to fit the engine: a new
answer needs a reason from the network."""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field, replace
from datetime import timedelta

import pytest

import test_common_cause as t
from signals import EntityType, Signal

TEMPLATE = t.omp("10.0.0.1", "10.0.1.1")
SITES = [f"branch-{x}" for x in "abcdefgh"]
LEAVES = [f"leaf-{i}" for i in range(1, 9)]
STORES = [f"store-{i}" for i in range(1, 21)]
HUBS = ["dc-1-r1", "dc-1-r2"]


def event(device, kind, at, entity=None, names=(), entity_type=EntityType.DEVICE, **attrs):
    """One event as a parser writes it: it carries its own device and the names it is about, no others."""
    return replace(
        TEMPLATE, ts=t.NOW + timedelta(seconds=at), kind=kind, entity_type=entity_type, entity_id=entity or device,
        metric_name="", observer=replace(TEMPLATE.observer, observer_id=device), entity_tokens=(device, *names),
        native_id=f"{device}|{kind}|{at}|{sorted(attrs.items())}", attrs={"origin_device": device, **attrs})


def tunnels(pairs, color, at=0.0, step=0.2, by=None, kind="controller_bfd_down"):
    """Both ends report each tunnel, or only the devices in `by`."""
    return [event(end, kind, at + i * step, tunnel_id=t.tid(*pair, color), local_color=color)
            for i, pair in enumerate(pairs) for end in pair if by is None or end in by]


def session(kind, device, peer, at):
    return event(device, kind, at, entity=f"{device}:{peer}", names=(peer,), peer=peer)


def bgp(device, peer, at):
    return session("bgp_adjacency_change", device, peer, at)


def port(device, name, at):
    return event(device, "link_state_change", at, entity=f"{device}:{name}", entity_type=EntityType.INTERFACE)


def control(edge, controller, color, at):
    return event(edge, "controller_control_connection_loss", at, names=(controller,), peer=controller,
                 peer_type="vsmart", local_color=color)


def read(pairs, color, state="up"):
    return [{"fact": "tunnel", "tunnel": t.tid(*pair, color), "state": state} for pair in pairs]


def controlled(state, sites=SITES, controllers=("10.50.0.1", "10.50.0.2"), colors=("gold", "lte"), **more):
    return [{"fact": "controller session", "device": e, "controller": c, "transport": t, "state": state, **more}
            for e in sites for c in controllers for t in colors]


def ports(sites=SITES, down=(), at="2030-01-01T00:00:00Z"):
    """Two ports at every edge, as the edge reads them: `down` holds the pairs whose port is dead."""
    return [{"fact": "transport port", "device": e, "port": p, "transport": c, **({"state": "down"} if (e, c) in down else {"state": "up", "at": at})}
            for e in sites for p, c in (("ge0/0", "lte"), ("ge0/1", "gold"))]


def place(devices, site=None):
    return [{"fact": "place", "device": d, "site": site or d} for d in devices]


def mesh(sites):
    return list(itertools.combinations(sites, 2))


def touching(pairs, sites):
    return [p for p in pairs if set(p) & set(sites)]


def without(pairs, sites):
    return [p for p in pairs if not set(p) & set(sites)]


ALL = mesh(SITES)
AT_A = touching(ALL, SITES[:1])
TO_HUBS = [(site, hub) for site in SITES[:4] for hub in HUBS]


@dataclass(frozen=True)
class Case:
    name: str
    window: list[Signal]
    facts: list[dict] = field(default_factory=list)
    want: tuple[str, ...] | None = ()      # the titles of the cases that name a cause; None: nobody can know
    never: str = ""                        # a title that would be wrong
    sure: str = ""                         # "likely" or "suspected", where it matters


CASES = [
    # SD-WAN
    Case("three transports, one fails, two other faults beside it",
         tunnels(ALL, "lte") + [bgp("core-9", "192.0.2.50", 4), bgp("core-7", "192.0.2.60", 9)],
         read(ALL, "gold") + read(ALL, "metro-ethernet"), ("WAN transport lte is down",)),
    Case("a transport whose tunnels were all watched",
         tunnels(ALL, "private3"), read(ALL, "private3", "listed") + read(ALL, "biz-internet"),
         ("WAN transport private3 is down",), sure="likely"),
    Case("one transport fails at three of eight sites",
         tunnels(touching(ALL, SITES[:3]), "silver"), read(without(ALL, SITES[:3]), "silver") + read(ALL, "gold"),
         ("WAN connections are down: silver at branch-a, silver at branch-b and silver at branch-c",), sure="suspected"),
    Case("three of eight sites, and nothing tells which tunnels still work",
         tunnels(touching(ALL, SITES[:3]), "silver"), want=None, sure="suspected"),
    Case("only three of eight edges report", tunnels(ALL, "lte", by=SITES[:3]), want=None, sure="suspected"),
    Case("one circuit of one site fails",
         tunnels(AT_A, "lte"), read(without(ALL, SITES[:1]), "lte") + read(ALL, "gold"),
         ("WAN transport lte is down at branch-a",)),
    Case("one circuit of one site fails and its port stays up",
         tunnels(AT_A, "lte"), read(without(ALL, SITES[:1]), "lte") + read(ALL, "gold") + ports(), ("WAN transport lte is down at branch-a",)),
    Case("the port of one circuit of one site dies",
         tunnels(AT_A, "lte"), read(without(ALL, SITES[:1]), "lte") + read(ALL, "gold") + ports(down=[("branch-a", "lte")]),
         ("Port ge0/0 on branch-a is down",)),
    Case("one circuit of one site fails, and its port was last read before that",
         # The port is watched and a dead port reports itself, so its silence points to the circuit.
         tunnels(AT_A, "lte"), read(without(ALL, SITES[:1]), "lte") + read(ALL, "gold") + ports(at="2020-01-01T00:00:00Z"),
         ("WAN transport lte is down at branch-a",), sure="suspected"),
    Case("a transport fails and every port stays up", tunnels(ALL, "lte"), read(ALL, "gold") + ports(), ("WAN transport lte is down",)),
    Case("an edge restarts",
         tunnels(AT_A, "lte", by=SITES[1:]) + tunnels(AT_A, "gold", 1, by=SITES[1:]),
         read(without(ALL, SITES[:1]), "lte") + read(without(ALL, SITES[:1]), "gold"), ("branch-a is down or cut off",)),
    Case("a site with two edges loses its power",
         tunnels(TO_HUBS, "gold", by=SITES) + tunnels(TO_HUBS, "lte", 3, by=SITES),
         place(HUBS, "dc-1") + place(SITES[:4]) + read(mesh(SITES[:4]), "gold") + read(mesh(SITES[:4]), "lte"),
         ("Site dc-1 is down or cut off",)),
    Case("a controller fails and all tunnels work",
         [control(e, "10.50.0.1", c, i + 5 * (c == "lte")) for i, e in enumerate(SITES) for c in ("gold", "lte")],
         read(ALL, "gold") + read(ALL, "lte"), ("10.50.0.1 is down or cut off",)),
    Case("the certificate of a controller runs out: every edge refuses it",
         [control(e, "10.50.0.1", c, i + 5 * (c == "lte")) for i, e in enumerate(SITES) for c in ("gold", "lte")],
         read(ALL, "gold") + read(ALL, "lte") + controlled("refused", controllers=("10.50.0.1",)) + controlled("up", controllers=("10.50.0.2",)),
         ("The certificate or identity of 10.50.0.1 is not accepted",)),
    Case("the same, and nothing is known of the tunnels nor of the other controller",
         [control(e, "10.50.0.1", c, i + 5 * (c == "lte")) for i, e in enumerate(SITES) for c in ("gold", "lte")],
         controlled("refused", controllers=("10.50.0.1",)), ("The certificate or identity of 10.50.0.1 is not accepted",)),
    Case("a transport fails, and one edge was refused by its controllers all along",
         tunnels(ALL, "lte") + [control(e, c, "lte", i) for i, e in enumerate(SITES[1:]) for c in ("10.50.0.1", "10.50.0.2")],
         read(ALL, "gold") + controlled("refused", SITES[:1], at="2020-01-01T00:00:00Z") + controlled("up", SITES[1:], colors=("gold",)),
         ("WAN transport lte is down",)),
    Case("a transport comes back after 20 s and fails again",
         tunnels(ALL, "lte", 0, 0.05) + tunnels(ALL, "lte", 20, 0.05, kind="controller_bfd_down_clear")
         + tunnels(ALL, "lte", 60, 0.05),
         read(ALL, "gold"), ("WAN transport lte is down",)),
    Case("two hubs, twenty stores, one transport fails",
         tunnels(list(itertools.product(HUBS, STORES)), "lte", step=0.1),
         read(itertools.product(HUBS, STORES), "gold"), ("WAN transport lte is down",)),
    Case("one hub, twenty stores: the circuit of the hub or the transport",
         tunnels([(HUBS[0], s) for s in STORES], "lte", step=0.1), read([(HUBS[0], s) for s in STORES], "gold"),
         # Lost at the hub in both cases. The transport is told as what can be behind it (2026-12-31).
         ("WAN transport lte is down at dc-1-r1",), sure="suspected"),
    Case("maintenance of one edge after the other, ten minutes apart",
         tunnels(AT_A, "lte", 0, 0.1, by=SITES[1:]) + tunnels(touching(ALL, SITES[1:2]), "lte", 600, 0.1, by=SITES[2:] + SITES[:1]),
         want=None, never="WAN transport lte is down"),
    # Data centre and core
    Case("a spine fails", [bgp(leaf, "10.20.0.1", i * 3) for i, leaf in enumerate(LEAVES)], want=("10.20.0.1 is down or cut off",)),
    Case("a core router fails: its OSPF and BGP neighbours lose it",
         [session("ospf_adjacency_change", leaf, "10.30.0.9", i) for i, leaf in enumerate(LEAVES[:4])]
         + [bgp(leaf, "10.30.0.9", 60 + i * 20) for i, leaf in enumerate(LEAVES)],
         want=("10.30.0.9 is down or cut off",)),
    Case("a leaf fails: every other leaf loses its tunnel endpoint",
         [event(leaf, "vtep_state_change", i * 2, names=("10.40.0.8",), vtep="10.40.0.8") for i, leaf in enumerate(LEAVES[:7])],
         want=("10.40.0.8 is down or cut off",)),
    # Nothing in common
    Case("two faults in one minute",
         tunnels(AT_A, "lte") + [bgp(leaf, "10.20.0.1", 10 + i * 3) for i, leaf in enumerate(LEAVES)],
         read(without(ALL, SITES[:1]), "lte") + read(ALL, "gold"),
         ("10.20.0.1 is down or cut off", "WAN transport lte is down at branch-a")),
    Case("sessions of three unrelated devices", [bgp("r1", "192.0.2.1", 0), bgp("r2", "192.0.2.2", 40), bgp("r3", "192.0.2.3", 90)]),
    Case("one router loses six customers and nobody else says so", [bgp("pe-1", f"192.0.2.{i}", i) for i in range(1, 7)]),
    Case("twelve ports of one switch and nobody else says so", [port("sw-1", f"Gi1/0/{i}", i / 10) for i in range(1, 13)]),
    Case("two links between two pairs of switches",
         [port("sw-1", "Te1/1", 0), port("sw-2", "Te1/1", 0.3), port("sw-3", "Te1/1", 8), port("sw-4", "Te1/1", 8.2)]),
    # A known gap: loss of packets has no answer yet.
    Case("a transport that loses packets everywhere", [event(a, "tunnel_degraded", i / 5, tunnel_id=t.tid(a, b, "lte")) for i, (a, b) in enumerate(ALL)]),
]


def _cause(case):
    return next(h for h in case.ranking.hypotheses if h.template_id.startswith("sig.shared-cause."))


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_the_case_names_what_failed(case):
    named = [_cause(c) for c in t.cases(case.window, case.facts) if c.causes]
    titles = sorted(h.title for h in named)
    if case.want is not None:
        assert titles == sorted(case.want)
    assert case.never not in titles
    assert not case.sure or {h.confidence_label() for h in named} == {case.sure}


def test_the_case_holds_every_loss_of_its_cause_and_nothing_else():
    first = CASES[0]
    (case,) = (c for c in t.cases(first.window, first.facts) if c.causes)
    assert {n.key.split(":")[1] for n in case.nodes} == set(SITES)
