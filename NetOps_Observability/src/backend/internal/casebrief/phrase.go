// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// phrase.go — the sentence parts: filling a vocabulary row from one fact, names,
// times, numbers and protocol spelling.

var (
	optional = regexp.MustCompile(`\[([^\[\]]*)\]`)
	slot     = regexp.MustCompile(`\{([^{}]+)\}`)
)

// troubled are the recorded states that prove a fault verb. Any other state, or
// none, is worded "changed state".
var troubled = map[string]bool{"down": true, "admin_down": true, "raise": true, "failed": true, "unreachable": true,
	"offline": true, "disconnected": true, "idle": true, "unhealthy": true, "lost": true}

// fill completes a template from the fact. An optional part with a missing
// detail disappears; a required one falls back to plain words.
func (f *Fact) fill(tmpl string) string {
	tmpl = optional.ReplaceAllStringFunc(tmpl, func(part string) string {
		s, ok := f.slots(part[1 : len(part)-1])
		if !ok {
			return ""
		}
		return s
	})
	s, _ := f.slots(tmpl)
	return tidy(s)
}

func (f *Fact) slots(s string) (string, bool) {
	complete := true
	s = slot.ReplaceAllStringFunc(s, func(m string) string {
		key := m[1 : len(m)-1]
		if verb, ok := strings.CutPrefix(key, "v:"); ok {
			if troubled[strings.ToLower(f.Details["state"])] {
				return verb
			}
			return "changed state"
		}
		if verb, ok := strings.CutPrefix(key, "v2:"); ok {
			if f.Value != nil {
				return "of " + number(*f.Value) + " % " + verb
			}
			return verb
		}
		if word, ok := strings.CutPrefix(key, "now:"); ok { // "high (96 %)"
			if u := f.unit(); f.Value != nil && u != "" {
				return word + " (" + number(*f.Value) + u + ")"
			}
			return word
		}
		if words, ok := strings.CutPrefix(key, "rise:"); ok { // "increased from 22 ms to 180 ms"
			if u := f.unit(); u != "" && f.Value != nil && f.Baseline != nil && *f.Value > *f.Baseline {
				rise := "increased from " + number(*f.Baseline) + u + " to " + number(*f.Value) + u
				if often := f.Details["often"]; often != "" { // slow again and again, normal in between
					return rise + " in " + often + " answers"
				}
				return rise
			}
			return words
		}
		if words, ok := strings.CutPrefix(key, "went:"); ok { // "increased", when the reading is above its usual value
			if f.Value != nil && f.Baseline != nil && *f.Value > *f.Baseline {
				return "increased"
			}
			return words
		}
		if words, ok := strings.CutPrefix(key, "used:"); ok { // "used more CPU than usual", under the same condition
			if r := f.lookup("resource"); r != "" && f.Value != nil && f.Baseline != nil && *f.Value > *f.Baseline {
				return "used more " + midSentence(r) + " than usual"
			}
			return words
		}
		alts := strings.Split(key, "|")
		for _, k := range alts {
			if v := f.lookup(k); v != "" {
				return v
			}
		}
		if last := alts[len(alts)-1]; len(alts) > 1 && strings.Contains(last, " ") {
			return last // a literal fallback
		}
		complete = false
		return "the affected object"
	})
	return s, complete
}

func (f *Fact) lookup(key string) string {
	var o Object
	if len(f.Objects) > 0 {
		o = f.Objects[0]
	}
	if len(f.open) > 0 {
		o = f.open[0].obj
	}
	o.Name = tunnelName(o.Name)
	switch key {
	case "name":
		return o.Name
	case "dev":
		if o.Type == "device" {
			return o.Name
		}
		return o.Device
	case "ifs":
		return f.interfaces()
	case "where":
		if o.Device != "" && o.Device != o.Name {
			return o.Name + " on " + o.Device
		}
		return o.Name
	case "at": // a port or tunnel reads "cedge-60 Tu1"; anything else "VRF-PAY on leaf-12"
		if (o.Type == "interface" || o.Type == "tunnel") && o.Device != "" && o.Device != o.Name {
			return o.Device + " " + o.Name
		}
		return f.lookup("where")
	case "n":
		return strconv.Itoa(len(f.Objects))
	case "observer":
		return f.Observer
	case "tunnel":
		return tunnelName(f.Details[key])
	case "label":
		return f.label
	case "target":
		if _, to, ok := strings.Cut(o.Name, "->"); ok {
			return strings.TrimSpace(to)
		}
		return o.Name
	case "from":
		from, _, ok := strings.Cut(o.Name, "->")
		if !ok {
			return ""
		}
		return strings.TrimSpace(from)
	case "resource":
		switch r := strings.ToLower(f.Details[key]); r {
		case "":
			return ""
		case "cpu":
			return "CPU"
		default:
			return strings.ToUpper(r[:1]) + r[1:]
		}
	}
	return f.Details[key]
}

// interfaces names the interfaces still in trouble, or all of them.
func (f *Fact) interfaces() string {
	ms := f.open
	if len(ms) == 0 {
		ms = f.back
	}
	names, dev := make([]string, 0, len(ms)), ""
	for _, m := range ms {
		switch {
		case m.obj.Type == "interface":
			names, dev = append(names, m.obj.Name), m.obj.Device
		case f.Details["interface"] != "":
			names, dev = append(names, f.Details["interface"]), m.obj.Name
		}
	}
	if len(names) == 0 {
		if len(ms) == 0 {
			return ""
		}
		return "an unnamed interface of " + ms[0].obj.Name
	}
	s := list(names, 3)
	if dev != "" {
		s += " of " + dev
	}
	return s
}

func names(ms []member) string {
	var out []string
	for _, m := range ms {
		from, to, path := strings.Cut(m.obj.Name, "->")
		switch {
		case path && m.service != "": // one address, several services: the service tells them apart
			out = append(out, m.service+" on "+to)
		case path:
			out = append(out, from+" to "+to)
		default:
			out = append(out, tunnelName(m.obj.Name))
		}
	}
	return list(out, 3)
}

// list is "a", "a and b", "a, b and c", "a, b, c and 4 more".
func list(xs []string, limit int) string {
	xs = unique(xs)
	if len(xs) > limit {
		return strings.Join(xs[:limit], ", ") + fmt.Sprintf(" and %d more", len(xs)-limit)
	}
	if len(xs) < 2 {
		return strings.Join(xs, "")
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}

func unique(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// number prints a measured value with the precision a reader can use: one decimal, or two
// significant digits below 1. A value under 100 is never rounded up to 100.
func number(v float64) string {
	r := math.Round(v*10) / 10
	if math.Abs(v) < 1 {
		if p, err := strconv.ParseFloat(strconv.FormatFloat(v, 'g', 2, 64), 64); err == nil {
			r = p // on an error the one-decimal value stays
		}
	} else if r == 100 && v < 100 {
		r = 99.9
	}
	return strconv.FormatFloat(r, 'f', -1, 64)
}

func times(n int) string {
	switch n {
	case 1:
		return "once"
	case 2:
		return "twice"
	}
	return fmt.Sprintf("%d times", n)
}

// clock writes a time for the reader. The first time in a passage carries its date,
// later ones only when the day differs. It never depends on when the brief is
// read, so a stored brief and a live one are the same text.
func (c *composer) clock(t time.Time) string {
	t = t.UTC()
	day := t.Format("2 Jan")
	if day == c.day {
		return t.Format("15:04") + " UTC"
	}
	c.day = day
	return day + " " + t.Format("15:04") + " UTC"
}

// clockSeconds is clock with seconds, where the order of two records matters.
func (c *composer) clockSeconds(t time.Time) string {
	return strings.Replace(c.clock(t), t.UTC().Format("15:04")+" UTC", t.UTC().Format("15:04:05")+" UTC", 1)
}

// source says who reported a fact, the way an engineer names it.
func (f *Fact) source() string {
	o := f.Observer
	if acct, ok := strings.CutPrefix(o, "cloud:"); ok {
		_, region, _ := strings.Cut(acct, ":")
		if region == "" || region == "unknown" {
			return "the cloud provider"
		}
		return "the cloud provider (" + region + ")"
	}
	if gw, ok := strings.CutPrefix(o, "ipsec:"); ok {
		return gw
	}
	if o == "" {
		return "an unnamed source"
	}
	return SourceName(o)
}

// sourceStart is the source at the start of a sentence: a device keeps the
// spelling of its own name, a description gets a capital.
func (f *Fact) sourceStart() string {
	s := f.source()
	if strings.HasPrefix(s, "the ") || strings.HasPrefix(s, "an ") {
		return capital(s)
	}
	return s
}

// proper spells protocols and units the way the industry does.
var properWords = map[string]string{"bgp": "BGP", "ospf": "OSPF", "isis": "IS-IS", "evpn": "EVPN", "vxlan": "VXLAN", "vtep": "VTEP",
	"vni": "VNI", "vrf": "VRF", "vlan": "VLAN", "mac": "MAC", "arp": "ARP", "nd": "ND", "ipv4": "IPv4", "ipv6": "IPv6", "ip": "IP",
	"mpls": "MPLS", "ldp": "LDP", "rsvp": "RSVP", "te": "TE", "srv6": "SRv6", "bfd": "BFD", "lacp": "LACP", "lag": "LAG", "mlag": "MLAG",
	"vpc": "vPC", "stp": "STP", "rstp": "RSTP", "mtu": "MTU", "pbr": "PBR", "hsrp": "HSRP", "vrrp": "VRRP", "igmp": "IGMP", "mld": "MLD", "pim": "PIM", "nat": "NAT", "vpn": "VPN",
	"ipsec": "IPsec", "ike": "IKE", "tls": "TLS", "tcp": "TCP", "udp": "UDP", "dns": "DNS", "dhcp": "DHCP", "http": "HTTP", "sla": "SLA",
	"qos": "QoS", "cpu": "CPU", "ha": "HA", "fw": "firewall", "lb": "load balancer", "sdwan": "SD-WAN", "omp": "OMP", "eigrp": "EIGRP",
	"rip": "RIP", "ptp": "PTP", "ntp": "NTP", "poe": "PoE", "ssid": "SSID", "wlan": "WLAN", "ap": "AP", "api": "API", "aws": "AWS",
	"gcp": "Google Cloud", "azure": "Azure", "rpki": "RPKI", "as": "AS", "rt": "route target", "acl": "ACL", "type5": "type 5", "type2": "type 2",
	"lsp": "LSP", "pw": "pseudowire", "l2vpn": "L2VPN", "l3vpn": "L3VPN", "if": "interface", "dom": "DOM", "fec": "FEC"}

// Proper turns an event name no table knows into words an engineer reads.
func Proper(kind string) string {
	words := strings.FieldsFunc(strings.TrimSuffix(kind, "_clear"), func(r rune) bool { return r == '_' || r == '.' || r == ' ' })
	for i, w := range words {
		if p, ok := properWords[strings.ToLower(w)]; ok {
			words[i] = p
		}
	}
	return capital(strings.Join(words, " "))
}

func capital(s string) string {
	if s == "" || strings.HasPrefix(s, "vPC") {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// shownDetails are the recorded attributes an event outside the vocabulary may
// print, in this order. Client identities, users and raw text are never here.
var shownDetails = []struct{ key, word string }{{"prefix", "prefix"}, {"vrf", "VRF"}, {"vni", "VNI"}, {"vlan", "VLAN"}, {"peer", "neighbor"},
	{"interface", "interface"}, {"group", "group"}, {"state", "state"}, {"reason", "reason"}, {"region", "region"}, {"label", "label"}, {"zone", "zone"}, {"rule", "rule"}}

// details lists what was recorded, without the values already said.
func (f *Fact) details(said string) string {
	var parts []string
	for _, d := range shownDetails {
		if v := f.Details[d.key]; v != "" && !strings.Contains(said, v) {
			parts = append(parts, d.word+" "+v)
		}
	}
	return strings.Join(parts, ", ")
}

// unit is the unit of a kind whose stored value has one defined, else "".
func (f *Fact) unit() string {
	if loadKinds[f.Kind] && f.Details["unit"] == "%" {
		return " %"
	}
	return map[string]string{"probe_loss": " %", "synthetic_icmp_loss": " %", "probe_rtt_anomaly": " ms", "probe_latency_departure": " ms",
		"synthetic_http_latency_high": " ms", "dns_latency_high": " ms", "if_util_high": " %"}[f.Kind]
}

// measured is "12 % (usual 0.1 %)" for the kinds whose unit is defined, else "".
func (f *Fact) measured() string {
	if f.Value == nil {
		return ""
	}
	unit := f.unit()
	if unit == "" {
		return ""
	}
	s := number(*f.Value) + unit
	if f.Baseline != nil {
		s += " (usual " + number(*f.Baseline) + unit + ")"
	}
	return s
}

func tidy(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return strings.NewReplacer(" ,", ",", " .", ".", " :", ":", " ;", ";").Replace(s)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
