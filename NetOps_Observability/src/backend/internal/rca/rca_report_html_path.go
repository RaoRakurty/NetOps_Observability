// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"fmt"
	"strconv"
	"strings"
)

// rca_report_html_path.go — section 6's measured path (PathFinding), drawn from
// the finding alone: a hop that did not answer stays a dashed gap, and only a
// recorded denial is red.

// pathDrawNode is one mark of the drawn chain.
type pathDrawNode struct {
	Tone  string // "" = answered | unknown | denied | off | end
	Mark  string
	Name  string
	Sub   string
	Wire  string // the line that leads to this mark: "" | unknown | none
	Title string
}

// PathChain is the drawn order: source, answered hops, silent runs as one gap,
// the denying device when it was not seen on the trace, the target.
func PathChain(f PathFinding) []pathDrawNode {
	p := f.Path
	if p == nil {
		return nil
	}
	out := []pathDrawNode{{Tone: "end", Mark: "S", Name: p.VantageID, Sub: p.SourceAddress, Wire: "none"}}
	wire := ""
	denied := false
	for i := 0; i < len(p.Hops); i++ {
		h := p.Hops[i]
		if !h.Replied {
			from := h.TTL
			for i+1 < len(p.Hops) && !p.Hops[i+1].Replied {
				i++
			}
			n := p.Hops[i].TTL - from + 1
			mark, sub := "TTL "+strconv.Itoa(from), "1 probe position"
			if n > 1 {
				mark, sub = fmt.Sprintf("%d–%d", from, p.Hops[i].TTL), fmt.Sprintf("%d probe positions", n)
			}
			out = append(out, pathDrawNode{Tone: "unknown", Mark: mark, Name: "No replies", Sub: sub, Wire: "unknown"})
			wire = "unknown"
			continue
		}
		if p.Reached && i == len(p.Hops)-1 && sameAddress(h.Address, p.Destination) {
			break // the target answers as the last hop and is drawn as the target
		}
		n := pathDrawNode{Mark: strconv.Itoa(h.TTL), Name: hopLabel(h), Wire: wire}
		if h.Name != "" {
			n.Sub = h.Address
		}
		if h.Role == "denied" {
			n.Tone, n.Mark, denied = "denied", "✕", true
		}
		out = append(out, n)
		wire = ""
	}
	if f.Denial != nil && !denied {
		out = append(out, pathDrawNode{Tone: "denied", Mark: "✕", Name: f.Denial.Device, Sub: "from its own log", Wire: "unknown"})
	}
	end := pathDrawNode{Tone: "off", Mark: "T", Name: p.Destination, Sub: "Not reached", Wire: "unknown"}
	if p.Reached {
		end.Tone, end.Sub, end.Wire = "end", "Reached", wire
	}
	return append(out, end)
}

// otherChain is the other way the same check took, drawn like the first.
func otherChain(f PathFinding) []pathDrawNode {
	if f.Path == nil || f.Path.Other == nil {
		return nil
	}
	p := *f.Path
	p.Reached, p.Hops, p.ObservedAt = p.Other.Reached, p.Other.Hops, p.Other.ObservedAt
	return PathChain(PathFinding{Path: &p})
}

func hopLabel(h MeasuredHop) string {
	if h.Name != "" {
		return h.Name
	}
	return h.Address
}

func hopObservation(h MeasuredHop) string {
	switch {
	case h.Role == "denied":
		return "Denied the connection (its own log)"
	case !h.Replied:
		return "No reply"
	case h.Role == "last_reply":
		return "Last hop that replied"
	}
	return "Replied"
}

func fmtReading(v *float64, unit string) string {
	if v == nil {
		return "—"
	}
	return strings.TrimSuffix(strconv.FormatFloat(*v, 'f', 1, 64), ".0") + unit
}

const pathFindingTmpl = `{{define "pathMarks"}}{{range .}}{{if ne .Wire "none"}}<span class="wire {{.Wire}}"></span>{{end}}<span class="node"><span class="dot {{.Tone}}">{{.Mark}}</span><b>{{.Name}}</b>{{if .Sub}}<br>{{.Sub}}{{end}}</span>{{end}}{{end}}
{{define "pathFinding"}}
<div class="pf">
  <div class="bar"><b>{{.Headline}}</b><span class="pill {{pathTone .State}}">{{.Badge}}</span></div>
  <div class="body">
    <p style="margin:0">{{.Statement}}</p>
    {{with .Path}}<div class="note">{{.VantageID}} to {{if .Target}}{{.Target}}{{else}}{{.Destination}}{{end}} · {{.Flow}} trace, measured {{utcTime .ObservedAt}}{{if ne .Relation "during"}} · <b>{{.Relation}} the failure</b>{{end}}</div>{{end}}
    {{if .Path}}<div class="chain">{{template "pathMarks" (pathChain .)}}</div>
    {{if .Path.Other}}<div class="note"><b>Other path of this check</b> · measured {{utcTime .Path.Other.ObservedAt}}</div><div class="chain">{{template "pathMarks" (otherChain .)}}</div>{{end}}
    <table><thead><tr><th style="width:54px">Hop</th><th>Device</th><th>Address</th><th>Lowest RTT</th><th>Lost replies</th><th style="width:30%">Observation</th></tr></thead><tbody>
    {{range .Path.Hops}}<tr{{if eq .Role "denied"}} style="background:#fff5f4"{{end}}><td>{{.TTL}}</td><td>{{if .Name}}<b>{{.Name}}</b>{{else if .Replied}}Not in the inventory{{else}}Unknown{{end}}</td><td>{{if .Address}}{{.Address}}{{else}}—{{end}}</td><td>{{reading .MinRTTms " ms"}}</td><td>{{reading .LossPct " %"}}</td><td>{{hopObs .}}</td></tr>{{end}}
    <tr><td>—</td><td><b>Target</b></td><td>{{.Path.Destination}}</td><td>—</td><td>—</td><td>{{if .Path.Reached}}Reached{{else}}Not reached by this trace{{end}}</td></tr>
    </tbody></table>
    {{if hasSilent .Path}}<div class="note">A hop that sends no reply is not proof of packet loss at that router.</div>{{end}}{{end}}
    {{if .Membership}}<table><thead><tr><th>Device or transport</th><th>Relation</th><th>Peer</th></tr></thead><tbody>
    {{range .Membership}}<tr><td><b>{{.Name}}</b></td><td>{{.Relation}}</td><td>{{.Peer}}</td></tr>{{end}}</tbody></table>{{end}}
    {{if .Why}}<h2>{{.WhyTitle}}</h2><div class="kv">{{range .Why}}<span class="k">{{.Label}}</span><span class="v" style="font-weight:400">{{.Text}}</span>{{end}}</div>{{end}}
  </div>
  {{if .Next.Check}}<div class="next"><b>Next check · {{.Next.Owner}}</b><br>{{.Next.Check}}.{{range .Next.Outcomes}}<br><b>{{.If}}:</b> {{.Then}}.{{end}}</div>{{end}}
</div>
{{end}}`

func pathTone(state string) string {
	switch state {
	case PathBlockVerified:
		return "red"
	case PathReached:
		return "green"
	case PathTopologyOnly, PathNone:
		return "gray"
	}
	return "amber"
}

func hasSilentHop(p *MeasuredPath) bool {
	for _, h := range p.Hops {
		if !h.Replied {
			return true
		}
	}
	return false
}

// topoOnly is the topology as context beside a path finding: the path itself is
// drawn once, by the finding. nil when the context then holds nothing to show.
func topoOnly(tc TopologyContext) *TopologyContext {
	if tc.State == "" || (len(tc.Edges) == 0 && len(tc.Faults) == 0 && len(tc.Remediation) == 0) {
		return nil
	}
	tc.Spine = nil
	if tc.State == TopoStateWithPath {
		tc.State, tc.Reason = TopoStateTopologyOnly, "Known connections around the devices of this case. They are context, not the measured path."
	}
	return &tc
}
