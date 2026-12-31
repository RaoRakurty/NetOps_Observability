// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package collectors

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// trap_order.go — varbinds read by their place in the notification.
//
// A varbind is normally read by its OID. Some vendors renumber the objects of one
// module between releases, so the same OID is a colour in one release and an
// address in the next, and nothing in the trap says which release sent it. What
// does not move is the order: RFC 3416 §4.2.6 has a notification carry the
// variables of its OBJECTS clause "in order". A pack row can therefore state that
// order (TrapNotificationRule.Order), and the values are read by place.
//
// All or nothing: every value must have the type its place asks for, and an
// object whose OID is the same in every release must be where the row says. A
// trap that does not fit fills nothing, so its state stays `point`.

// TrapOrderedValue is the value at one place of a notification.
type TrapOrderedValue struct {
	// Name is the object's name in the MIB; it names the varbind.
	Name string `json:"name"`
	// Type is address, text or number.
	Type string `json:"type"`
	// Object is the value's OID, for an object no release has moved.
	Object string `json:"object,omitempty"`
	// Field is the event field the value fills, or empty.
	Field string `json:"field,omitempty"`
	// Codes are the words of a number. A number without a word reads `code(N)`.
	Codes map[string]string `json:"codes,omitempty"`
	// Normalized marks the vendor's own severity and maps its words to ours.
	Normalized map[string]string `json:"normalized,omitempty"`
	// Optional: a later release added it, so it may be missing. Only at the end.
	Optional bool `json:"optional,omitempty"`
}

// severityWord holds the vendor's severity while a trap is read. No pack field can
// be named so: a field has no space.
const severityWord = "native severity"

var (
	orderedText   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	orderedNumber = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// checkTrapOrder refuses a row that could not be read as it is written.
func checkTrapOrder(n TrapNotificationRule) error {
	if len(n.Order) == 0 {
		if n.StateField != "" {
			return fmt.Errorf("state_field needs an order")
		}
		return nil
	}
	fields, optional := map[string]bool{}, false
	for i, o := range n.Order {
		switch o.Type {
		case "address", "text", "number":
		default:
			return fmt.Errorf("place %d: unknown type %q", i+1, o.Type)
		}
		if o.Name == "" {
			return fmt.Errorf("place %d: no name", i+1)
		}
		if o.Type != "number" && len(o.Codes) > 0 {
			return fmt.Errorf("place %d: codes belong to a number", i+1)
		}
		if len(o.Normalized) > 0 && len(o.Codes) == 0 {
			return fmt.Errorf("place %d: a severity needs its codes", i+1)
		}
		if optional && !o.Optional {
			return fmt.Errorf("place %d: only the last places can be optional", i+1)
		}
		optional = o.Optional
		if strings.Contains(o.Field, " ") {
			return fmt.Errorf("place %d: field %q has a space", i+1, o.Field)
		}
		if o.Field != "" && fields[o.Field] {
			return fmt.Errorf("place %d: field %q is filled twice", i+1, o.Field)
		}
		fields[o.Field] = true
	}
	if n.StateField == "" || !fields[n.StateField] {
		return fmt.Errorf("state_field %q is not a field of the order", n.StateField)
	}
	return nil
}

// orderedValue reads one value for its place: the word for the field, and the way
// a reader sees it on the varbind.
func orderedValue(o TrapOrderedValue, vb TrapVarbind) (word, shown string, ok bool) {
	raw := vb.Raw
	if raw == "" {
		raw = vb.Value
	}
	octets := vb.Type == "" || vb.Type == berTypeNames[0x04] // "" is an event built without the decoder
	switch o.Type {
	case "address":
		if vb.Type != berTypeNames[0x40] && !octets {
			return "", "", false
		}
		a, ok := addressFromValue(raw, berTypeNames[0x04])
		return a, a, ok
	case "text":
		if !octets || strings.HasPrefix(raw, "0x") || !orderedText.MatchString(raw) {
			return "", "", false
		}
		return raw, raw, true
	}
	if vb.Type == berTypeNames[0x04] || !orderedNumber.MatchString(raw) {
		return "", "", false
	}
	if len(o.Codes) == 0 {
		return raw, raw, true
	}
	if w, ok := o.Codes[raw]; ok {
		return w, w + "(" + raw + ")", true
	}
	return "code(" + raw + ")", raw, true
}

// applyTrapOrder reads a notification by place and names its varbinds. The
// bindings of other modules (sysUpTime, what a proxy appends) have no place in it.
func applyTrapOrder(ev *TrapEvent, rule trapNotificationEntry) (map[string]string, bool) {
	module := strings.Split(ev.TrapOID, ".")
	if len(rule.Order) == 0 || len(module) < 3 {
		return nil, false
	}
	prefix := strings.Join(module[:len(module)-2], ".") + "." // SMIv2: <module>.0.<n>
	var own []int
	for i, vb := range ev.Varbinds {
		if strings.HasPrefix(vb.OID, prefix) {
			own = append(own, i)
		}
	}
	if len(own) > len(rule.Order) || (len(own) < len(rule.Order) && !rule.Order[len(own)].Optional) {
		return nil, false
	}
	fields := map[string]string{}
	shown := make([]string, len(own))
	severity := -1
	for place, i := range own {
		o, vb := rule.Order[place], ev.Varbinds[i]
		if o.Object != "" && vb.OID != o.Object && vb.OID != o.Object+".0" {
			return nil, false
		}
		word, s, ok := orderedValue(o, vb)
		if !ok {
			return nil, false
		}
		shown[place] = s
		if o.Field != "" {
			fields[o.Field] = word
		}
		if len(o.Normalized) > 0 {
			severity = place
			fields[severityWord] = word
		}
	}
	for place, i := range own {
		vb := &ev.Varbinds[i]
		if vb.Name == "" {
			vb.Name = rule.Order[place].Name
		}
		if vb.Raw == "" {
			vb.Raw = vb.Value
		}
		if vb.Value != shown[place] {
			vb.Value, vb.Decoded = shown[place], shown[place]
		}
	}
	if severity >= 0 {
		ev.NativeSeverityText, ev.NativeSeverity = fields[severityWord], shown[severity]
		delete(fields, severityWord)
		if code, err := strconv.Atoi(ev.Varbinds[own[severity]].Raw); err == nil {
			ev.NativeSeverityCode = &code
		}
		if sev, ok := rule.Order[severity].Normalized[ev.NativeSeverityText]; ok && rule.states[strings.ToLower(fields[rule.StateField])] == trapStateRaise {
			ev.Severity = sev
		}
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	for k, v := range fields {
		ev.Fields[k] = v
	}
	return fields, true
}
