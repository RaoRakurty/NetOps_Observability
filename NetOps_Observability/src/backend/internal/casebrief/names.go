// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"regexp"
	"slices"
	"strings"
)

// controllerID is the source id of a connected controller: "<system>:nmsi-<hex>".
var controllerID = regexp.MustCompile(`^[a-z0-9_]+:nmsi-[0-9a-f]+$`)

// controllerNames is ordered: a longer system name comes before the one it contains.
var controllerNames = []struct{ token, name string }{
	{"vmanage", "vManage"}, {"meraki", "Meraki Dashboard"}, {"dnac", "Catalyst Center"},
	{"catalyst_9800", "Catalyst 9800 WLC"}, {"catalyst", "Catalyst Center"}, {"mist", "Juniper Mist"}, {"aruba", "Aruba Central"},
	{"versa_concerto", "Versa Concerto"}, {"versa", "Versa Director"}, {"fortimanager", "FortiManager"}, {"panorama", "Panorama"},
	{"ndfc", "Nexus Dashboard"}, {"prime", "Prime Infrastructure"}, {"unifi", "UniFi Network"},
	{"nsp", "Nokia NSP"}, {"cloudvision", "Arista CloudVision"}, {"cvp", "Arista CloudVision"},
}

// ControllerName names a controller from its source id in the vendor's words.
func ControllerName(observer string) string {
	o := strings.ToLower(observer)
	for _, c := range controllerNames {
		if strings.Contains(o, c.token) {
			return c.name
		}
	}
	return "the controller"
}

// SourceName is a source as an engineer names it: a device by its own name, a controller by
// its product. The id of the integration means nothing to the reader.
func SourceName(observer string) string {
	if controllerID.MatchString(observer) {
		return ControllerName(observer)
	}
	return observer
}

// SourceNames names several sources. Two controllers of one product keep their ids, or the
// reader could not tell them apart.
func SourceNames(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = SourceName(id)
		if out[i] != id && slices.ContainsFunc(ids, func(o string) bool { return o != id && SourceName(o) == out[i] }) {
			_, own, _ := strings.Cut(id, ":")
			out[i] += " (" + own + ")"
		}
	}
	return out
}
