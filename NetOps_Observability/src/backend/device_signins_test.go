// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"netops/backend/alerts"
	"netops/backend/internal/configstore"
	"netops/backend/internal/devicessh"
	"netops/backend/internal/pcap"
	"netops/backend/internal/protocoldiag"
)

// A feature whose sign-ins are not recorded is one the DevicesRefuseSavedLogin
// alert is blind to.
func TestEverySavedLoginSignInIsRecorded(t *testing.T) {
	_, s := newTestServerState(t)
	s.alerts = alerts.NewEngine("", nil)
	s.signIns = devicessh.NewSignIns(nil)
	refused := errors.New("ssh: unable to authenticate")
	s.configGateway().OnSignIn(configstore.Device{ID: "a", TenantID: "acme"}, refused)
	s.pcapGateway().OnSignIn(pcap.Device{ID: "b", TenantID: "acme"}, refused)
	s.protocolDiagGateway().OnSignIn(protocoldiag.Device{ID: "c", TenantID: "acme"}, nil)
	w := httptest.NewRecorder()
	s.handlePromMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{`netops_device_sign_in_devices{result="refused"} 2`, `netops_device_sign_in_devices{result="ok"} 1`} {
		if !strings.Contains(w.Body.String(), want+"\n") {
			t.Errorf("/metrics lacks %s", want)
		}
	}
}

func TestNewServerRecordsSignIns(t *testing.T) {
	if !strings.Contains(mainSource(t), "\t\tsignIns:            devicessh.NewSignIns(nil),\n") {
		t.Error("newServer does not build the sign-in record, so nothing is recorded and nothing says so")
	}
}
