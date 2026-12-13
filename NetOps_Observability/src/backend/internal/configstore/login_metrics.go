// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"fmt"
	"io"
)

// login_metrics.go — can the saved device logins still be read? On 2026-12-13
// none could, so backup, capture, diagnostics and verification signed in to
// nothing while every health check passed. The answer is worked out when it is
// asked for, by opening each login and dropping it: a stored flag would only
// say how things were the last time some feature needed a login.
//
// Unlabelled, like the rest of this module: a count names no tenant (§3a).

// Readable opens every saved login and reports how many there are and how many
// could not be opened. It returns counts only, never a login or a scope. An
// error means the store itself could not be read.
func (s *LoginStore) Readable() (saved, unreadable int, err error) {
	s.mu.Lock()
	doc, err := s.read()
	s.mu.Unlock()
	if err != nil {
		return 0, 0, err
	}
	for scope, rec := range doc.Logins {
		saved++
		if _, oerr := s.open(scope, rec); oerr != nil {
			unreadable++
		}
	}
	return saved, unreadable, nil
}

// WriteMetrics emits the login gauges in Prometheus text format. A nil store is
// one that could not be built, which is a fault and is reported as one. When
// the store cannot be read the counts are left out: they are unknown, not zero.
func (s *LoginStore) WriteMetrics(w io.Writer) {
	up, saved, unreadable := 0, 0, 0
	if s != nil {
		var err error
		if saved, unreadable, err = s.Readable(); err == nil {
			up = 1
		}
	}
	fmt.Fprint(w, "# HELP netops_device_login_store_up Whether the saved device logins can be looked up (1) or not (0).\n")
	fmt.Fprint(w, "# TYPE netops_device_login_store_up gauge\n")
	fmt.Fprintf(w, "netops_device_login_store_up %d\n", up)
	if up == 0 {
		return
	}
	fmt.Fprint(w, "# HELP netops_device_logins_saved Device logins saved in the product, over all scopes.\n")
	fmt.Fprint(w, "# TYPE netops_device_logins_saved gauge\n")
	fmt.Fprintf(w, "netops_device_logins_saved %d\n", saved)
	fmt.Fprint(w, "# HELP netops_device_logins_unreadable Saved device logins that could not be decrypted.\n")
	fmt.Fprint(w, "# TYPE netops_device_logins_unreadable gauge\n")
	fmt.Fprintf(w, "netops_device_logins_unreadable %d\n", unreadable)
}
