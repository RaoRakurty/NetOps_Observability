// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package protocoldiag

import "context"

// jobLogin is the login one person gave for one job on one device. It travels in
// that job's context and nowhere else, so no other job and no other device can
// pick it up from the shared gateway.
type jobLogin struct {
	tenant, device string
	cred           Credential
	answered       func(error)
}

type jobLoginKey struct{}

// WithLogin makes the gateway sign in to dev with cred, instead of the saved
// account, for everything that runs under the returned context. answered gets
// the outcome of each sign-in; it may be nil.
func WithLogin(ctx context.Context, dev Device, cred Credential, answered func(error)) context.Context {
	return context.WithValue(ctx, jobLoginKey{}, &jobLogin{tenant: dev.TenantID, device: dev.ID, cred: cred, answered: answered})
}

// CarryLogin copies the login of from, and nothing else, onto to: for a job that
// outlives the request that started it.
func CarryLogin(to, from context.Context) context.Context {
	if l, ok := from.Value(jobLoginKey{}).(*jobLogin); ok {
		return context.WithValue(to, jobLoginKey{}, l)
	}
	return to
}

func loginFor(ctx context.Context, dev Device) *jobLogin {
	l, ok := ctx.Value(jobLoginKey{}).(*jobLogin)
	if !ok || dev.ID == "" || l.device != dev.ID || l.tenant != dev.TenantID {
		return nil
	}
	return l
}
