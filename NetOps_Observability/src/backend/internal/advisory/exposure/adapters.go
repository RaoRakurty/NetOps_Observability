// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package exposure

import "context"

// adapters.go — function adapters so the composition root can bind the seams
// without declaring types of its own (the root package is file-capped).

// ConfigReaderFunc adapts a function to ConfigReader.
type ConfigReaderFunc func(ctx context.Context, tenant, deviceID string) (Config, bool, error)

// Latest implements ConfigReader.
func (f ConfigReaderFunc) Latest(ctx context.Context, tenant, deviceID string) (Config, bool, error) {
	return f(ctx, tenant, deviceID)
}

// ShowGatewayFuncs adapts two functions to ShowGateway. A gateway error that
// wraps ErrShowRefused (no backup login, no address) is definitive: the
// runner does not back off and retry it as a transport failure.
type ShowGatewayFuncs struct {
	FamilyFn func(ctx context.Context, tenant, deviceID string) (string, error)
	RunFn    func(ctx context.Context, tenant, deviceID, command string, interactive bool, maxBytes int64) (string, error)
}

// Family implements ShowGateway.
func (g ShowGatewayFuncs) Family(ctx context.Context, tenant, deviceID string) (string, error) {
	return g.FamilyFn(ctx, tenant, deviceID)
}

// Run implements ShowGateway.
func (g ShowGatewayFuncs) Run(ctx context.Context, tenant, deviceID, command string, interactive bool, maxBytes int64) (string, error) {
	return g.RunFn(ctx, tenant, deviceID, command, interactive, maxBytes)
}
