// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// EgressHint — the one plain line every outbound feature status shows when a
// failure is something the platform administrator fixes in Platform →
// Configuration → Outbound network (an untrusted TLS-inspection certificate,
// a proxy refusal). The sentence comes from the server (internal/egress), so
// the advisory sources, the Iris model test and the other tests all say the
// same thing; this adds the link to the docs page and to the settings page.

export const OUTBOUND_NETWORK_DOC = "/docs/administration/outbound-network";

export default function EgressHint({ hint, doc }: { hint?: string; doc?: string }) {
  if (!hint) return null;
  return (
    <span className="egress-hint" data-testid="egress-hint" style={{ display: "block", fontSize: 14, color: "var(--warn)" }}>
      {hint}{" "}
      <a href="#/platform/outbound-network">Open Outbound network</a>
      {" · "}
      <a href={doc || OUTBOUND_NETWORK_DOC} target="_blank" rel="noreferrer">
        How to fix
      </a>
    </span>
  );
}
