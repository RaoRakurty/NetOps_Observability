// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// verificationSettings.ts — the pure half of the Active Verification settings
// card (Administration → Settings).
//
// Verification signs in with the tenant's DEVICE LOGIN (Administration →
// Discovery → Device Logins), the one every feature that reads a device uses.
// The card only states whether there is one. A sign-in saved on this card before
// 2026-12-13 stays in use until it is removed here, so an upgrade never changes
// the account by itself.
//
// "Unknown" is not "off". When the config store could not be read the server
// says so (`config_unavailable` + `config_error`) and the values in the response
// are NOT the stored state; writing on top of them would overwrite a
// configuration nobody has seen. `canEdit()` refuses.

import type { VerificationSettings } from "../services/api";

/**
 * canEdit is false when the stored configuration could not be read. The card
 * then shows what it knows plus the reason and disables every control, rather
 * than letting a save overwrite a configuration it never saw.
 */
export function canEdit(v: VerificationSettings | null): boolean {
  return !!v && !v.config_unavailable;
}

/** Which account verification signs in with. Never describes a secret. */
export function signInState(v: VerificationSettings | null): {
  kind: "older" | "device" | "none" | "unknown";
  text: string;
} {
  if (!v) return { kind: "unknown", text: "Not read yet." };
  if (v.config_unavailable) return { kind: "unknown", text: "Unknown — the stored settings could not be read." };
  if (v.ssh_configured) {
    const port = v.ssh_port ? ` on port ${v.ssh_port}` : "";
    return {
      kind: "older",
      text: `Signs in as ${v.ssh_user}${port}, an older sign-in saved here. ` +
        (v.device_login
          ? "Remove it to use your device login instead."
          : "Set a device login before you remove it, or checks that need a sign-in are skipped."),
    };
  }
  if (v.device_login) return { kind: "device", text: "Signs in with your device login." };
  return { kind: "none", text: "No device login is set. Checks that need a sign-in are skipped." };
}

/**
 * runState says whether the opt-in currently has any effect. The tenant flag and
 * the platform capability are two separate facts and the card must not collapse
 * them: a tenant that has opted in while the platform capability is off has a
 * stored intent and nothing running.
 */
export function runState(v: VerificationSettings | null): {
  tone: "ok" | "warn" | "off" | "unknown";
  text: string;
} {
  if (!v) return { tone: "unknown", text: "Not read yet." };
  if (v.config_unavailable) {
    return { tone: "unknown", text: "The stored settings could not be read, so this state is unknown." };
  }
  if (!v.feature) {
    return {
      tone: "warn",
      text: "The platform has not turned on active verification, so nothing runs yet. What you set here is stored and takes effect when it is turned on.",
    };
  }
  if (!v.enabled) {
    return { tone: "off", text: "This tenant has not opted in, so no verification runs against its devices." };
  }
  return { tone: "ok", text: "Verification runs against this tenant's devices when a case asks for it." };
}
