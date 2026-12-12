// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// loginFailure.ts — what a failed sign-in SAYS, decided in one place.
//
// The sign-in form used to print whatever the fetch layer threw, minus a
// "401 Unauthorized: " prefix. The api answers with a JSON envelope, so the
// operator saw `{"error":"invalid username or password"}` — raw JSON, in red,
// on the calmest screen in the product. This module turns every refusal the
// auth doors actually send into a short title and one helpful line.
//
// The classes are the ones the backend REALLY returns (auth.go handleLogin,
// mfa.go handleMFALogin, ldap_wiring.go, tacacs_wiring.go, account_policy.go):
//
//   401 "invalid username or password[ — … own sign-in address …]" → credentials
//   401 "account disabled" / "account unavailable"                → blocked
//   401 "invalid authentication code"                              → code
//   401 "invalid or expired MFA challenge …"                       → expired
//   403 "tenant suspended" / an account-policy denial              → blocked
//   404 "<ldap|tacacs> authentication not configured"              → method
//   429 "account temporarily locked …" (+ Retry-After)             → locked
//   429 "… failed-login pressure …"                                → throttled
//   503 after the one automatic retry                              → busy
//   502 "tacacs authentication unavailable"                        → directory
//   502/504 from the proxy, or fetch rejecting                     → unreachable
//   anything else ≥ 400                                            → server
//
// SECURITY: "credentials" is ONE sentence for a wrong password, an unknown
// username and an ambiguous one. The backend already refuses to tell them
// apart (localLoginRefusal); this module must never re-introduce the
// difference, so it does not look at WHICH part of the request was wrong —
// there is nothing in the response that could tell it.

import { RateLimitedError } from "../services/api";
import { httpFailure, operatorError } from "../lib/errors";

export type LoginFailureKind =
  | "credentials" | "code" | "expired" | "blocked" | "method" | "locked"
  | "throttled" | "busy" | "directory" | "unreachable" | "server" | "sso" | "notice";

export type LoginFailureTone = "bad" | "warn" | "info";

export interface LoginFailure {
  kind: LoginFailureKind;
  tone: LoginFailureTone;
  /** Icon name from components/Icon. */
  icon: "alert-circle" | "lock" | "clock" | "plug" | "server" | "ban" | "info" | "key";
  /** One short plain-language sentence. */
  title: string;
  /** The one helpful line. */
  detail: string;
  /** An optional second line the server asked us to pass on (URL-scoped, never account-scoped). */
  extra?: string;
}

/** Where the failure happened — the MFA step words a 401 differently. */
export type LoginStep = "password" | "mfa";

export interface ClassifyOptions {
  step?: LoginStep;
  /** Caps Lock was on while the password was typed (KeyboardEvent.getModifierState). */
  capsLock?: boolean;
}

// Kept verbatim from the pre-redesign form (tracker 322): the busy test pins it.
export const BUSY_DETAIL = "The system is busy — try again shortly.";

export const CREDENTIALS_TITLE = "That username and password don't match";
const CREDENTIALS_DETAIL = "Check both and try again — passwords are case-sensitive.";
const CAPS_DETAIL = "Caps Lock is on. Passwords are case-sensitive — turn it off and try again.";
const ORG_ADDRESS_EXTRA = "If your organisation has its own sign-in address, use that instead.";

/**
 * Status + the server's own sentence, recovered from request()'s throw.
 * The envelope is split by lib/errors.ts httpFailure — the one reader of a raw
 * error the product allows (errorEnvelope.test.ts) — and anything that is not
 * an HTTP refusal is reduced by operatorError, never read raw.
 */
export function parseApiError(err: unknown): { status: number | null; message: string } {
  const f = httpFailure(err);
  if (!f) return { status: null, message: operatorError(err, "") };
  return { status: f.status, message: envelopeText(f.body) };
}

function envelopeText(body: string): string {
  const t = body.trim();
  if (t.startsWith("{")) {
    try {
      const v = JSON.parse(t) as { error?: unknown; message?: unknown };
      if (typeof v.error === "string") return v.error.trim();
      if (typeof v.message === "string") return v.message.trim();
    } catch {
      // Not JSON after all — fall through to the raw text.
    }
  }
  // A proxy error page is HTML; it is never worth showing.
  if (/^<!doctype|^<html/i.test(t)) return "";
  return t;
}

/** "account expired; contact your administrator" → "Account expired; contact your administrator." */
export function sentence(s: string): string {
  const t = s.trim();
  if (!t) return "";
  const first = t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?]$/.test(first) ? first : `${first}.`;
}

function minutesPhrase(seconds: number): string {
  if (seconds <= 90) return "about a minute";
  const m = Math.ceil(seconds / 60);
  if (m < 60) return `about ${m} minutes`;
  const h = Math.ceil(m / 60);
  return h === 1 ? "about an hour" : `about ${h} hours`;
}

const NETWORK_FAILURE = /failed to fetch|networkerror|load failed|network request failed|fetch failed/i;

/** Classify anything a sign-in attempt can throw. Never returns raw JSON or a status line. */
export function classifyLoginError(err: unknown, opts: ClassifyOptions = {}): LoginFailure {
  const step = opts.step ?? "password";
  // fetch() itself rejecting: no response at all, so nothing to parse.
  if (err instanceof TypeError || NETWORK_FAILURE.test(String(err))) {
    return unreachable();
  }
  const { status, message } = parseApiError(err);
  const msg = message.toLowerCase();

  switch (status) {
    case 401:
      if (msg.includes("invalid username or password")) {
        return {
          kind: "credentials", tone: "bad", icon: opts.capsLock ? "key" : "alert-circle",
          title: CREDENTIALS_TITLE,
          detail: opts.capsLock ? CAPS_DETAIL : CREDENTIALS_DETAIL,
          // The hint form depends on the URL the browser is on, never on the
          // account (auth.go localLoginRefusal), so passing it on leaks nothing.
          extra: msg.includes("sign-in address") ? ORG_ADDRESS_EXTRA : undefined,
        };
      }
      if (msg.includes("authentication code")) {
        return {
          kind: "code", tone: "bad", icon: "alert-circle",
          title: "That code didn't work",
          detail: "Codes change every 30 seconds — enter the current one from your authenticator app.",
        };
      }
      if (msg.includes("mfa challenge")) {
        return {
          kind: "expired", tone: "warn", icon: "clock",
          title: "This sign-in step has expired",
          detail: "Go back and sign in again with your username and password.",
        };
      }
      if (msg.includes("account disabled") || msg.includes("account unavailable")) {
        return blocked("This account can't sign in", "It is disabled. Ask a Correlix administrator to re-enable it.");
      }
      // An unrecognised 401 on the password step is still a refusal of the
      // credentials — say the safe, generic thing rather than echo it.
      return step === "mfa"
        ? { kind: "code", tone: "bad", icon: "alert-circle", title: "That code didn't work", detail: "Enter the current code from your authenticator app." }
        : { kind: "credentials", tone: "bad", icon: opts.capsLock ? "key" : "alert-circle", title: CREDENTIALS_TITLE, detail: opts.capsLock ? CAPS_DETAIL : CREDENTIALS_DETAIL };
    case 403:
      if (msg.includes("tenant suspended")) {
        return blocked("Your organisation's access is suspended", "Ask your Correlix administrator or account owner to restore it.");
      }
      return blocked("This account can't sign in right now",
        message ? sentence(message) : "Ask a Correlix administrator to check your account.");
    case 404:
      if (msg.includes("not configured")) {
        return {
          kind: "method", tone: "warn", icon: "info",
          title: "That sign-in method isn't set up",
          detail: "Pick another option under \"Sign in with\", or ask an administrator.",
        };
      }
      return serverFailure();
    case 429: {
      const after = err instanceof RateLimitedError ? err.retryAfterSeconds : null;
      if (msg.includes("failed-login pressure")) {
        return {
          kind: "throttled", tone: "warn", icon: "clock",
          title: "Sign-in is paused for a moment",
          detail: "There have been too many failed sign-in attempts. Try again in a minute.",
        };
      }
      return {
        kind: "locked", tone: "warn", icon: "lock",
        title: "Sign-in is paused after too many attempts",
        detail: after !== null && after > 0
          ? `Try again in ${minutesPhrase(after)}, or ask a Correlix administrator to unlock the account.`
          : "Try again later, or ask a Correlix administrator to unlock the account.",
      };
    }
    case 502:
      if (msg.includes("tacacs") || msg.includes("ldap")) {
        return {
          kind: "directory", tone: "warn", icon: "plug",
          title: "The sign-in directory isn't responding",
          detail: "Try again in a moment. If it keeps happening, ask an administrator to check the directory connection.",
        };
      }
      return unreachable();
    case 504:
      return unreachable();
    case 503:
      return { kind: "busy", tone: "warn", icon: "clock", title: "Correlix is busy", detail: BUSY_DETAIL };
    case null:
      return message ? serverFailure() : unreachable();
    default:
      return serverFailure();
  }
}

function blocked(title: string, detail: string): LoginFailure {
  return { kind: "blocked", tone: "bad", icon: "ban", title, detail };
}

function unreachable(): LoginFailure {
  return {
    kind: "unreachable", tone: "warn", icon: "plug",
    title: "Can't reach Correlix",
    detail: "Check your connection and try again. If the system is restarting, this clears within a minute or two.",
  };
}

function serverFailure(): LoginFailure {
  return {
    kind: "server", tone: "bad", icon: "server",
    title: "Sign-in couldn't be completed",
    detail: "Something went wrong on the server. Try again; if it keeps happening, ask an administrator to check the system.",
  };
}

/** The single-sign-on round trip came back with an error (stashed by the SSO callback). */
export function ssoFailure(message: string): LoginFailure {
  return {
    kind: "sso", tone: "bad", icon: "alert-circle",
    title: "Single sign-on didn't complete",
    detail: sentence(message) || "Try again, or sign in with a local account.",
  };
}

/** Not a failure: the credentials were right but a password change is owed first. */
export function noticeFailure(title: string, detail: string): LoginFailure {
  return { kind: "notice", tone: "info", icon: "info", title, detail };
}

export { CAPS_DETAIL, CREDENTIALS_DETAIL, ORG_ADDRESS_EXTRA };
