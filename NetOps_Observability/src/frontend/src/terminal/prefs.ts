// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Terminal preferences and command snippets — per browser, in localStorage.
// Nothing here is a secret: credentials are never stored (they live only in
// the memory of an open session; see session.ts). Every read is validated and
// clamped, so a hand-edited or stale entry can never break the console.

import { DEFAULT_THEME, TERMINAL_THEMES, type TerminalThemeId } from "./themes";

export type CursorStyle = "block" | "bar" | "underline";

export interface TerminalPrefs {
  theme: TerminalThemeId;
  fontFamily: string;
  fontSize: number;      // 11–18 px
  lineHeight: number;    // 1.0–1.6
  cursorStyle: CursorStyle;
  cursorBlink: boolean;
  scrollback: number;    // lines, 1 000–50 000
  copyOnSelect: boolean;
  pasteProtection: boolean; // confirm a paste that holds more than one line
}

export const FONT_FAMILIES: { id: string; label: string; css: string }[] = [
  { id: "jetbrains", label: "JetBrains Mono", css: "'JetBrains Mono Variable', 'JetBrains Mono', ui-monospace, Menlo, Consolas, monospace" },
  { id: "system", label: "System monospace", css: "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace" },
];

export const DEFAULT_PREFS: TerminalPrefs = {
  theme: DEFAULT_THEME,
  fontFamily: "jetbrains",
  fontSize: 13,
  lineHeight: 1.25,
  cursorStyle: "block",
  cursorBlink: true,
  scrollback: 10000,
  copyOnSelect: false,
  pasteProtection: true,
};

const PREFS_KEY = "correlix.terminal.prefs.v1";
const SNIPPETS_KEY = "correlix.terminal.snippets.v1";

const clamp = (n: unknown, lo: number, hi: number, dflt: number): number =>
  typeof n === "number" && Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : dflt;

/** Validate whatever is stored (or nothing) into a complete, safe prefs object. */
export function normalisePrefs(raw: unknown): TerminalPrefs {
  const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const theme = TERMINAL_THEMES.some((t) => t.id === r.theme) ? (r.theme as TerminalThemeId) : DEFAULT_PREFS.theme;
  const fontFamily = FONT_FAMILIES.some((f) => f.id === r.fontFamily) ? (r.fontFamily as string) : DEFAULT_PREFS.fontFamily;
  const cursorStyle = r.cursorStyle === "bar" || r.cursorStyle === "underline" || r.cursorStyle === "block" ? r.cursorStyle : DEFAULT_PREFS.cursorStyle;
  return {
    theme,
    fontFamily,
    fontSize: Math.round(clamp(r.fontSize, 11, 18, DEFAULT_PREFS.fontSize)),
    lineHeight: Math.round(clamp(r.lineHeight, 1, 1.6, DEFAULT_PREFS.lineHeight) * 100) / 100,
    cursorStyle,
    cursorBlink: typeof r.cursorBlink === "boolean" ? r.cursorBlink : DEFAULT_PREFS.cursorBlink,
    scrollback: Math.round(clamp(r.scrollback, 1000, 50000, DEFAULT_PREFS.scrollback)),
    copyOnSelect: typeof r.copyOnSelect === "boolean" ? r.copyOnSelect : DEFAULT_PREFS.copyOnSelect,
    pasteProtection: typeof r.pasteProtection === "boolean" ? r.pasteProtection : DEFAULT_PREFS.pasteProtection,
  };
}

function read(key: string): unknown {
  try { const s = localStorage.getItem(key); return s ? JSON.parse(s) : undefined; } catch { return undefined; }
}
function write(key: string, v: unknown): void {
  try { localStorage.setItem(key, JSON.stringify(v)); } catch { /* storage full or blocked: the session still works */ }
}

export const loadPrefs = (): TerminalPrefs => normalisePrefs(read(PREFS_KEY));
export const savePrefs = (p: TerminalPrefs): void => write(PREFS_KEY, normalisePrefs(p));
export const fontCss = (id: string): string => (FONT_FAMILIES.find((f) => f.id === id) ?? FONT_FAMILIES[0]).css;

// ── Snippets ────────────────────────────────────────────────────────────────

export interface Snippet { id: string; name: string; command: string }

/** Read-only show commands that work across the vendors the lab runs; the
 *  operator adds their own. Sending a snippet types it — Enter is the
 *  operator's, so nothing runs by surprise. */
export const DEFAULT_SNIPPETS: Snippet[] = [
  { id: "d-version", name: "Version", command: "show version" },
  { id: "d-int-brief", name: "Interfaces (brief)", command: "show ip interface brief" },
  { id: "d-bgp-sum", name: "BGP summary", command: "show ip bgp summary" },
  { id: "d-lldp", name: "LLDP neighbours", command: "show lldp neighbors" },
  { id: "d-log", name: "Recent log", command: "show logging | last 50" },
];

export const MAX_SNIPPETS = 100;
export const MAX_SNIPPET_CHARS = 2000;

export function normaliseSnippets(raw: unknown): Snippet[] {
  if (!Array.isArray(raw)) return DEFAULT_SNIPPETS;
  const out: Snippet[] = [];
  for (const s of raw.slice(0, MAX_SNIPPETS)) {
    if (!s || typeof s !== "object") continue;
    const { id, name, command } = s as Record<string, unknown>;
    if (typeof id !== "string" || typeof name !== "string" || typeof command !== "string") continue;
    if (!name.trim() || !command.trim()) continue;
    out.push({ id: id.slice(0, 64), name: name.slice(0, 80), command: command.slice(0, MAX_SNIPPET_CHARS) });
  }
  return out;
}
export const loadSnippets = (): Snippet[] => normaliseSnippets(read(SNIPPETS_KEY));
export const saveSnippets = (s: Snippet[]): void => write(SNIPPETS_KEY, normaliseSnippets(s));

// ── Paste protection ────────────────────────────────────────────────────────

/** Lines a paste would send ("a\nb" is 2; "a\n" is 1 line ending in Enter). */
export function pasteLines(text: string): number {
  if (!text) return 0;
  return text.replace(/\r\n?/g, "\n").replace(/\n$/, "").split("\n").length;
}

/** True when a paste should be confirmed first: more than one line, or a line
 *  ending in Enter (it would execute on arrival). */
export function needsPasteConfirm(text: string, prefs: Pick<TerminalPrefs, "pasteProtection">): boolean {
  if (!prefs.pasteProtection || !text) return false;
  return /[\r\n]/.test(text);
}
